package wire

import (
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"

	"github.com/jackc/pgproto3/v2"

	"github.com/cozystack/keycloak-kms-proxy/internal/observe"
	"github.com/cozystack/keycloak-kms-proxy/internal/rewrite"
)

// TableRef names the table an emptiness check looks at. SearchPath is the
// search_path the client set at runtime for an unqualified Table; empty means
// the connection's startup default.
type TableRef struct {
	Schema     string
	Table      string
	SearchPath string
}

// EmptyTableChecker reports whether a backend table currently holds no
// committed rows.
type EmptyTableChecker func(TableRef) (bool, error)

// SetEmptyTableChecker enables the empty-table fallback: an UPDATE or DELETE
// the strict planner refuses is forwarded when its target table is empty,
// rewritten so that it matches no rows (rewrite.NoOpWrite). On an empty table
// that is what the statement would have done anyway, and the rewrite keeps a
// row committed by anyone after the check out of its reach. This is what
// Keycloak's Liquibase data migrations look like on a fresh database.
//
// The check runs on another backend connection and sees only committed rows,
// so a statement whose own transaction already wrote the table would be
// silently turned into a no-op over rows it was meant to change. The session
// refuses the fallback in that case, for named statements, and when it cannot
// tell which table an unqualified name resolves to.
func (s *Session) SetEmptyTableChecker(check EmptyTableChecker) {
	s.emptyTable = check
}

// FallbackGrant records what an empty-table fallback was granted against.
type FallbackGrant struct {
	// Table is the upper-cased target table.
	Table       string
	unqualified bool
	searchPath  string
	gen         uint64
	sql         string
}

const lenientHint = "if this is a Keycloak database migration over existing rows, see docs/runbook.md §7 (KKP_LENIENT)"

// maxTxWrites bounds the statements remembered per transaction; past it the
// fallback is refused for the rest of the transaction.
const maxTxWrites = 256

// txState is what the session knows about the client's open transaction and
// session settings, as far as the empty-table fallback needs it. Writes made
// by functions or triggers are invisible to it.
type txState struct {
	// writes holds the upper-cased text of every statement in the open
	// transaction that may have written rows; tables holds the analysed
	// target of each INSERT, UPDATE and DELETE among them.
	writes   []string
	tables   map[string]bool
	overflow bool

	open bool
	// gen changes whenever a transaction ends, expiring its grants.
	gen uint64

	searchPath        string
	searchPathUnknown bool
}

func (t *txState) wrote(table string) bool {
	table = strings.ToUpper(table)
	if t.overflow || t.tables[table] {
		return true
	}
	for _, su := range t.writes {
		if containsIdent(su, table) {
			return true
		}
	}
	return false
}

var (
	beginTx         = regexp.MustCompile(`(?is)^\s*(?:BEGIN|START\s+TRANSACTION)\b`)
	setSearchPath   = regexp.MustCompile(`(?is)^\s*SET\s+(?:SESSION\s+)?SEARCH_PATH\s*(?:TO|=)\s*(.+?)\s*;?\s*$`)
	resetSearchPath = regexp.MustCompile(`(?is)^\s*RESET\s+SEARCH_PATH\s*;?\s*$`)
	resetAll        = regexp.MustCompile(`(?is)^\s*(?:RESET|DISCARD)\s+ALL\s*;?\s*$`)
	// Settings that change how an unqualified name resolves without
	// mentioning search_path ("$user" follows the role).
	setResolution = regexp.MustCompile(`(?is)^\s*SET\s+(?:SESSION\s+|LOCAL\s+)?(?:SCHEMA|ROLE|AUTHORIZATION|SESSION\s+AUTHORIZATION)\b`)
)

// noteStatement records a statement the client executes. fallback marks a
// statement forwarded as a no-op: it wrote nothing, so it does not taint its
// table.
func (s *Session) noteStatement(sql string, a *rewrite.Analysis, fallback bool) {
	if beginTx.MatchString(sql) {
		s.tx.open = true
	}
	s.noteSearchPath(sql)

	if fallback {
		return
	}
	if a != nil && (a.Kind == rewrite.KindInsert || a.Kind == rewrite.KindUpdate || a.Kind == rewrite.KindDelete) && a.Table != "" {
		if s.tx.tables == nil {
			s.tx.tables = make(map[string]bool)
		}
		s.tx.tables[strings.ToUpper(a.Table)] = true
	}
	su := strings.ToUpper(sql)
	if a != nil && a.Kind == rewrite.KindSelect && !mentionsWrite(su) {
		return
	}
	if len(s.tx.writes) >= maxTxWrites {
		s.tx.overflow = true
		return
	}
	s.tx.writes = append(s.tx.writes, su)
}

// noteSearchPath follows session-level search_path changes. A change made
// inside a transaction is not followed, since a rollback would undo it.
func (s *Session) noteSearchPath(sql string) {
	switch {
	case resetAll.MatchString(sql):
		if s.tx.open {
			s.tx.searchPathUnknown = true
			return
		}
		s.tx.searchPath, s.tx.searchPathUnknown = "", false
	case setResolution.MatchString(sql):
		s.tx.searchPathUnknown = true
	case !containsIdent(strings.ToUpper(sql), "SEARCH_PATH"):
	case s.tx.open:
		s.tx.searchPathUnknown = true
	case setSearchPath.MatchString(sql):
		s.tx.searchPath = setSearchPath.FindStringSubmatch(sql)[1]
	case resetSearchPath.MatchString(sql):
		s.tx.searchPath = ""
	default:
		s.tx.searchPathUnknown = true
	}
}

func mentionsWrite(su string) bool {
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "MERGE", "COPY"} {
		if containsIdent(su, kw) {
			return true
		}
	}
	return false
}

// onTxStatus tracks the backend's transaction status. Once the connection is
// idle with no pipelined statement queued behind it, the transaction's writes
// are forgotten and its fallback grants expire.
func (s *Session) onTxStatus(status byte) {
	if status != 'I' {
		s.tx.open = true
		return
	}
	if len(s.execQueue) == 0 {
		s.tx.writes, s.tx.tables, s.tx.overflow = nil, nil, false
		s.tx.open = false
		s.tx.gen++
	}
}

// planWrite plans a statement strictly. For a refused UPDATE or DELETE on an
// empty table it returns a lenient plan and a grant whose SQL is the no-op
// rewrite to forward instead of the client's text; bound PII parameters are
// still encrypted. noFallback, when set, is why the fallback is not offered.
func (s *Session) planWrite(a *rewrite.Analysis, sql, noFallback string) (*rewrite.WritePlan, *FallbackGrant, error) {
	plan, err := s.planner.PlanWrite(a)
	if err == nil {
		return plan, nil, nil
	}
	if !errors.Is(err, rewrite.ErrUnencryptablePII) && !errors.Is(err, rewrite.ErrUnsearchablePII) {
		return nil, nil, err
	}
	refuse := func(reason string) (*rewrite.WritePlan, *FallbackGrant, error) {
		return nil, nil, fmt.Errorf("%w; %s; %s", err, reason, lenientHint)
	}
	if (a.Kind != rewrite.KindUpdate && a.Kind != rewrite.KindDelete) || s.emptyTable == nil || a.Table == "" {
		return refuse("refused in strict mode")
	}
	target := a.Table
	if a.Schema != "" {
		target = a.Schema + "." + a.Table
	}
	switch {
	case noFallback != "":
		return refuse(noFallback)
	case s.tx.wrote(a.Table):
		return refuse("this transaction already wrote " + target)
	case a.Schema == "" && s.tx.searchPathUnknown:
		return refuse("the session changed search_path in a way the proxy does not track")
	}
	noop, nerr := rewrite.NoOpWrite(sql)
	if nerr != nil {
		return refuse(nerr.Error())
	}

	ref := TableRef{Schema: a.Schema, Table: a.Table}
	if a.Schema == "" {
		ref.SearchPath = s.tx.searchPath
	}
	empty, cerr := s.emptyTable(ref)
	switch {
	case cerr != nil:
		observe.EmptyTableProbes.WithLabelValues("error").Inc()
		log.Printf("kkp: emptiness check of %s failed: %v", target, cerr)
		return refuse("checking whether " + target + " is empty failed")
	case !empty:
		observe.EmptyTableProbes.WithLabelValues("rows").Inc()
		return refuse(target + " has rows")
	}
	observe.EmptyTableProbes.WithLabelValues("empty").Inc()
	observe.EmptyTablePassthrough.WithLabelValues(strings.ToUpper(a.Table)).Inc()
	log.Printf("kkp: WARN %v; forwarding %s as a no-op because %s is empty", err, a.Kind, target)
	lenient, lerr := s.planner.Lenient().PlanWrite(a)
	if lerr != nil {
		return nil, nil, lerr
	}
	return lenient, &FallbackGrant{
		Table:       strings.ToUpper(a.Table),
		unqualified: a.Schema == "",
		searchPath:  ref.SearchPath,
		gen:         s.tx.gen,
		sql:         noop,
	}, nil
}

// checkFallbackExecute refuses to run a no-op fallback once the facts it was
// granted on may no longer hold: its transaction ended, the transaction wrote
// the table, or an unqualified name may now resolve elsewhere. Executing it
// would turn a real write into a silent no-op.
func (s *Session) checkFallbackExecute(e *pgproto3.Execute) error {
	p, ok := s.portals[e.Portal]
	if !ok || p.Stmt == nil || p.Stmt.Fallback == nil {
		return nil
	}
	g := p.Stmt.Fallback
	var reason string
	switch {
	case g.gen != s.tx.gen:
		reason = "the transaction it was checked in has ended"
	case s.tx.wrote(g.Table):
		reason = "this transaction wrote " + g.Table + " after the emptiness check"
	case g.unqualified && (s.tx.searchPathUnknown || s.tx.searchPath != g.searchPath):
		reason = "search_path changed after the emptiness check"
	default:
		return nil
	}
	return fmt.Errorf("wire: execute %q: %w; %s; %s", p.Name, rewrite.ErrUnencryptablePII, reason, lenientHint)
}
