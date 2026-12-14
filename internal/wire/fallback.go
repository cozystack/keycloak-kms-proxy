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

// SetEmptyTableChecker lets the session pass through an UPDATE or DELETE the
// strict planner refuses when its target table is empty: such a statement
// cannot store a value, encrypted or not. This is what Keycloak's Liquibase
// data migrations look like on a fresh database.
//
// The check runs on another backend connection and so sees only committed
// rows. The session therefore refuses the fallback when its own open
// transaction has already written the table, and for named statements,
// which could be executed long after the check.
func (s *Session) SetEmptyTableChecker(check EmptyTableChecker) {
	s.emptyTable = check
}

const lenientHint = "if this is a Keycloak database migration over existing rows, see docs/runbook.md §7 (KKP_LENIENT)"

// maxTxWrites bounds the statements remembered per transaction; past it the
// fallback is refused for the rest of the transaction.
const maxTxWrites = 256

// txState is what the session knows about the client's open transaction and
// session settings, as far as the empty-table fallback needs it.
type txState struct {
	// writes holds the upper-cased text of every statement in the open
	// transaction that may have written rows.
	writes   []string
	overflow bool

	searchPath        string
	searchPathUnknown bool
}

func (t *txState) wrote(table string) bool {
	if t.overflow {
		return true
	}
	table = strings.ToUpper(table)
	for _, su := range t.writes {
		if containsIdent(su, table) {
			return true
		}
	}
	return false
}

var (
	setSearchPath   = regexp.MustCompile(`(?is)^\s*SET\s+(?:SESSION\s+)?SEARCH_PATH\s*(?:TO|=)\s*(.+?)\s*;?\s*$`)
	resetSearchPath = regexp.MustCompile(`(?is)^\s*RESET\s+SEARCH_PATH\s*;?\s*$`)
)

// noteStatement records a statement the client executes. fallback marks a
// statement let through by the empty-table check: it wrote nothing, so it
// does not taint its table.
func (s *Session) noteStatement(sql string, a *rewrite.Analysis, fallback bool) {
	su := strings.ToUpper(sql)
	if containsIdent(su, "SEARCH_PATH") {
		switch {
		case setSearchPath.MatchString(sql):
			s.tx.searchPath = setSearchPath.FindStringSubmatch(sql)[1]
		case resetSearchPath.MatchString(sql):
			s.tx.searchPath = ""
		default:
			s.tx.searchPathUnknown = true
		}
	}

	if fallback {
		return
	}
	if a != nil && a.Kind == rewrite.KindSelect && !mentionsWrite(su) {
		return
	}
	if len(s.tx.writes) >= maxTxWrites {
		s.tx.overflow = true
		return
	}
	s.tx.writes = append(s.tx.writes, su)
}

func mentionsWrite(su string) bool {
	for _, kw := range []string{"INSERT", "UPDATE", "DELETE", "MERGE", "COPY"} {
		if containsIdent(su, kw) {
			return true
		}
	}
	return false
}

// onTxStatus forgets the transaction's writes once the backend reports the
// connection idle and no pipelined statement is still queued behind it.
func (s *Session) onTxStatus(status byte) {
	if status == 'I' && len(s.execQueue) == 0 {
		s.tx.writes = nil
		s.tx.overflow = false
	}
}

// planWrite plans a statement strictly, falling back to a lenient plan for a
// refused UPDATE or DELETE whose target table is empty. Bound PII parameters
// in such a statement are still encrypted. It returns the table the fallback
// was granted for, or "".
func (s *Session) planWrite(a *rewrite.Analysis, named bool) (*rewrite.WritePlan, string, error) {
	plan, err := s.planner.PlanWrite(a)
	if err == nil {
		return plan, "", nil
	}
	if !errors.Is(err, rewrite.ErrUnencryptablePII) && !errors.Is(err, rewrite.ErrUnsearchablePII) {
		return nil, "", err
	}
	refuse := func(reason string) (*rewrite.WritePlan, string, error) {
		return nil, "", fmt.Errorf("%w; %s; %s", err, reason, lenientHint)
	}
	if (a.Kind != rewrite.KindUpdate && a.Kind != rewrite.KindDelete) || s.emptyTable == nil || a.Table == "" {
		return refuse("refused in strict mode")
	}
	target := a.Table
	if a.Schema != "" {
		target = a.Schema + "." + a.Table
	}
	switch {
	case named:
		return refuse("named statements are not checked for an empty " + target)
	case s.tx.wrote(a.Table):
		return refuse("this transaction already wrote " + target)
	case a.Schema == "" && s.tx.searchPathUnknown:
		return refuse("the session changed search_path in a way the proxy does not track")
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
	log.Printf("kkp: WARN %v; passing %s through unencrypted because %s is empty", err, a.Kind, target)
	lenient, lerr := s.planner.Lenient().PlanWrite(a)
	return lenient, strings.ToUpper(a.Table), lerr
}

// checkFallbackExecute refuses to run a statement let through by the
// empty-table check once the open transaction has written its table: the
// statement would now reach rows the check did not see.
func (s *Session) checkFallbackExecute(e *pgproto3.Execute) error {
	p, ok := s.portals[e.Portal]
	if !ok || p.Stmt == nil || p.Stmt.EmptyTableFallback == "" {
		return nil
	}
	if s.tx.wrote(p.Stmt.EmptyTableFallback) {
		return fmt.Errorf("wire: execute %q: %w; this transaction wrote %s after the emptiness check; %s",
			p.Name, rewrite.ErrUnencryptablePII, p.Stmt.EmptyTableFallback, lenientHint)
	}
	return nil
}
