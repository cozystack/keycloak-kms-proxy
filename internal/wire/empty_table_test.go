package wire

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgproto3/v2"

	"github.com/cozystack/keycloak-kms-proxy/internal/rewrite"
)

// keycloak800CredentialUpdate is the shape of Keycloak's
// 8.0.0-updating-credential-data-not-oracle-fixed changeset: PII columns
// computed in SQL, so nothing is bound for the proxy to encrypt.
const keycloak800CredentialUpdate = `UPDATE public.credential SET priority = 10, ` +
	`secret_data = CONCAT('{"value":"', REPLACE(value, '"', '\\"'), '","salt":"__SALT__"}'), ` +
	`credential_data = CONCAT('{"hashIterations":', hash_iterations, ',"algorithm":"', algorithm, '"}') ` +
	`WHERE type = 'password' OR type = 'password-history'`

type tableCheck = TableRef

func emptyTableChecker(empty bool, err error, calls *[]tableCheck) EmptyTableChecker {
	return func(ref TableRef) (bool, error) {
		*calls = append(*calls, ref)
		return empty, err
	}
}

func TestRefusedUpdateOnEmptyTablePassesThrough(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnParse(&pgproto3.Parse{Query: keycloak800CredentialUpdate}); err != nil {
		t.Fatalf("OnParse: %v", err)
	}
	if want := []tableCheck{{Schema: "public", Table: "credential"}}; len(calls) != 1 || calls[0] != want[0] {
		t.Fatalf("checker calls = %v, want %v", calls, want)
	}
	ps, ok := s.Statement("")
	if !ok || ps.WritePlan == nil || !ps.WritePlan.IsEmpty() {
		t.Fatalf("statement = %+v, want a recorded passthrough plan", ps)
	}
}

func TestEmptyTablePassthroughStillEncryptsBoundParams(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	sql := `UPDATE credential SET credential_data = CONCAT('{', hash_iterations, '}'), secret_data = $1 WHERE id = $2`
	if err := s.OnParse(&pgproto3.Parse{Query: sql}); err != nil {
		t.Fatalf("OnParse: %v", err)
	}
	ps, _ := s.Statement("")
	if ps.WritePlan == nil || len(ps.WritePlan.Params) != 1 || ps.WritePlan.Params[0].Param != 1 {
		t.Fatalf("plan = %+v, want SECRET_DATA bound at $1 still encrypted", ps.WritePlan)
	}
}

func TestRefusedUpdateOnPopulatedTableFailsWithHint(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(false, nil, &calls))

	err := s.OnParse(&pgproto3.Parse{Query: keycloak800CredentialUpdate})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse err = %v, want ErrUnencryptablePII", err)
	}
	for _, want := range []string{"public.credential has rows", "KKP_LENIENT"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestRefusedInsertIsNotCheckedForEmptiness(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := s.OnParse(&pgproto3.Parse{Query: `INSERT INTO user_entity (id, email) VALUES ($1, 'raw@example.com')`})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse err = %v, want ErrUnencryptablePII", err)
	}
	if len(calls) != 0 {
		t.Errorf("checker called for an INSERT: %v", calls)
	}
	if !strings.Contains(err.Error(), "KKP_LENIENT") {
		t.Errorf("error %q does not mention KKP_LENIENT", err)
	}
}

func TestRefusedUpdateWithoutCheckerFailsWithHint(t *testing.T) {
	t.Parallel()

	s := newEncryptingSession(t)
	err := s.OnParse(&pgproto3.Parse{Query: keycloak800CredentialUpdate})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) || !strings.Contains(err.Error(), "KKP_LENIENT") {
		t.Fatalf("OnParse err = %v, want ErrUnencryptablePII with a KKP_LENIENT hint", err)
	}
}

func TestEmptinessCheckErrorRefuses(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, errors.New("dial refused"), &calls))

	err := s.OnParse(&pgproto3.Parse{Query: keycloak800CredentialUpdate})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) || !strings.Contains(err.Error(), "checking whether public.credential is empty failed") {
		t.Fatalf("OnParse err = %v, want a refusal naming the failed check", err)
	}
	if strings.Contains(err.Error(), "dial refused") {
		t.Errorf("error %q carries backend connection details", err)
	}
}

func TestSimpleQueryRefusedUpdateOnEmptyTablePassesThrough(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnQuery(&pgproto3.Query{String: keycloak800CredentialUpdate}); err != nil {
		t.Fatalf("OnQuery: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("checker calls = %v, want one", calls)
	}
}

const unqualifiedCredentialUpdate = `UPDATE credential SET secret_data = CONCAT('{', hash_iterations, '}') WHERE type = 'otp'`

func mustFrontend(t *testing.T, s *Session, msgs ...pgproto3.FrontendMessage) error {
	t.Helper()
	for _, m := range msgs {
		if err := s.observeFrontend(m); err != nil {
			return err
		}
	}
	return nil
}

func TestNamedStatementGetsNoEmptyTableFallback(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := s.OnParse(&pgproto3.Parse{Name: "S_1", Query: keycloak800CredentialUpdate})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse err = %v, want refusal", err)
	}
	if len(calls) != 0 {
		t.Errorf("checker called for a named statement: %v", calls)
	}
}

func TestFallbackRefusedAfterOwnWriteInBatch(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := s.OnQuery(&pgproto3.Query{String: "INSERT INTO credential (id, type) VALUES ('c1', 'otp'); " + unqualifiedCredentialUpdate})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnQuery err = %v, want refusal: the batch wrote CREDENTIAL first", err)
	}
	if len(calls) != 0 {
		t.Errorf("checker called although the transaction wrote the table: %v", calls)
	}
}

func TestFallbackRefusedUntilOwnTransactionEnds(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := mustFrontend(t, s,
		&pgproto3.Parse{Name: "ins", Query: "INSERT INTO credential (id, type) VALUES ($1, $2)"},
		&pgproto3.Bind{PreparedStatement: "ins", Parameters: [][]byte{[]byte("c1"), []byte("otp")}},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if err = s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate}); !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse inside the writing transaction: err = %v, want refusal", err)
	}

	for _, m := range []pgproto3.BackendMessage{
		&pgproto3.CommandComplete{CommandTag: []byte("INSERT 0 1")},
		&pgproto3.ReadyForQuery{TxStatus: 'T'},
	} {
		_ = s.observeBackend(m)
	}
	if err = s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate}); !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse with the transaction still open: err = %v, want refusal", err)
	}

	_ = mustFrontend(t, s, &pgproto3.Query{String: "COMMIT"})
	_ = s.observeBackend(&pgproto3.CommandComplete{CommandTag: []byte("COMMIT")})
	_ = s.observeBackend(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err = s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate}); err != nil {
		t.Fatalf("OnParse after the transaction ended: %v", err)
	}
}

func TestConsecutiveFallbacksInOneTransaction(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	for i := 0; i < 2; i++ {
		err := mustFrontend(t, s,
			&pgproto3.Parse{Query: unqualifiedCredentialUpdate},
			&pgproto3.Bind{},
			&pgproto3.Execute{},
		)
		if err != nil {
			t.Fatalf("fallback %d: %v", i, err)
		}
	}
}

func TestFallbackPortalRefusedAfterOwnWrite(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := mustFrontend(t, s,
		&pgproto3.Parse{Query: unqualifiedCredentialUpdate},
		&pgproto3.Parse{Name: "ins", Query: "INSERT INTO credential (id, type) VALUES ($1, $2)"},
		&pgproto3.Bind{PreparedStatement: "ins", Parameters: [][]byte{[]byte("c1"), []byte("otp")}},
		&pgproto3.Execute{},
		&pgproto3.Bind{},
		&pgproto3.Execute{},
	)
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("executing the fallback after an own write: err = %v, want refusal", err)
	}
}

func TestFallbackProbeUsesSessionSearchPath(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnQuery(&pgproto3.Query{String: `SET search_path TO kc, "$user", public`}); err != nil {
		t.Fatalf("SET: %v", err)
	}
	if err := s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate}); err != nil {
		t.Fatalf("OnParse: %v", err)
	}
	want := TableRef{Table: "credential", SearchPath: `kc, "$user", public`}
	if len(calls) != 1 || calls[0] != want {
		t.Fatalf("checker calls = %+v, want %+v", calls, want)
	}
}

func TestUntrackedSearchPathChangeRefusesUnqualifiedFallback(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnQuery(&pgproto3.Query{String: "SELECT set_config('search_path', 'kc', false)"}); err != nil {
		t.Fatalf("set_config: %v", err)
	}
	if err := s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate}); !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse err = %v, want refusal for an unqualified table", err)
	}
	if err := s.OnParse(&pgproto3.Parse{Query: keycloak800CredentialUpdate}); err != nil {
		t.Fatalf("schema-qualified OnParse: %v", err)
	}
}

func refusedFallback(t *testing.T, s *Session, query string) {
	t.Helper()
	if err := s.OnParse(&pgproto3.Parse{Query: query}); !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnParse(%q) err = %v, want refusal", query, err)
	}
}

func TestFallbackForwardsNoOp(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	p := &pgproto3.Parse{Query: keycloak800CredentialUpdate}
	if err := s.OnParse(p); err != nil {
		t.Fatalf("OnParse: %v", err)
	}
	if !strings.Contains(p.Query, "WHERE false AND (") {
		t.Fatalf("forwarded query %q is not a no-op", p.Query)
	}
}

func TestSimpleQueryFallbackForwardsNoOp(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	q := &pgproto3.Query{String: unqualifiedCredentialUpdate}
	if err := s.OnQuery(q); err != nil {
		t.Fatalf("OnQuery: %v", err)
	}
	if !strings.Contains(q.String, "WHERE false AND") {
		t.Fatalf("forwarded query %q is not a no-op", q.String)
	}
}

func TestFallbackRefusesModifyingCTE(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	refusedFallback(t, s, `WITH changed AS (UPDATE user_entity SET email = 'x' WHERE id = 'u1' RETURNING id) `+
		`UPDATE credential SET secret_data = 'y'`)
	if len(calls) != 0 {
		t.Errorf("checker called for a statement that cannot be made a no-op: %v", calls)
	}
}

func TestSimpleQueryMultiStatementGetsNoFallback(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := s.OnQuery(&pgproto3.Query{String: unqualifiedCredentialUpdate + "; SELECT 1"})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("OnQuery err = %v, want refusal", err)
	}
}

func TestFallbackExpiresAtTransactionEnd(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := mustFrontend(t, s,
		&pgproto3.Parse{Query: unqualifiedCredentialUpdate},
		&pgproto3.Parse{Name: "ins", Query: "INSERT INTO realm (id) VALUES ($1)"},
		&pgproto3.Bind{PreparedStatement: "ins", Parameters: [][]byte{[]byte("r1")}},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	_ = s.observeBackend(&pgproto3.CommandComplete{CommandTag: []byte("INSERT 0 1")})
	_ = s.observeBackend(&pgproto3.ReadyForQuery{TxStatus: 'I'})

	err = mustFrontend(t, s, &pgproto3.Bind{}, &pgproto3.Execute{})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("executing a fallback after its transaction ended: err = %v, want refusal", err)
	}
}

func TestOwnWriteDetectedThroughUnicodeIdentifier(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnQuery(&pgproto3.Query{String: `INSERT INTO public.U&"credenti\0061l" (id, type) VALUES ('c1', 'otp')`}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	refusedFallback(t, s, keycloak800CredentialUpdate)
}

func TestTransactionWritesSurviveIdleOfEarlierPipelinedBatch(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	err := mustFrontend(t, s,
		&pgproto3.Parse{Name: "sel", Query: "SELECT 1"},
		&pgproto3.Bind{PreparedStatement: "sel"},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
		&pgproto3.Parse{Name: "ins", Query: "INSERT INTO credential (id, type) VALUES ($1, $2)"},
		&pgproto3.Bind{PreparedStatement: "ins", Parameters: [][]byte{[]byte("c1"), []byte("otp")}},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	_ = s.observeBackend(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
	_ = s.observeBackend(&pgproto3.ReadyForQuery{TxStatus: 'I'})

	refusedFallback(t, s, unqualifiedCredentialUpdate)
}

func TestDataModifyingCTEInSelectCountsAsWrite(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnQuery(&pgproto3.Query{String: "WITH x AS (INSERT INTO credential (id) VALUES ('c1') RETURNING id) SELECT id FROM x"}); err != nil {
		t.Fatalf("cte insert: %v", err)
	}
	refusedFallback(t, s, unqualifiedCredentialUpdate)
}

func TestTransactionWriteOverflowRefusesFallback(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	for i := 0; i <= maxTxWrites; i++ {
		if err := s.OnQuery(&pgproto3.Query{String: "INSERT INTO realm (id) VALUES ('r')"}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	refusedFallback(t, s, unqualifiedCredentialUpdate)
}

func TestSearchPathTracking(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		stmts   []string
		want    string
		unknown bool
	}{
		{"reset search_path", []string{"SET search_path TO kc", "RESET search_path"}, "", false},
		{"reset all", []string{"SET search_path TO kc", "RESET ALL"}, "", false},
		{"discard all", []string{"SET search_path TO kc", "DISCARD ALL"}, "", false},
		{"set inside a transaction", []string{"BEGIN", "SET search_path TO kc"}, "", true},
		{"set schema", []string{"SET SCHEMA 'kc'"}, "", true},
		{"set role", []string{"SET ROLE keycloak"}, "", true},
		{"set local", []string{"SET LOCAL search_path TO kc"}, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls []tableCheck
			s := newEncryptingSession(t)
			s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))
			for _, stmt := range tc.stmts {
				if err := s.OnQuery(&pgproto3.Query{String: stmt}); err != nil {
					t.Fatalf("%s: %v", stmt, err)
				}
			}
			err := s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate})
			if tc.unknown {
				if !errors.Is(err, rewrite.ErrUnencryptablePII) {
					t.Fatalf("OnParse err = %v, want refusal", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("OnParse: %v", err)
			}
			if len(calls) != 1 || calls[0].SearchPath != tc.want {
				t.Fatalf("checker calls = %+v, want search_path %q", calls, tc.want)
			}
		})
	}
}

func TestFallbackExecuteRefusedAfterSearchPathChange(t *testing.T) {
	t.Parallel()

	var calls []tableCheck
	s := newEncryptingSession(t)
	s.SetEmptyTableChecker(emptyTableChecker(true, nil, &calls))

	if err := s.OnParse(&pgproto3.Parse{Query: unqualifiedCredentialUpdate}); err != nil {
		t.Fatalf("OnParse: %v", err)
	}
	if err := s.OnQuery(&pgproto3.Query{String: "SET search_path TO kc"}); err != nil {
		t.Fatalf("SET: %v", err)
	}
	err := mustFrontend(t, s, &pgproto3.Bind{}, &pgproto3.Execute{})
	if !errors.Is(err, rewrite.ErrUnencryptablePII) {
		t.Fatalf("Execute after a search_path change: err = %v, want refusal", err)
	}
}
