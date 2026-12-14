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

type tableCheck struct {
	schema, table string
}

func emptyTableChecker(empty bool, err error, calls *[]tableCheck) EmptyTableChecker {
	return func(schema, table string) (bool, error) {
		*calls = append(*calls, tableCheck{schema, table})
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
	if want := []tableCheck{{"public", "credential"}}; len(calls) != 1 || calls[0] != want[0] {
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
	if !errors.Is(err, rewrite.ErrUnencryptablePII) || !strings.Contains(err.Error(), "dial refused") {
		t.Fatalf("OnParse err = %v, want refusal carrying the check error", err)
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
