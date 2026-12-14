package wire

import (
	"net"
	"strings"
	"testing"

	"github.com/jackc/pgproto3/v2"
)

// fakeProbeBackend authenticates the probe, checks the query text and answers
// it with reply (nil for no answer beyond an ErrorResponse).
func fakeProbeBackend(t *testing.T, conn net.Conn, wantSQL string, reply pgproto3.BackendMessage) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	verifier := MakeScramVerifier("db-pw", []byte("probesalt0123456"), 4096)
	srv := NewScramServer(func(u string) (ScramVerifier, bool) { return verifier, u == "proxy" }, nil)
	go func() {
		be, _, err := AuthenticateUpstream(conn, srv)
		if err != nil {
			done <- err
			return
		}
		_ = be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "17"})
		_ = be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		msg, err := be.Receive()
		if err != nil {
			done <- err
			return
		}
		if q, ok := msg.(*pgproto3.Query); !ok || q.String != wantSQL {
			t.Errorf("probe sent %#v, want Query %q", msg, wantSQL)
		}
		if dr, ok := reply.(*pgproto3.DataRow); ok {
			_ = be.Send(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("empty")}}})
			_ = be.Send(dr)
			_ = be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
		} else {
			_ = be.Send(reply)
		}
		_ = be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		_, err = be.Receive()
		done <- err
	}()
	return done
}

func runProbe(t *testing.T, schema, table, wantSQL string, reply pgproto3.BackendMessage) (bool, error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	done := fakeProbeBackend(t, server, wantSQL, reply)

	empty, err := ProbeTableEmpty(client, map[string]string{"user": "proxy", "database": "kc"},
		NewScramClient("proxy", "db-pw", nil), schema, table)
	if berr := <-done; berr != nil {
		t.Fatalf("fake backend: %v", berr)
	}
	return empty, err
}

func TestProbeTableEmpty(t *testing.T) {
	t.Parallel()

	empty, err := runProbe(t, "public", "credential",
		`SELECT NOT EXISTS (SELECT 1 FROM "public"."credential")`,
		&pgproto3.DataRow{Values: [][]byte{[]byte("t")}})
	if err != nil || !empty {
		t.Fatalf("ProbeTableEmpty = %v, %v; want true, nil", empty, err)
	}
}

func TestProbeTablePopulated(t *testing.T) {
	t.Parallel()

	empty, err := runProbe(t, "", `cre"d`,
		`SELECT NOT EXISTS (SELECT 1 FROM "cre""d")`,
		&pgproto3.DataRow{Values: [][]byte{[]byte("f")}})
	if err != nil || empty {
		t.Fatalf("ProbeTableEmpty = %v, %v; want false, nil", empty, err)
	}
}

func TestProbeTableBackendError(t *testing.T) {
	t.Parallel()

	_, err := runProbe(t, "", "credential",
		`SELECT NOT EXISTS (SELECT 1 FROM "credential")`,
		&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42P01", Message: `relation "credential" does not exist`})
	if err == nil || !strings.Contains(err.Error(), "42P01") {
		t.Fatalf("ProbeTableEmpty err = %v, want the backend error", err)
	}
}

func TestProbeTableUnexpectedMessage(t *testing.T) {
	t.Parallel()

	_, err := runProbe(t, "", "credential",
		`SELECT NOT EXISTS (SELECT 1 FROM "credential")`,
		&pgproto3.CopyInResponse{})
	if err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("ProbeTableEmpty err = %v, want an unexpected-message error", err)
	}
}
