package wire

import (
	"fmt"
	"io"
	"strings"

	"github.com/jackc/pgproto3/v2"
)

// ProbeTableEmpty authenticates to the backend over conn and reports whether
// schema.table holds no rows. params must match the client connection being
// served (database, search_path) so the table resolves to the same relation.
// The caller owns conn and closes it.
func ProbeTableEmpty(conn io.ReadWriter, params map[string]string, scram *ScramClient, schema, table string) (bool, error) {
	frontend, err := AuthenticateDownstream(conn, params, scram)
	if err != nil {
		return false, err
	}
	if _, err = awaitReady(frontend); err != nil {
		return false, err
	}

	relation := quoteIdent(table)
	if schema != "" {
		relation = quoteIdent(schema) + "." + relation
	}
	if err = frontend.Send(&pgproto3.Query{String: "SELECT NOT EXISTS (SELECT 1 FROM " + relation + ")"}); err != nil {
		return false, fmt.Errorf("wire: send emptiness probe: %w", err)
	}
	rows, err := awaitReady(frontend)
	_ = frontend.Send(&pgproto3.Terminate{})
	if err != nil {
		return false, err
	}
	if len(rows) != 1 || len(rows[0].Values) != 1 {
		return false, fmt.Errorf("wire: emptiness probe of %s returned %d rows", relation, len(rows))
	}
	return string(rows[0].Values[0]) == "t", nil
}

// awaitReady reads backend messages up to ReadyForQuery, collecting DataRows
// and failing on an ErrorResponse or on any message a plain query does not
// produce.
func awaitReady(frontend *pgproto3.Frontend) ([]*pgproto3.DataRow, error) {
	var rows []*pgproto3.DataRow
	var backendErr error
	for {
		msg, err := frontend.Receive()
		if err != nil {
			return nil, fmt.Errorf("wire: receive: %w", err)
		}
		switch m := msg.(type) {
		case *pgproto3.DataRow:
			// Receive reuses the message; keep a copy.
			values := make([][]byte, len(m.Values))
			for i, v := range m.Values {
				values[i] = append([]byte(nil), v...)
			}
			rows = append(rows, &pgproto3.DataRow{Values: values})
		case *pgproto3.ErrorResponse:
			backendErr = fmt.Errorf("wire: backend error %s: %s", m.Code, m.Message)
		case *pgproto3.ReadyForQuery:
			return rows, backendErr
		case *pgproto3.RowDescription, *pgproto3.CommandComplete, *pgproto3.NoticeResponse,
			*pgproto3.ParameterStatus, *pgproto3.BackendKeyData:
		default:
			if backendErr == nil {
				backendErr = fmt.Errorf("wire: unexpected backend message %T", m)
			}
		}
	}
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
