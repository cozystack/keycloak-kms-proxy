package rewrite

import (
	"errors"
	"testing"
)

func TestNoOpWrite(t *testing.T) {
	t.Parallel()

	cases := []struct{ in, want string }{
		{
			`UPDATE public.credential SET secret_data = concat('{', value, '}') WHERE type = 'password' OR type = $1`,
			`UPDATE public.credential SET secret_data = concat('{', value, '}') WHERE false AND (type = 'password' OR type = $1)`,
		},
		{
			`UPDATE credential SET secret_data = 'x'`,
			`UPDATE credential SET secret_data = 'x' WHERE false`,
		},
		{
			`DELETE FROM credential WHERE secret_data = 'x' RETURNING id`,
			`DELETE FROM credential WHERE false AND secret_data = 'x' RETURNING id`,
		},
	}
	for _, tc := range cases {
		got, err := NoOpWrite(tc.in)
		if err != nil {
			t.Fatalf("NoOpWrite(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("NoOpWrite(%q)\n got  %s\n want %s", tc.in, got, tc.want)
		}
	}
}

func TestNoOpWriteRefusesUnprovableStatements(t *testing.T) {
	t.Parallel()

	for _, sql := range []string{
		`WITH changed AS (UPDATE user_entity SET email = 'x' WHERE id = 'u1' RETURNING id) UPDATE credential SET secret_data = 'y'`,
		`WITH ids AS (SELECT id FROM credential) DELETE FROM credential WHERE id IN (SELECT id FROM ids)`,
		`INSERT INTO credential (id, secret_data) VALUES ('c1', 'x')`,
		`UPDATE credential SET secret_data = 'x'; UPDATE credential SET secret_data = 'y'`,
	} {
		if _, err := NoOpWrite(sql); !errors.Is(err, ErrNotNoOpable) {
			t.Errorf("NoOpWrite(%q) err = %v, want ErrNotNoOpable", sql, err)
		}
	}
}
