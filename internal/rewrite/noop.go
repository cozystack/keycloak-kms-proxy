package rewrite

import (
	"errors"
	"fmt"

	pg "github.com/pganalyze/pg_query_go/v6"
)

// ErrNotNoOpable means a statement cannot be rewritten into one that is
// guaranteed to change no rows.
var ErrNotNoOpable = errors.New("rewrite: statement cannot be made a no-op")

// NoOpWrite rewrites a single UPDATE or DELETE so that it matches no rows:
// the WHERE clause becomes `false AND (<original>)`. The original condition
// stays so every $n the client binds is still referenced; the planner folds
// the conjunction to a constant false and evaluates none of it. Statements
// with a WITH clause are refused because a data-modifying CTE runs whatever
// the outer WHERE says.
func NoOpWrite(sql string) (string, error) {
	tree, err := pg.Parse(sql)
	if err != nil {
		return "", fmt.Errorf("rewrite: parse: %w", err)
	}
	stmts := tree.GetStmts()
	if len(stmts) != 1 {
		return "", fmt.Errorf("%w: %d statements", ErrNotNoOpable, len(stmts))
	}
	node := stmts[0].GetStmt()
	switch {
	case node.GetUpdateStmt() != nil:
		upd := node.GetUpdateStmt()
		if upd.GetWithClause() != nil {
			return "", fmt.Errorf("%w: WITH clause", ErrNotNoOpable)
		}
		upd.WhereClause = falseAnd(upd.GetWhereClause())
	case node.GetDeleteStmt() != nil:
		del := node.GetDeleteStmt()
		if del.GetWithClause() != nil {
			return "", fmt.Errorf("%w: WITH clause", ErrNotNoOpable)
		}
		del.WhereClause = falseAnd(del.GetWhereClause())
	default:
		return "", fmt.Errorf("%w: not an UPDATE or DELETE", ErrNotNoOpable)
	}
	out, err := pg.Deparse(tree)
	if err != nil {
		return "", fmt.Errorf("rewrite: deparse: %w", err)
	}
	return out, nil
}

func falseAnd(where *pg.Node) *pg.Node {
	f := &pg.Node{Node: &pg.Node_AConst{AConst: &pg.A_Const{Val: &pg.A_Const_Boolval{Boolval: &pg.Boolean{Boolval: false}}}}}
	if where == nil {
		return f
	}
	return pg.MakeBoolExprNode(pg.BoolExprType_AND_EXPR, []*pg.Node{f, where}, -1)
}
