package tper

import (
	"bytes"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// grant holds the columns that the satisfied ACEs of an ACL grant to a
// method: all columns, or those in the set.
//
// Ref: Core Spec §5.3.2.9.5; §5.3.4.2.2; §5.3.4.2.6.
type grant struct {
	all     bool
	columns map[uint64]bool
}

// permits tells whether the grant includes a column.
//
// Parameters:
//   - col: the column number.
func (g grant) permits(col uint64) bool {
	return g.all || g.columns[col]
}

// authorize decides whether a session may invoke a method.
//
// Parameters:
//   - s: the session.
//   - invokingID: what the method is invoked on: ThisSP, a table or an
//     object.
//   - methodID: the method.
//
// Returns the columns that the satisfied ACEs grant, and false if the
// method may not be invoked: when the SP's AccessControl table has no
// association for the method on invokingID, or when no ACE of its ACL is
// satisfied. The method then fails with NOT_AUTHORIZED.
//
// An ACL permits a method if any of its ACEs is satisfied, and the
// columns it grants are those of all satisfied ACEs together: Pyrite
// lists alternative ACEs in one ACL, and Set changes columns that
// different ACEs of the ACL grant (TCG Storage Opal Family Test Cases
// v1.02, UCT-06 and UCT-07).
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.4.2; §5.1.5.2; §5.3.4.3.
func (t *TPer) authorize(s *session, invokingID [8]byte, methodID uid.MethodID) (grant, bool) {
	ac, ok := s.sp.access[association{invokingID: invokingID, methodID: methodID}]
	if !ok {
		return grant{}, false
	}
	return t.satisfied(s, ac.acl)
}

// satisfied evaluates an ACL in a session.
//
// Parameters:
//   - s: the session.
//   - acl: the ACEs of the ACL.
//
// Returns the columns that the satisfied ACEs grant, and whether any ACE
// is satisfied. An empty ACL is never satisfied (Core Spec §5.3.4.3).
//
// The caller holds t.mu.
//
// Ref: Core Spec §5.3.2.9; §5.3.4.3.
func (t *TPer) satisfied(s *session, acl []uid.RowUID) (grant, bool) {
	aces := s.sp.table(uid.Base_ACETable)
	g := grant{columns: map[uint64]bool{}}
	ok := false
	for _, id := range acl {
		ace := aces.row(id)
		if ace == nil || !t.evaluate(s, ace.cells[schema.ACEBooleanExpr].(list)) {
			continue
		}
		ok = true
		columns := ace.cells[schema.ACEColumns].(list)
		if len(columns) == 0 {
			g.all = true
		}
		for _, c := range columns {
			g.columns[c.(uint64)] = true
		}
	}
	return g, ok
}

// evaluate evaluates the Boolean expression of an ACE in a session.
//
// Parameters:
//   - s: the session.
//   - expr: the expression, a postfix list of authorities, which are True
//     if authenticated in the session, and the operators And, Or and Not.
//
// Returns the value of the expression. An expression that leaves other
// than one value is False, as is an empty one (Core Spec §5.3.4.3.3).
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.4.2.1; §5.1.3.3; §5.3.4.3.2, Table 210.
func (t *TPer) evaluate(s *session, expr list) bool {
	authorityName := uid.TypeAuthorityObjectRef.HalfUID()
	var stack []bool
	for _, e := range expr {
		n := e.(named)
		if bytes.Equal(n.name.([]byte), authorityName[:]) {
			stack = append(stack, t.authenticated(s, uid.AuthorityObjectUID(n.value.([]byte))))
			continue
		}
		op := schema.BooleanACE(n.value.(uint64))
		if op == schema.BooleanACENot {
			if len(stack) < 1 {
				return false
			}
			stack[len(stack)-1] = !stack[len(stack)-1]
			continue
		}
		if len(stack) < 2 {
			return false
		}
		a, b := stack[len(stack)-2], stack[len(stack)-1]
		stack = stack[:len(stack)-2]
		if op == schema.BooleanACEAnd {
			stack = append(stack, a && b)
		} else {
			stack = append(stack, a || b)
		}
	}
	return len(stack) == 1 && stack[0]
}

// authenticated tells whether an authority is authenticated in a session.
//
// Parameters:
//   - s: the session.
//   - a: the authority.
//
// Anybody is always authenticated. An individual authority is
// authenticated once StartSession or Authenticate authenticates it. A
// class authority is authenticated with any of its members, and with any
// member of a class that is its member, as classes nest one level deep.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.4.2.2; §5.3.4.1.2; §5.3.4.1.2.1.
func (t *TPer) authenticated(s *session, a uid.AuthorityObjectUID) bool {
	if a == uid.AuthorityAnybody || slices.Contains(s.authorities, a) {
		return true
	}
	var null uid.AuthorityObjectUID
	authorities := s.sp.table(uid.AuthorityTable)
	class := func(id uid.AuthorityObjectUID) uid.AuthorityObjectUID {
		r := authorities.row(id)
		if r == nil {
			return null
		}
		return uid.AuthorityObjectUID(r.cells[schema.AuthorityClass].([]byte))
	}
	for _, m := range s.authorities {
		for c, level := class(m), 0; c != null && level < 2; c, level = class(c), level+1 {
			if c == a {
				return true
			}
		}
	}
	return false
}
