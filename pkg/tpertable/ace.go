package tpertable

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// ACEExpr is a boolean expression tree over authority UIDs, used in
// the ACE table's BooleanExpr column. The evaluator returns true if
// the expression is satisfied by the set of currently authenticated
// authorities.
//
// Reference: Core Spec §3.4.2.3 "ACEs and ACLs" and §5.3.2.9 "ACE".
type ACEExpr interface {
	// Eval returns true if the expression is satisfied by the given
	// set of authenticated authority UIDs.
	Eval(authed map[uid.UID]bool) bool
}

// ACEAuthority is a leaf: true if the given authority UID is in the
// authenticated set.
type ACEAuthority struct {
	Authority uid.UID
}

// Eval returns true if a.Authority is authenticated.
func (a ACEAuthority) Eval(authed map[uid.UID]bool) bool {
	return authed[a.Authority]
}

// ACEAnd requires all children to evaluate true.
type ACEAnd struct {
	Children []ACEExpr
}

// Eval returns true if every child is true.
func (a ACEAnd) Eval(authed map[uid.UID]bool) bool {
	for _, c := range a.Children {
		if !c.Eval(authed) {
			return false
		}
	}
	return true
}

// ACEOr requires at least one child to evaluate true.
type ACEOr struct {
	Children []ACEExpr
}

// Eval returns true if any child is true.
func (a ACEOr) Eval(authed map[uid.UID]bool) bool {
	for _, c := range a.Children {
		if c.Eval(authed) {
			return true
		}
	}
	return false
}

// ACETrue is an expression that always evaluates to true. Useful as
// the ACE for methods accessible by "Anybody".
type ACETrue struct{}

// Eval always returns true.
func (ACETrue) Eval(map[uid.UID]bool) bool { return true }

// ACL is the access control list for a (InvokingUID, MethodUID) pair.
// Access is granted if **any** ACE in the list evaluates true.
//
// Reference: Core Spec §3.4.2.3.
type ACL struct {
	InvokingUID uid.UID
	MethodUID   uid.UID
	ACEs        []ACEExpr
}

// Allows reports whether the given set of authenticated authorities
// satisfies at least one ACE in the list.
func (a ACL) Allows(authed map[uid.UID]bool) bool {
	for _, ace := range a.ACEs {
		if ace.Eval(authed) {
			return true
		}
	}
	return false
}

// ACLStore indexes ACLs by (InvokingUID, MethodUID). This is the
// in-memory mirror of an SP's AccessControl table.
//
// Reference: Core Spec §5.3.2.7 "AccessControl".
type ACLStore struct {
	entries map[aclKey]ACL
}

type aclKey struct {
	Invoking uid.UID
	Method   uid.UID
}

// NewACLStore creates an empty ACLStore.
func NewACLStore() *ACLStore {
	return &ACLStore{entries: make(map[aclKey]ACL)}
}

// Add registers an ACL.
func (s *ACLStore) Add(acl ACL) {
	k := aclKey{Invoking: acl.InvokingUID, Method: acl.MethodUID}
	s.entries[k] = acl
}

// Lookup returns the ACL for the given pair, and whether it exists.
func (s *ACLStore) Lookup(invoking, method uid.UID) (ACL, bool) {
	acl, ok := s.entries[aclKey{Invoking: invoking, Method: method}]
	return acl, ok
}

// CheckAccess evaluates the ACL for (invoking, method) against the
// authenticated set. Returns StatusSuccess if access is granted, or
// StatusNotAuthorized otherwise.
func (s *ACLStore) CheckAccess(invoking, method uid.UID, authed map[uid.UID]bool) StatusCode {
	acl, ok := s.entries[aclKey{Invoking: invoking, Method: method}]
	if !ok {
		return StatusNotAuthorized
	}
	if acl.Allows(authed) {
		return StatusSuccess
	}
	return StatusNotAuthorized
}
