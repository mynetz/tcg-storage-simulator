package tper

import (
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// securityProvider is an SP of the TPer.
//
// Ref: Core Spec §4 "Security Providers".
type securityProvider struct {
	// uid is the UID of the SP's object in the Admin SP's SP table,
	// which StartSession names in its SPID parameter.
	uid uid.SPID
	// tables holds the tables of the SP in the order of their UIDs.
	tables []*table
	// access holds the associations of the SP's AccessControl table by
	// what they control: which methods may be invoked on the SP, its
	// tables and objects, and by which authorities. The table itself
	// holds no rows, as hosts cannot read them with Get or Next.
	access map[association]accessControl
}

// association names a row of an AccessControl table: the method that it
// controls, and what the method is invoked on.
//
// Ref: Core Spec §5.3.2.7.2, §5.3.2.7.3; §5.3.4.3.
type association struct {
	// invokingID is the UID of the SP (ThisSP), table or object.
	invokingID [8]byte
	// methodID is the UID of the method.
	methodID uid.MethodID
}

// accessControl holds the access control lists of a row of an
// AccessControl table.
//
// Ref: Core Spec §5.3.2.7, Table 175.
type accessControl struct {
	// acl holds the ACEs that permit the method: the ACL column.
	acl []uid.RowUID
	// getACLACL holds the ACEs that permit GetACL to read the ACL.
	getACLACL []uid.RowUID
}

// factorySPs returns the SPs of a Pyrite TPer in their Original Factory
// State.
//
// Parameters:
//   - p: the profile of the drive.
//
// Returns the Admin SP, which is Manufactured, and the Locking SP, which
// is Manufactured-Inactive until Activate turns it on. Pyrite lets the
// Locking SP be created in manufacturing or later; the TPer creates it in
// manufacturing, as the SP table of the Admin SP lists it. The Locking SP
// has no tables yet, as sessions cannot be opened to it before Activate.
//
// Ref: Pyrite SSC v2.01 §4.2.3.3, Table 27; §5.2.2.
func factorySPs(p Profile) []*securityProvider {
	return []*securityProvider{
		newAdminSP(p),
		{uid: uid.LockingSP},
	}
}

// adminSP returns the Admin SP.
//
// The caller holds t.mu.
func (t *TPer) adminSP() *securityProvider {
	return t.sps[0]
}

// findSP returns the SP with a UID.
//
// Parameters:
//   - id: the UID of the SP's object in the SP table.
//
// Returns the SP, or nil if the TPer has no SP with that UID.
//
// The caller holds t.mu.
func (t *TPer) findSP(id uid.SPID) *securityProvider {
	for _, sp := range t.sps {
		if sp.uid == id {
			return sp
		}
	}
	return nil
}

// lifeCycle returns the life cycle state of an SP, which the Admin SP's
// SP table records.
//
// Parameters:
//   - sp: the SP.
//
// The caller holds t.mu.
//
// Ref: Core Spec §5.4.2.4; Pyrite SSC v2.01 §4.2.3.3, Table 27; §5.2.3.
func (t *TPer) lifeCycle(sp *securityProvider) schema.LifeCycleState {
	r := t.adminSP().table(uid.Admin_SPTable).row(sp.uid)
	return schema.LifeCycleState(r.cells[schema.SPLifeCycleState].(uint64))
}

// addTable adds a table to the SP.
//
// Parameters:
//   - t: the table, whose UID the SP does not have yet.
func (sp *securityProvider) addTable(t *table) {
	i, _ := slices.BinarySearchFunc(sp.tables, t.uid, compareTable)
	sp.tables = slices.Insert(sp.tables, i, t)
}

// table returns a table of the SP.
//
// Parameters:
//   - id: the UID of the table.
//
// Returns the table, or nil if the SP has no table with that UID.
func (sp *securityProvider) table(id uid.TableUID) *table {
	i, ok := slices.BinarySearchFunc(sp.tables, id, compareTable)
	if !ok {
		return nil
	}
	return sp.tables[i]
}

// object returns an object of the SP.
//
// Parameters:
//   - id: the UID of the object.
//
// Returns the object and its table, or nil and nil if the SP has no such
// object. An object belongs to the table whose UID begins with the same
// four bytes (Core Spec §3.2.5.3 a).
func (sp *securityProvider) object(id [8]byte) (*row, *table) {
	t := sp.table(uid.TableUID{id[0], id[1], id[2], id[3]})
	if t == nil {
		return nil, nil
	}
	r := t.row(id)
	if r == nil {
		return nil, nil
	}
	return r, t
}

// compareTable orders tables by UID.
func compareTable(t *table, id uid.TableUID) int {
	return compareUID(t.uid, id)
}

// allow adds a row to the SP's AccessControl table.
//
// Parameters:
//   - invokingID: the SP (ThisSP), table or object that the method is
//     invoked on.
//   - methodID: the method.
//   - acl: the ACEs that permit the method, any one of which suffices.
//
// GetACL reads the ACL for any authority, as Pyrite preconfigures
// ACE_Anybody in the GetACLACL column of every row.
//
// Ref: Core Spec §5.3.2.7; Pyrite SSC v2.01 §4.2.1.5, Table 20.
func (sp *securityProvider) allow(invokingID [8]byte, methodID uid.MethodID, acl ...uid.RowUID) {
	sp.access[association{invokingID: invokingID, methodID: methodID}] = accessControl{
		acl:       acl,
		getACLACL: []uid.RowUID{uid.ACE_Anybody},
	}
}
