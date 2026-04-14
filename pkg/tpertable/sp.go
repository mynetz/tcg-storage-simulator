package tpertable

import (
	"fmt"

	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// SP represents a Security Provider. It holds the SP's life-cycle
// state, its set of Object and Byte tables, and its ACL store.
//
// Reference: Core Spec §3.4.1 "General SP Guidelines".
type SP struct {
	// UID is the SP's unique identifier (a row in the Admin SP's SP
	// table).
	UID uid.UID

	// Name is the human-readable SP name (e.g. "Admin", "Locking").
	Name string

	// Life is the current life-cycle state.
	Life LifeCycle

	// objectTables is keyed by the table UID.
	objectTables map[uid.UID]*ObjectTable

	// byteTables is keyed by the table UID.
	byteTables map[uid.UID]*ByteTable

	// ACLs is the AccessControl ACL store for this SP.
	ACLs *ACLStore
}

// NewSP creates an SP with the given identity and life-cycle state.
func NewSP(u uid.UID, name string, life LifeCycle) *SP {
	return &SP{
		UID:          u,
		Name:         name,
		Life:         life,
		objectTables: make(map[uid.UID]*ObjectTable),
		byteTables:   make(map[uid.UID]*ByteTable),
		ACLs:         NewACLStore(),
	}
}

// AddObjectTable registers an Object table with the SP.
func (sp *SP) AddObjectTable(t *ObjectTable) {
	sp.objectTables[t.TableUID] = t
}

// AddByteTable registers a Byte table with the SP.
func (sp *SP) AddByteTable(t *ByteTable) {
	sp.byteTables[t.TableUID] = t
}

// ObjectTable returns the named Object table, or nil.
func (sp *SP) ObjectTable(u uid.UID) *ObjectTable {
	return sp.objectTables[u]
}

// ByteTable returns the named Byte table, or nil.
func (sp *SP) ByteTable(u uid.UID) *ByteTable {
	return sp.byteTables[u]
}

// ObjectTables returns all Object tables in no guaranteed order.
func (sp *SP) ObjectTables() []*ObjectTable {
	out := make([]*ObjectTable, 0, len(sp.objectTables))
	for _, t := range sp.objectTables {
		out = append(out, t)
	}
	return out
}

// ByteTables returns all Byte tables in no guaranteed order.
func (sp *SP) ByteTables() []*ByteTable {
	out := make([]*ByteTable, 0, len(sp.byteTables))
	for _, t := range sp.byteTables {
		out = append(out, t)
	}
	return out
}

// GateMethod returns StatusSuccess if the SP's current life-cycle
// state permits method invocations, or the appropriate status code
// to reject the invocation.
func (sp *SP) GateMethod() StatusCode {
	return sp.Life.GateStatus()
}

// String renders the SP for diagnostics.
func (sp *SP) String() string {
	return fmt.Sprintf("SP{%s %q %s tables=%d+%d}",
		sp.UID, sp.Name, sp.Life,
		len(sp.objectTables), len(sp.byteTables))
}
