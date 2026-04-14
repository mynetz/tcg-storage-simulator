package tpertable

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// Builder is a fluent interface for populating a TPer with SPs,
// tables, rows and ACLs. SSC packages (pyrite, opalite, opal230)
// call Builder methods during simulator startup.
type Builder struct {
	tper *TPer
	sp   *SP // current SP being built
}

// NewBuilder creates a Builder that targets the given TPer.
func NewBuilder(tper *TPer) *Builder {
	return &Builder{tper: tper}
}

// AddSP adds and selects a new SP. Subsequent table/row/ACL calls
// apply to this SP until the next AddSP.
func (b *Builder) AddSP(u uid.UID, name string, life LifeCycle) *Builder {
	sp := NewSP(u, name, life)
	b.tper.AddSP(sp)
	b.sp = sp
	return b
}

// SelectSP switches the builder to an already-registered SP.
func (b *Builder) SelectSP(u uid.UID) *Builder {
	b.sp = b.tper.SP(u)
	return b
}

// AddObjectTable adds an Object table to the current SP.
func (b *Builder) AddObjectTable(u uid.UID, name string, cols []Column, maxRows int) *Builder {
	t := NewObjectTable(u, name, cols, maxRows)
	b.sp.AddObjectTable(t)
	return b
}

// AddByteTable adds a Byte table to the current SP.
func (b *Builder) AddByteTable(u uid.UID, name string, size int) *Builder {
	t := NewByteTable(u, name, size)
	b.sp.AddByteTable(t)
	return b
}

// InsertRow inserts a row into the named Object table of the current
// SP. Panics if the table does not exist (this is a build-time error,
// not a runtime one).
func (b *Builder) InsertRow(tableUID uid.UID, rowUID uid.UID, cells Row) *Builder {
	t := b.sp.ObjectTable(tableUID)
	if t == nil {
		panic("tpertable.Builder: InsertRow on non-existent table " + tableUID.String())
	}
	if sc := t.InsertRow(rowUID, cells); sc != StatusSuccess {
		panic("tpertable.Builder: InsertRow " + rowUID.String() + " → " + sc.String())
	}
	return b
}

// AddACL adds an ACL entry to the current SP's ACL store.
func (b *Builder) AddACL(invoking, method uid.UID, aces ...ACEExpr) *Builder {
	b.sp.ACLs.Add(ACL{
		InvokingUID: invoking,
		MethodUID:   method,
		ACEs:        aces,
	})
	return b
}

// TPer returns the populated TPer.
func (b *Builder) TPer() *TPer {
	return b.tper
}

// CurrentSP returns the SP currently selected by the builder.
func (b *Builder) CurrentSP() *SP {
	return b.sp
}
