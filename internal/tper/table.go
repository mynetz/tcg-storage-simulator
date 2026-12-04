package tper

import (
	"bytes"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// column is a column of an object table.
//
// Ref: Core Spec §3.2.1.1; §3.2.5.
type column struct {
	// name is the name that the specifications give the column.
	name string
	// typ is the type of the column's values.
	typ valueType
}

// table is a table of an SP.
//
// An object table has columns, the same for every row, and rows, its
// objects, which methods address by their UIDs. A table is created with
// its SP and keeps its columns and rows, as Pyrite does not let hosts
// create or delete tables or rows (Pyrite SSC §2.5).
//
// Ref: Core Spec §3.2.5 "Tables"; Pyrite SSC v2.01 §2.5.
type table struct {
	// uid is the UID of the table itself, which ends in four zero bytes.
	uid uid.TableUID
	// name is the name of the table, which its row in the Table table
	// holds.
	name string
	// kind tells object tables from byte tables.
	kind schema.Kind
	// columns describes the columns of an object table, indexed by
	// column number.
	columns []column
	// rows holds the objects of an object table in the order of their
	// UIDs, in which Next returns them.
	rows []*row
}

// row is a row of an object table: an object.
//
// Ref: Core Spec §3.2.5.2 "Objects".
type row struct {
	// uid is the UID of the object.
	uid uid.RowUID
	// cells holds the values of the object's cells, indexed by column
	// number: a uint64, a []byte, a list or a named value, or nil for a
	// cell without a value.
	cells []any
}

// newObjectTable returns an object table without rows.
//
// Parameters:
//   - id: the UID of the table.
//   - name: the name of the table.
//   - columns: the columns, indexed by column number.
func newObjectTable(id uid.TableUID, name string, columns []column) *table {
	return &table{uid: id, name: name, kind: schema.KindObject, columns: columns}
}

// add adds an object to an object table.
//
// Parameters:
//   - id: the UID of the object, which begins with the first four bytes of
//     the table's UID (Core Spec §3.2.5.3) and is not in the table yet.
//   - cells: the values of the object's cells by column number, each of
//     the column's type. The other cells have no value.
//
// Returns the object.
func (t *table) add(id uid.RowUID, cells map[int]any) *row {
	r := &row{uid: id, cells: make([]any, len(t.columns))}
	for col, v := range cells {
		r.cells[col] = v
	}
	i, _ := slices.BinarySearchFunc(t.rows, id, compareRow)
	t.rows = slices.Insert(t.rows, i, r)
	return r
}

// row returns an object of the table.
//
// Parameters:
//   - id: the UID of the object.
//
// Returns the object, or nil if the table has no object with the UID or
// is nil, as the table that an SP lacks is.
func (t *table) row(id [8]byte) *row {
	if t == nil {
		return nil
	}
	i, ok := slices.BinarySearchFunc(t.rows, uid.RowUID(id), compareRow)
	if !ok {
		return nil
	}
	return t.rows[i]
}

// compareRow orders objects by UID.
func compareRow(r *row, id uid.RowUID) int {
	return compareUID(r.uid, id)
}

// compareUID orders UIDs as byte sequences.
//
// Returns -1, 0 or +1 if a is less than, equal to or greater than b.
func compareUID[T ~[8]byte](a, b T) int {
	return bytes.Compare(a[:], b[:])
}

// descriptor returns the UID of a table's row in the Table table, its
// table descriptor object.
//
// Ref: Core Spec §3.2.5.3 b i.
func (t *table) descriptor() uid.RowUID {
	return uid.Base_TableRowForTable(t.uid)
}

// tableTable returns the Table table of an SP, which has a row for each
// table of the SP, itself included.
//
// Parameters:
//   - tables: the other tables of the SP.
//
// The rows hold the values that Pyrite gives them: the UID, the name and
// the kind of each table, and granularities of 0 for object tables. The
// other columns are (N) in Pyrite and hold no value.
//
// Ref: Core Spec §5.3.2.3, Table 171; Pyrite SSC v2.01 §4.2.1.3, Table 18;
// §5.3.1, Table 45.
func tableTable(tables []*table) *table {
	t := newObjectTable(uid.Base_TableTable, "Table", tableColumns)
	for _, d := range append([]*table{t}, tables...) {
		id := d.descriptor()
		t.add(id, map[int]any{
			schema.TableUID:                          id[:],
			schema.TableName:                         []byte(d.name),
			schema.TableKind:                         uint64(d.kind),
			schema.TableMandatoryWriteGranularity:    uint64(0),
			schema.TableRecommendedAccessGranularity: uint64(0),
		})
	}
	return t
}
