package tpertable

import (
	"fmt"
	"sort"

	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// TableKind distinguishes Object tables from Byte tables.
//
// Reference: Core Spec §3.2.5.1 "Kinds of Tables" and §5.1.4.2.16
// "table_kind".
type TableKind uint8

// Table kinds.
const (
	// TableKindObject is an Object table (rows keyed by UID, cells
	// keyed by column number).
	TableKindObject TableKind = 1
	// TableKindByte is a Byte table (flat byte array addressed by
	// offset and length).
	TableKindByte TableKind = 2
)

// String renders a TableKind.
func (k TableKind) String() string {
	switch k {
	case TableKindObject:
		return "Object"
	case TableKindByte:
		return "Byte"
	default:
		return "Unknown"
	}
}

// Column describes one column of an Object table.
type Column struct {
	Number uint16
	Name   string
	// IsUnique marks the column as part of the table's unique-value
	// constraint (Core Spec §3.2.5.4).
	IsUnique bool
	// Secret marks the column as hidden by SecretProtect. Get on
	// such a column returns zero-filled bytes unless the caller has
	// explicit permission (§5.3.2.8).
	Secret bool
}

// ObjectTable is a table whose rows are keyed by UID and whose
// cells are keyed by column number. Cell values are stored as raw
// byte slices; type enforcement is the caller's responsibility
// (method handlers validate before calling Set).
//
// Reference: Core Spec §3.2.5.1, §3.2.5.2.
type ObjectTable struct {
	TableUID  uid.UID
	TableName string
	Columns   []Column
	MaxRows   int // 0 = no limit
	rows      map[uid.UID]Row
	rowOrder  []uid.UID // insertion order for Next
}

// Row is a single row in an Object table, keyed by column number.
type Row map[uint16][]byte

// NewObjectTable creates an empty Object table with the given columns.
func NewObjectTable(u uid.UID, name string, cols []Column, maxRows int) *ObjectTable {
	return &ObjectTable{
		TableUID:  u,
		TableName: name,
		Columns:   cols,
		MaxRows:   maxRows,
		rows:      make(map[uid.UID]Row),
	}
}

// Kind returns TableKindObject.
func (t *ObjectTable) Kind() TableKind { return TableKindObject }

// RowCount returns the number of rows.
func (t *ObjectTable) RowCount() int { return len(t.rows) }

// HasRow reports whether a row with the given UID exists.
func (t *ObjectTable) HasRow(r uid.UID) bool {
	_, ok := t.rows[r]
	return ok
}

// InsertRow adds a new row with the given UID and initial cell values.
// It returns StatusInsufficientRows if MaxRows is reached, or
// StatusUniquenessConflict if the UID already exists.
func (t *ObjectTable) InsertRow(r uid.UID, cells Row) StatusCode {
	if _, exists := t.rows[r]; exists {
		return StatusUniquenessConflict
	}
	if t.MaxRows > 0 && len(t.rows) >= t.MaxRows {
		return StatusInsufficientRows
	}
	// Copy cells so the caller can't mutate our storage.
	cpy := make(Row, len(cells))
	for k, v := range cells {
		buf := make([]byte, len(v))
		copy(buf, v)
		cpy[k] = buf
	}
	t.rows[r] = cpy
	t.rowOrder = append(t.rowOrder, r)
	return StatusSuccess
}

// GetCell returns the raw value of a cell, or nil if the row/column
// does not exist.
func (t *ObjectTable) GetCell(r uid.UID, col uint16) ([]byte, bool) {
	row, ok := t.rows[r]
	if !ok {
		return nil, false
	}
	v, ok := row[col]
	return v, ok
}

// SetCell writes a raw value into a cell. The row must already exist;
// returns StatusInvalidParameter if not.
func (t *ObjectTable) SetCell(r uid.UID, col uint16, value []byte) StatusCode {
	row, ok := t.rows[r]
	if !ok {
		return StatusInvalidParameter
	}
	buf := make([]byte, len(value))
	copy(buf, value)
	row[col] = buf
	return StatusSuccess
}

// Next returns up to count row UIDs starting after the given UID (or
// from the beginning if from is the null UID). The order is the order
// in which rows were inserted.
//
// Reference: Core Spec §5.3.3.8 "Next (Table Method)".
func (t *ObjectTable) Next(from uid.UID, count int) []uid.UID {
	start := 0
	if !from.IsNull() {
		for i, u := range t.rowOrder {
			if u == from {
				start = i + 1
				break
			}
		}
	}
	end := start + count
	if end > len(t.rowOrder) {
		end = len(t.rowOrder)
	}
	if start >= len(t.rowOrder) {
		return nil
	}
	out := make([]uid.UID, end-start)
	copy(out, t.rowOrder[start:end])
	return out
}

// DeleteRow removes a row. Returns StatusInvalidParameter if the row
// does not exist.
func (t *ObjectTable) DeleteRow(r uid.UID) StatusCode {
	if _, ok := t.rows[r]; !ok {
		return StatusInvalidParameter
	}
	delete(t.rows, r)
	for i, u := range t.rowOrder {
		if u == r {
			t.rowOrder = append(t.rowOrder[:i], t.rowOrder[i+1:]...)
			break
		}
	}
	return StatusSuccess
}

// AllRows returns the UIDs of every row in insertion order.
func (t *ObjectTable) AllRows() []uid.UID {
	out := make([]uid.UID, len(t.rowOrder))
	copy(out, t.rowOrder)
	return out
}

// ColumnByNumber returns the Column with the given number, or nil.
func (t *ObjectTable) ColumnByNumber(n uint16) *Column {
	for i := range t.Columns {
		if t.Columns[i].Number == n {
			return &t.Columns[i]
		}
	}
	return nil
}

// ByteTable is a flat byte-array table addressed by offset and
// length.
//
// Reference: Core Spec §3.2.5.1 "Kinds of Tables".
type ByteTable struct {
	TableUID  uid.UID
	TableName string
	Data      []byte
}

// NewByteTable creates a ByteTable backed by a zero-filled slice of
// the given size.
func NewByteTable(u uid.UID, name string, size int) *ByteTable {
	return &ByteTable{TableUID: u, TableName: name, Data: make([]byte, size)}
}

// Kind returns TableKindByte.
func (t *ByteTable) Kind() TableKind { return TableKindByte }

// Read copies bytes from t.Data[offset:offset+len(buf)] into buf.
// Returns StatusInvalidParameter if the range is out of bounds.
func (t *ByteTable) Read(offset int, buf []byte) StatusCode {
	if offset < 0 || offset+len(buf) > len(t.Data) {
		return StatusInvalidParameter
	}
	copy(buf, t.Data[offset:])
	return StatusSuccess
}

// Write copies src into t.Data[offset:offset+len(src)].
// Returns StatusInvalidParameter if the range is out of bounds.
func (t *ByteTable) Write(offset int, src []byte) StatusCode {
	if offset < 0 || offset+len(src) > len(t.Data) {
		return StatusInvalidParameter
	}
	copy(t.Data[offset:], src)
	return StatusSuccess
}

// Size returns the current byte-table size.
func (t *ByteTable) Size() int { return len(t.Data) }

// String renders the table for diagnostics.
func (t *ObjectTable) String() string {
	return fmt.Sprintf("ObjectTable{%s %q rows=%d}", t.TableUID, t.TableName, len(t.rows))
}

// String renders the byte table for diagnostics.
func (t *ByteTable) String() string {
	return fmt.Sprintf("ByteTable{%s %q size=%d}", t.TableUID, t.TableName, len(t.Data))
}

// SortedColumns returns the table's columns sorted by Number.
func (t *ObjectTable) SortedColumns() []Column {
	cols := make([]Column, len(t.Columns))
	copy(cols, t.Columns)
	sort.Slice(cols, func(i, j int) bool { return cols[i].Number < cols[j].Number })
	return cols
}
