package tper

import "testing"

// TestValueTypes checks values against the kinds of types that columns
// have.
//
// Ref: Core Spec §5.1.1; §5.1.2; §5.1.3.2, §5.1.3.3, §5.1.3.27,
// §5.1.3.75.
func TestValueTypes(t *testing.T) {
	authority := named{name: []byte{0x00, 0x00, 0x0C, 0x05}, value: make([]byte, 8)}
	or := named{name: []byte{0x00, 0x00, 0x04, 0x0E}, value: uint64(1)}
	tests := []struct {
		name  string
		typ   valueType
		v     any
		valid bool
	}{
		{"boolean 0", typeBoolean, uint64(0), true},
		{"boolean 1", typeBoolean, uint64(1), true},
		{"boolean 0xAAAA", typeBoolean, uint64(0xAAAA), false},
		{"boolean as bytes", typeBoolean, []byte{1}, false},
		{"table_kind 0", typeTableKind, uint64(0), false},
		{"table_kind 2", typeTableKind, uint64(2), true},
		{"uinteger_4 2^32 - 1", typeUinteger4, uint64(1<<32 - 1), true},
		{"uinteger_4 2^32", typeUinteger4, uint64(1 << 32), false},
		{"uid", typeUID, make([]byte, 8), true},
		{"uid of 7 bytes", typeUID, make([]byte, 7), false},
		{"empty password", typePassword, []byte{}, true},
		{"password of 32 bytes", typePassword, make([]byte, 32), true},
		{"password of 33 bytes", typePassword, make([]byte, 33), false},
		{"password as uinteger", typePassword, uint64(0), false},
		{"SSC", typeSSC, list{[]byte("Pyrite")}, true},
		{"SSC of a uinteger", typeSSC, list{uint64(1)}, false},
		{"SSC as bytes", typeSSC, []byte("Pyrite"), false},
		{"empty ACE_columns", typeACEColumns, list{}, true},
		{"ACE_columns", typeACEColumns, list{uint64(0), uint64(3)}, true},
		{"ACE_columns twice the same", typeACEColumns, list{uint64(3), uint64(3)}, false},
		{"AC_element", typeACElement, list{authority, authority, or}, true},
		{"AC_element with an unknown option", typeACElement, list{named{name: []byte{0, 0, 0, 1}, value: uint64(1)}}, false},
		{"AC_element with a short authority", typeACElement, list{named{name: authority.name, value: []byte{1}}}, false},
		{"AC_element with operator 3", typeACElement, list{named{name: or.name, value: uint64(3)}}, false},
		{"AC_element with a uinteger name", typeACElement, list{named{name: uint64(0), value: uint64(1)}}, false},
		{"table_or_object_ref to an object", typeTableOrObjectRef, named{name: []byte{0x00, 0x00, 0x0F, 0x02}, value: make([]byte, 8)}, true},
		{"table_or_object_ref to a table", typeTableOrObjectRef, named{name: []byte{0x00, 0x00, 0x0F, 0x03}, value: make([]byte, 8)}, true},
		{"table_or_object_ref without its option", typeTableOrObjectRef, make([]byte, 8), false},
		{"date", typeDate, list{named{uint64(0), uint64(2026)}, named{uint64(1), uint64(12)}, named{uint64(2), uint64(4)}}, true},
		{"date without a day", typeDate, list{named{uint64(0), uint64(2026)}, named{uint64(1), uint64(12)}}, true},
		{"date in the wrong order", typeDate, list{named{uint64(1), uint64(12)}, named{uint64(0), uint64(2026)}}, false},
		{"date with month 13", typeDate, list{named{uint64(1), uint64(13)}}, false},
		{"date with a fourth component", typeDate, list{named{uint64(3), uint64(1)}}, false},
	}
	for _, tc := range tests {
		if got := tc.typ.check(tc.v); got != tc.valid {
			t.Errorf("%s: check = %t, want %t", tc.name, got, tc.valid)
		}
	}
}
