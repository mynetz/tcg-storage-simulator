package tper

import (
	"math"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// valueType is the type of a column, or of the elements of a list type:
// the values that a cell of the column may hold.
//
// Values are those that parseCall returns: uint64 for unsigned integers,
// []byte for byte sequences, list for lists and named for named values.
// The TPer checks the values that Set writes against the types of their
// columns.
//
// Ref: Core Spec §3.2.1.4; §5.1.1 "Column Types Overview"; §5.1.2;
// §5.1.3.
type valueType interface {
	// check reports whether a value belongs to the type.
	check(v any) bool
}

// uintegerType is an unsigned integer type, or an enumeration, which is
// an unsigned integer in a range: the values from min to max.
//
// Ref: Core Spec §5.1.1 b; §5.1.2 a and b.
type uintegerType struct {
	min, max uint64
}

func (t uintegerType) check(v any) bool {
	n, ok := v.(uint64)
	return ok && n >= t.min && n <= t.max
}

// bytesType is a byte sequence type: bytes of a fixed size if min and max
// are the same, max_bytes, a sequence of up to max bytes, otherwise.
//
// Ref: Core Spec §5.1.1 c and d.
type bytesType struct {
	min, max int
}

func (t bytesType) check(v any) bool {
	b, ok := v.([]byte)
	return ok && len(b) >= t.min && len(b) <= t.max
}

// listType is a List_Type: a list of values of the element type, of any
// length, as the types of the Core Spec that the TPer uses leave the
// length to the implementation.
//
// Ref: Core Spec §5.1.1 "List_Type"; §5.1.2 d.
type listType struct {
	elem valueType
}

func (t listType) check(v any) bool {
	l, ok := v.(list)
	return ok && !slices.ContainsFunc(l, func(e any) bool { return !t.elem.check(e) })
}

// setType is a Set_Type: a list of distinct values of the element type,
// an enumeration.
//
// Ref: Core Spec §5.1.1 "Set_Type"; §5.1.2 i.
type setType struct {
	elem uintegerType
}

func (t setType) check(v any) bool {
	l, ok := v.(list)
	if !ok {
		return false
	}
	seen := make(map[uint64]bool, len(l))
	for _, e := range l {
		n, ok := e.(uint64)
		if !ok || !t.elem.check(n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// alternativeType is an Alternative_Type, a value of one of several
// types. The value is a named value: the name is the half UID of the
// option's type, the last four bytes of its UID, and the value is of
// that type. The map holds the type of each option by its half UID.
//
// Ref: Core Spec §5.1.1 "Alternative_Type"; §5.1.2 c.
type alternativeType map[[4]byte]valueType

func (t alternativeType) check(v any) bool {
	n, ok := v.(named)
	if !ok {
		return false
	}
	name, ok := n.name.([]byte)
	if !ok || len(name) != 4 {
		return false
	}
	opt, ok := t[[4]byte(name)]
	return ok && opt.check(n.value)
}

// structType is a Struct_Type: a list of named values, its components,
// whose names are uintegers. A component may be omitted; those present
// appear in the order of the struct. The slice holds the type of each
// component, indexed by its name.
//
// Ref: Core Spec §5.1.1 "Struct_Type"; §5.1.2 h.
type structType []valueType

func (t structType) check(v any) bool {
	l, ok := v.(list)
	if !ok {
		return false
	}
	next := uint64(0)
	for _, e := range l {
		n, ok := e.(named)
		if !ok {
			return false
		}
		name, ok := n.name.(uint64)
		if !ok || name < next || name >= uint64(len(t)) || !t[name].check(n.value) {
			return false
		}
		next = name + 1
	}
	return true
}

// The types of the columns of the Admin SP's tables, as the Core Spec and
// Pyrite define them. Types that differ only in what they mean share a
// variable: the references to objects and tables, for example, all hold 8
// bytes. A reference is checked for its size, not for the table or object
// it references, which Core requires of some reference types (§5.1.3.13,
// §5.1.3.26); none of the Admin SP's ACEs grants Set on such a column.
var (
	typeUID          = bytesType{8, 8}                          // Ref: Core Spec §5.1.3.81 "uid"
	typeName         = bytesType{0, 32}                         // Ref: Core Spec §5.1.3.60 "name"
	typePassword     = bytesType{0, maxPasswordSize}            // Ref: Core Spec §5.1.3.63 "password"
	typeBytes4       = bytesType{4, 4}                          // Ref: Core Spec §5.1.3.15 "bytes_4"
	typeBytes12      = bytesType{12, 12}                        // Ref: Core Spec §5.1.3.16 "bytes_12"
	typeUinteger2    = uintegerType{0, math.MaxUint16}          // Ref: Core Spec §5.1.3.85 "uinteger_2"
	typeUinteger4    = uintegerType{0, math.MaxUint32}          // Ref: Core Spec §5.1.3.93 "uinteger_4"
	typeUinteger8    = uintegerType{0, math.MaxUint64}          // Ref: Core Spec §5.1.3.97 "uinteger_8"
	typeBoolean      = uintegerType{0, 1}                       // Ref: Core Spec §5.1.3.10, Table 58 "boolean"
	typeTableKind    = uintegerType{1, 8}                       // Ref: Core Spec §5.1.3.74, Table 137 "table_kind"
	typeLifeCycle    = uintegerType{0, 15}                      // Ref: Core Spec §5.1.3.46, Table 102 "life_cycle_state"
	typeAuthMethod   = uintegerType{0, 23}                      // Ref: Core Spec §5.1.3.8, Table 55 "auth_method"
	typeMessaging    = uintegerType{0, 255}                     // Ref: Core Spec §5.1.3.55, Table 113 "messaging_type"
	typeHashProtocol = uintegerType{0, 15}                      // Ref: Core Spec §5.1.3.35, Table 88 "hash_protocol"
	typeLogSelect    = uintegerType{0, 3}                       // Ref: Core Spec §5.1.3.49, Table 106 "log_select"
	typeDataRemoval  = uintegerType{0, 7}                       // Ref: Pyrite SSC v2.01 §4.2.5.1, Table 28 "data_removal_mechanism"
	typeBooleanACE   = uintegerType{0, 2}                       // Ref: Core Spec §5.1.3.11, Table 60 "boolean_ACE"
	typeObjectRef    = typeUID                                  // Ref: Core Spec §5.1.1 "Restricted_Reference_Type"; §5.1.4.2.18 "uidref"
	typeSSC          = listType{typeName}                       // Ref: Core Spec §5.1.3.71, Table 132 "SSC"
	typeACL          = listType{typeObjectRef}                  // Ref: Core Spec §5.1.3.5, Table 50 "ACL"
	typeACEColumns   = setType{uintegerType{0, math.MaxUint32}} // Ref: Core Spec §5.1.3.2, Table 47 "ACE_columns"
	typeACExpression = alternativeType{                         // Ref: Core Spec §5.1.3.3, Table 48 "ACE_expression"
		uid.TypeAuthorityObjectRef.HalfUID(): typeObjectRef,
		uid.TypeBooleanACE.HalfUID():         typeBooleanACE,
	}
	typeACElement        = listType{typeACExpression} // Ref: Core Spec §5.1.3.1, Table 46 "AC_element"
	typeTableOrObjectRef = alternativeType{           // Ref: Core Spec §5.1.3.75, Table 139 "table_or_object_ref"
		uid.TypeObjectRef.HalfUID(): typeObjectRef,
		uid.TypeTableRef.HalfUID():  typeObjectRef,
	}
	typeDate = structType{ // Ref: Core Spec §5.1.3.27, Table 78 "date"
		uintegerType{1970, 9999}, // Ref: Core Spec §5.1.3.99 "Year", §5.1.3.100 "year_enum"
		uintegerType{1, 12},      // Ref: Core Spec §5.1.3.58 "Month", §5.1.3.59 "month_enum"
		uintegerType{1, 31},      // Ref: Core Spec §5.1.3.28 "Day", §5.1.3.29 "day_enum"
	}
)

// appendValue appends a value to the result list of a method response.
//
// Parameters:
//   - r: the response.
//   - v: the value: a uint64, a []byte, a list or a named value.
//
// Ref: Core Spec §3.2.2.3; §5.1.2.
func appendValue(r *method.MethodResponse, v any) {
	switch v := v.(type) {
	case uint64:
		r.UInt(uint(v))
	case []byte:
		r.Bytes(v)
	case list:
		r.StartList()
		for _, e := range v {
			appendValue(r, e)
		}
		r.EndList()
	case named:
		r.Token(stream.StartName)
		appendValue(r, v.name)
		appendValue(r, v.value)
		r.Token(stream.EndName)
	}
}

// cloneValue returns a deep copy of a value, so that a cell does not share
// the arrays of the parameters that it was set from.
//
// Parameters:
//   - v: the value: a uint64, a []byte, a list or a named value.
func cloneValue(v any) any {
	switch v := v.(type) {
	case []byte:
		return slices.Clone(v)
	case list:
		c := make(list, len(v))
		for i, e := range v {
			c[i] = cloneValue(e)
		}
		return c
	case named:
		return named{name: cloneValue(v.name), value: cloneValue(v.value)}
	}
	return v
}
