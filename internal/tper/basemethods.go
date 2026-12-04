package tper

import (
	"fmt"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// get runs Get on an object, which returns the values of its cells.
//
// Parameters:
//   - s: the session.
//   - c: the call, which the session may invoke.
//   - g: the columns that the satisfied ACEs grant.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// The Cellblock parameter selects a range of columns, all columns by
// default. Get returns the cells in that range that have a value and that
// the ACEs grant, in the order of their columns, as named values whose
// names are the column numbers. It is no error to request columns that
// the ACEs do not grant, nor ones without a value, which Pyrite lets Get
// omit. Get fails with INVALID_PARAMETER if the Cellblock is missing or
// malformed, names a table or rows, which an object does not take, or
// selects columns that the object does not have.
//
// The Admin SP's AccessControl table permits Get only on objects. Get on
// a byte table, which Pyrite permits in the Locking SP, fails with
// INVALID_PARAMETER until byte tables exist.
//
// The caller holds t.mu.
//
// Ref: Core Spec §5.1.4.1; §5.1.4.2.3 "cell_block"; §5.3.3.6 "Get";
// §5.3.4.2.2; Pyrite SSC v2.01 §1.7, Table 2.
func (t *TPer) get(s *session, c call, g grant) ([]byte, error) {
	obj, tbl := s.sp.object(c.invokingID)
	if obj == nil {
		return methodResponse(method.StatusInvalidParameter)
	}
	start, end, ok := objectCellBlock(c.params, len(tbl.columns))
	if !ok {
		return methodResponse(method.StatusInvalidParameter)
	}
	r := method.NewMethodResponse()
	r.StartList()
	for col := start; col <= end; col++ {
		if v := obj.cells[col]; v != nil && g.permits(col) {
			r.Token(stream.StartName)
			r.UInt(uint(col))
			appendValue(r, v)
			r.Token(stream.EndName)
		}
	}
	r.EndList()
	return methodResult(r)
}

// objectCellBlock reads the Cellblock parameter of Get on an object.
//
// Parameters:
//   - params: the parameters of the call.
//   - n: the number of columns of the object's table.
//
// Returns the first and the last column that the Cellblock selects, or
// false if the parameters are not one cell_block for an object: a list
// of named values with uinteger names, in the order of the type, among
// which an object takes only startColumn and endColumn, with uinteger
// values that select columns of the table. Omitted columns default to the
// first and the last.
//
// Ref: Core Spec §5.1.4.1; §5.1.4.2.3 "cell_block"; §5.3.3.6.3.
func objectCellBlock(params list, n int) (start, end uint64, ok bool) {
	if len(params) != 1 {
		return 0, 0, false
	}
	cb, isList := params[0].(list)
	if !isList {
		return 0, 0, false
	}
	start, end = 0, uint64(n-1)
	next := uint64(0)
	for _, e := range cb {
		nv, isNamed := e.(named)
		name, nameIsUint := nv.name.(uint64)
		v, valueIsUint := nv.value.(uint64)
		if !isNamed || !nameIsUint || !valueIsUint || name < next {
			return 0, 0, false
		}
		switch name {
		case method.CellBlockStartColumn:
			start = v
		case method.CellBlockEndColumn:
			end = v
		default:
			return 0, 0, false
		}
		next = name + 1
	}
	return start, end, start <= end && end < uint64(n)
}

// methodResult encodes the response to a method that succeeded.
//
// Parameters:
//   - r: the response, whose result list holds the results.
//
// Returns the tokens of the response, with the status SUCCESS, or an
// error of go-tcg-storage's encoder, which would be a bug.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding".
func methodResult(r *method.MethodResponse) ([]byte, error) {
	b, err := r.MarshalBinaryWithStatus(method.StatusSuccess)
	if err != nil {
		return nil, fmt.Errorf("tper: encode a method response: %w", err)
	}
	return b, nil
}

// next runs Next on a table, which returns the UIDs of its objects.
//
// Parameters:
//   - s: the session.
//   - c: the call, which the session may invoke.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Next returns the objects in the order of their UIDs, which stays the
// same while the table is unchanged, as the order of Next must. It starts
// after the object that Where names, or at the first object, and returns
// at most Count UIDs, or all that follow. It fails with INVALID_PARAMETER
// if Where names no object of the table, or if a parameter is of the
// wrong type, unknown, or out of order.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.4.1; §5.3.3.8 "Next"; §5.3.4.2.7. TCG Storage Opal
// Family Test Cases v1.02, SPF-06.
func (t *TPer) next(s *session, c call) ([]byte, error) {
	tbl := s.sp.table(uid.TableUID(c.invokingID))
	if tbl == nil {
		return methodResponse(method.StatusInvalidParameter)
	}
	first, count := 0, uint64(len(tbl.rows))
	next := uint64(0)
	for _, p := range c.params {
		nv, isNamed := p.(named)
		name, isUint := nv.name.(uint64)
		if !isNamed || !isUint || name < next {
			return methodResponse(method.StatusInvalidParameter)
		}
		switch name {
		case method.NextWhere:
			where, isBytes := nv.value.([]byte)
			if !isBytes || len(where) != len(uid.RowUID{}) {
				return methodResponse(method.StatusInvalidParameter)
			}
			i, found := slices.BinarySearchFunc(tbl.rows, uid.RowUID(where), compareRow)
			if !found {
				return methodResponse(method.StatusInvalidParameter)
			}
			first = i + 1
		case method.NextCount:
			n, isUint := nv.value.(uint64)
			if !isUint {
				return methodResponse(method.StatusInvalidParameter)
			}
			count = n
		default:
			return methodResponse(method.StatusInvalidParameter)
		}
		next = name + 1
	}
	rows := tbl.rows[first:]
	if count < uint64(len(rows)) {
		rows = rows[:count]
	}
	r := method.NewMethodResponse()
	r.StartList()
	for _, obj := range rows {
		r.Bytes(obj.uid[:])
	}
	r.EndList()
	return methodResult(r)
}

// getACL runs GetACL on the AccessControl table, which returns the ACL of
// one of its associations: the ACEs that permit a method on an SP, table
// or object.
//
// Parameters:
//   - s: the session.
//   - c: the call.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// GetACL takes the InvokingID and the MethodID of the association. The
// AccessControl table has no association for GetACL itself: the
// GetACLACL of the association that GetACL reads permits it. GetACL
// fails with NOT_AUTHORIZED if the SP lacks it, if it is invoked on
// anything but the AccessControl table, if the association does not
// exist, or if the session does not satisfy its GetACLACL; and with
// INVALID_PARAMETER if its parameters are not two UIDs.
//
// The caller holds t.mu.
//
// Ref: Core Spec §5.1.5.2; §5.3.3.13 "GetACL"; §5.3.4.3.1.
func (t *TPer) getACL(s *session, c call) ([]byte, error) {
	if s.sp.table(uid.Base_MethodIDTable).row(uid.OpalGetACL) == nil || c.invokingID != [8]byte(uid.Base_AccessControlTable) {
		return methodResponse(method.StatusNotAuthorized)
	}
	if len(c.params) != 2 {
		return methodResponse(method.StatusInvalidParameter)
	}
	var a association
	for i, dst := range [][]byte{a.invokingID[:], a.methodID[:]} {
		b, isBytes := c.params[i].([]byte)
		if !isBytes || len(b) != len(dst) {
			return methodResponse(method.StatusInvalidParameter)
		}
		copy(dst, b)
	}
	ac, ok := s.sp.access[a]
	if !ok {
		return methodResponse(method.StatusNotAuthorized)
	}
	if _, ok := t.satisfied(s, ac.getACLACL); !ok {
		return methodResponse(method.StatusNotAuthorized)
	}
	r := method.NewMethodResponse()
	r.StartList()
	for _, ace := range ac.acl {
		r.Bytes(ace[:])
	}
	r.EndList()
	return methodResult(r)
}

// set runs Set on an object, which changes the values of its cells.
//
// Parameters:
//   - s: the session.
//   - c: the call, which the session may invoke.
//   - g: the columns that the satisfied ACEs grant.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Set takes the new values in its Values parameter, as named values whose
// names are column numbers, in any order. It changes all of them or none:
//   - It fails with INVALID_PARAMETER if a parameter is unknown, out of
//     order or of the wrong type, if it has a Where, which an object does
//     not take, if Values is not a list of named values, or if Values
//     names a column twice or one that the table does not have.
//   - It fails with NOT_AUTHORIZED unless the satisfied ACEs grant every
//     column that Values names.
//   - It fails with INVALID_PARAMETER if a value is not of its column's
//     type, if Values changes the UID column, or if it selects a data
//     removal mechanism that the TPer does not support.
//
// Set without Values succeeds without effect. Setting the PIN of a C_PIN
// object resets its Tries to 0.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.4.1; §5.1.5.11; §5.3.3.7 "Set"; §5.3.4.1.1.2;
// §5.3.4.2.6; Pyrite SSC v2.01 §4.2.6.1.2. TCG Storage Opal Family Test
// Cases v1.02, ETC-17, ETC-23.
func (t *TPer) set(s *session, c call, g grant) ([]byte, error) {
	obj, tbl := s.sp.object(c.invokingID)
	if obj == nil {
		return methodResponse(method.StatusInvalidParameter)
	}
	values, ok := objectValues(c.params, len(tbl.columns))
	if !ok {
		return methodResponse(method.StatusInvalidParameter)
	}
	for col := range values {
		if !g.permits(col) {
			return methodResponse(method.StatusNotAuthorized)
		}
	}
	for col, v := range values {
		if col == 0 || !tbl.columns[col].typ.check(v) || !t.supports(tbl, col, v) {
			return methodResponse(method.StatusInvalidParameter)
		}
	}
	for col, v := range values {
		obj.cells[col] = cloneValue(v)
		if tbl.uid == uid.Admin_C_PINTable && col == schema.CPINPIN {
			obj.cells[schema.CPINTries] = uint64(0)
		}
	}
	return methodResult(method.NewMethodResponse())
}

// objectValues reads the parameters of Set on an object.
//
// Parameters:
//   - params: the parameters of the call.
//   - n: the number of columns of the object's table.
//
// Returns the values that Values names, by column number, or false if the
// parameters are not those of Set on an object: optional parameters in
// order, without Where, and a Values that is a list of named values with
// distinct column numbers of the table as names.
//
// Ref: Core Spec §3.2.4.1; §5.3.3.7; §5.3.4.2.6.
func objectValues(params list, n int) (map[uint64]any, bool) {
	values := map[uint64]any{}
	next := uint64(0)
	for _, p := range params {
		nv, isNamed := p.(named)
		name, isUint := nv.name.(uint64)
		if !isNamed || !isUint || name < next || name != method.SetValues {
			return nil, false
		}
		next = name + 1
		rowValues, isList := nv.value.(list)
		if !isList {
			return nil, false
		}
		for _, e := range rowValues {
			cell, isNamed := e.(named)
			col, isUint := cell.name.(uint64)
			_, twice := values[col]
			if !isNamed || !isUint || col >= uint64(n) || twice {
				return nil, false
			}
			values[col] = cell.value
		}
	}
	return values, true
}

// supports tells whether the TPer supports a value of a cell beyond the
// type of its column.
//
// Parameters:
//   - tbl: the table of the cell.
//   - col: the column of the cell.
//   - v: the value, of the column's type.
//
// The ActiveDataRemovalMechanism column takes only the mechanisms that the
// profile supports, which Level 0 Discovery reports. Any other value of a
// column's type is supported.
//
// The caller holds t.mu.
//
// Ref: Pyrite SSC v2.01 §3.1.1.5.2; §4.2.6.1.2; §4.3.1.4 "Type".
func (t *TPer) supports(tbl *table, col uint64, v any) bool {
	if tbl.uid == uid.Admin_DataRemovalMechanismTable && col == schema.DataRemovalMechanismActiveDataRemovalMechanism {
		return t.profile.DataRemovalMechanisms&(1<<v.(uint64)) != 0
	}
	return true
}
