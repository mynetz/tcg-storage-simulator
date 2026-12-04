package tper

import (
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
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
