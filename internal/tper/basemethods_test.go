package tper

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// hexOf returns the hex of a byte sequence as the tests write it.
func hexOf(b []byte) string {
	return fmt.Sprintf(" % X ", b)
}

// hexUID returns the hex of the atom of a UID.
func hexUID[T ~[8]byte](id T) string {
	return " A8" + hexOf(id[:])
}

// methodCall returns the hex of a method call within a session.
//
// Parameters:
//   - invokingID: what the method is invoked on.
//   - methodID: the method.
//   - params: the hex of the parameters.
//
// Ref: Core Spec §3.2.4.2.
func methodCall[I, M ~[8]byte](invokingID I, methodID M, params string) string {
	return "F8" + hexUID(invokingID) + hexUID(methodID) + " F0 " + params + " F1" + hexStatusOK
}

// Responses to methods within a session, written from Core Spec §3.2.4.2
// and Table 166.
const (
	hexNotAuthorized    = "F0 F1 F9 F0 01 00 00 F1"
	hexInvalidParameter = "F0 F1 F9 F0 0C 00 00 F1"
)

// result returns the hex of the response to a method that succeeded.
//
// Parameters:
//   - results: the hex of the results.
func result(results string) string {
	return "F0 " + results + " F1 F9 F0 00 00 00 F1"
}

// invoke sends a method call to the session that startSession opens and
// fails the test unless the TPer answers with a response in a Packet of
// the session.
//
// Parameters:
//   - call: the hex of the call.
//   - resp: the hex of the response.
func invoke(t *testing.T, tp *TPer, call, resp string) {
	t.Helper()
	sendComPacket(t, tp, sessionComPacket(4096, 1, unhex(t, call)))
	if got, want := recvComPacket(t, tp, 2048), sessionComPacket(4096, 1, unhex(t, resp)); !bytes.Equal(got, want) {
		t.Errorf("response to\n%s\n=\n% x\nwant\n% x", call, got, want)
	}
}

// hexGUDID is the hex of the GUDID of the default profile.
const hexGUDID = " AC 02 23 00 08 55 25 40 00 00 00 00 01 "

// TestGet reads cells of the Admin SP's objects in a session as Anybody.
// Get returns the cells of the selected columns that have a value and
// that the satisfied ACEs grant, in the order of their columns; it is no
// error to select others. It fails with NOT_AUTHORIZED without an
// association or a satisfied ACE, among them on objects that do not
// exist, on ThisSP and on tables, and with INVALID_PARAMETER for a
// Cellblock that does not select columns of the object.
//
// Ref: Core Spec §5.1.4.2.3; §5.1.5.2; §5.3.3.6; §5.3.4.2.2; Pyrite SSC
// v2.01 §4.2. TCG Storage Opal Family Test Cases v1.02, ETC-10. TCG
// Storage Application Note: Encrypting Drives Compliant with Opal SSC
// v1.00 r1.00, §3.2.3.2, Tables 9 and 10.
func TestGet(t *testing.T) {
	msid := " D0 1A" + ascii("TCG-STORAGE-SIMULATOR-MSID")
	adminsOrSID := " F0 F2 A4 00 00 0C 05" + hexUID(uid.AuthorityAdmins) + " F3 F2 A4 00 00 0C 05" + hexUID(uid.AuthoritySID) +
		" F3 F2 A4 00 00 04 0E 01 F3 F1 "
	tests := []struct {
		name string
		call string
		resp string
	}{
		{"MSID PIN", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 03 03 F3 F2 04 03 F3 F1"), result("F0 F2 03" + msid + " F3 F1")},
		{
			"MSID, all columns", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F1"),
			result("F0 F2 00" + hexUID(uid.Admin_C_PIN_MSIDRow) + " F3 F2 03" + msid + " F3 F1"),
		},
		{"MSID, columns not granted", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 03 01 F3 F2 04 02 F3 F1"), result("F0 F1")},
		{"MSID from its PIN on", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 03 03 F3 F1"), result("F0 F2 03" + msid + " F3 F1")},
		{"MSID up to its PIN", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 04 03 F3 F1"),
			result("F0 F2 00" + hexUID(uid.Admin_C_PIN_MSIDRow) + " F3 F2 03" + msid + " F3 F1")},
		{"C_PIN_SID", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalGet, "F0 F1"), hexNotAuthorized},
		{
			"TPerInfo", methodCall(uid.Admin_TPerInfoObj, uid.OpalGet, "F0 F1"),
			result("F0 F2 00" + hexUID(uid.Admin_TPerInfoObj) + " F3 F2 02" + hexGUDID + "F3 F2 05 01 F3 F2 07 F0 A6" + ascii("Pyrite") +
				" F1 F3 F2 08 00 F3 F1"),
		},
		{"life cycle of the Locking SP", methodCall(uid.LockingSP, uid.OpalGet, "F0 F2 03 06 F3 F2 04 06 F3 F1"), result("F0 F2 06 08 F3 F1")},
		{
			"descriptor of the C_PIN table", methodCall(uid.Base_TableRowForTable(uid.Admin_C_PINTable), uid.OpalGet, "F0 F1"),
			result("F0 F2 00" + hexUID(uid.Base_TableRowForTable(uid.Admin_C_PINTable)) + " F3 F2 01 A5" + ascii("C_PIN") +
				" F3 F2 04 01 F3 F2 0D 00 F3 F2 0E 00 F3 F1"),
		},
		{
			"ACE_C_PIN_SID_Get_NOPIN", methodCall(uid.ACE_C_PIN_SID_Get_NOPIN, uid.OpalGet, "F0 F1"),
			result("F0 F2 00" + hexUID(uid.ACE_C_PIN_SID_Get_NOPIN) + " F3 F2 01 D0 17" + ascii("ACE_C_PIN_SID_Get_NOPIN") +
				" F3 F2 03" + adminsOrSID + "F3 F2 04 F0 00 04 05 06 07 F1 F3 F1"),
		},
		{
			"ACE_TPerInfo_Set_ProgrammaticResetEnable without its name",
			methodCall(uid.ACE_TPerInfo_Set_ProgrammaticResetEnable, uid.OpalGet, "F0 F2 03 01 F3 F2 04 01 F3 F1"), result("F0 F1"),
		},
		{"object that does not exist", methodCall(uid.Admin_C_PINTable.Row([4]byte{0, 0, 0x84, 0x03}), uid.OpalGet, "F0 F1"), hexNotAuthorized},
		{"ThisSP", methodCall(uid.InvokeIDThisSP, uid.OpalGet, "F0 F1"), hexNotAuthorized},
		{"table", methodCall(uid.Admin_C_PINTable, uid.OpalGet, "F0 F2 01"+hexUID(uid.Admin_C_PIN_MSIDRow)+" F3 F1"), hexNotAuthorized},
		{"no Cellblock", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, ""), hexInvalidParameter},
		{"two parameters", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F1 F0 F1"), hexInvalidParameter},
		{"Cellblock not a list", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "03"), hexInvalidParameter},
		{"Table of the object", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 00"+hexUID(uid.Admin_C_PINTable)+" F3 F1"), hexInvalidParameter},
		{"startRow", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 01"+hexUID(uid.Admin_C_PIN_MSIDRow)+" F3 F1"), hexInvalidParameter},
		{"endRow", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 02 00 F3 F1"), hexInvalidParameter},
		{"unknown component", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 05 00 F3 F1"), hexInvalidParameter},
		{"startColumn after endColumn", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 03 04 F3 F2 04 03 F3 F1"), hexInvalidParameter},
		{"endColumn beyond the table", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 04 08 F3 F1"), hexInvalidParameter},
		{"components out of order", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 04 03 F3 F2 03 03 F3 F1"), hexInvalidParameter},
		{"component twice", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 03 03 F3 F2 03 03 F3 F1"), hexInvalidParameter},
		{"column named by bytes", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 A1 03 03 F3 F1"), hexInvalidParameter},
		{"column as bytes", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 F2 03 A1 03 F3 F1"), hexInvalidParameter},
		{"value in the Cellblock", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalGet, "F0 03 F1"), hexInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			invoke(t, tp, tc.call, tc.resp)
		})
	}
}

// TestGetAuthenticated reads C_PIN_SID in a session that has
// authenticated SID: the ACE grants the columns of the object but its
// name and PIN.
//
// Ref: Pyrite SSC v2.01 §4.2.1.6, Table 21 "ACE_C_PIN_SID_Get_NOPIN". TCG
// Storage Opal Family Test Cases v1.02, SPF-13.
func TestGetAuthenticated(t *testing.T) {
	tp := newTPer(t)
	startSession(t, tp, 0x1000, "82 10 00")
	tp.sessions[0].authorities = []uid.AuthorityObjectUID{uid.AuthoritySID}
	invoke(t, tp, methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalGet, "F0 F1"),
		result("F0 F2 00"+hexUID(uid.Admin_C_PIN_SIDRow)+" F3 F2 04 A8 00 00 00 00 00 00 00 00 F3 F2 05 00 F3 F2 06 00 F3 F2 07 00 F3 F1"))
}

// TestEvaluate evaluates the postfix Boolean expressions of ACEs: an
// authority is True if the session authenticated it, a class if the
// session authenticated a member, or a member of a class that is its
// member, and an expression that does not leave exactly one value is
// False.
//
// Ref: Core Spec §3.4.2.2; §5.3.4.1.2; §5.3.4.3.2, Table 210; §5.3.4.3.3.
func TestEvaluate(t *testing.T) {
	sp := newAdminSP(Pyrite())
	// Admin1 of the Admin SP, which Pyrite makes optional, is a member of
	// Admins. Inner, a class that Pyrite does not have, is a member of
	// Admins too, and Member is a member of Inner.
	admin1 := uid.AuthorityObjectUID{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x01}
	inner := uid.AuthorityObjectUID{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x03, 0x00}
	member := uid.AuthorityObjectUID{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x03, 0x01}
	for _, a := range []struct{ id, class uid.AuthorityObjectUID }{{admin1, uid.AuthorityAdmins}, {inner, uid.AuthorityAdmins}, {member, inner}} {
		sp.table(uid.AuthorityTable).add(uid.RowUID(a.id), map[int]any{
			schema.AuthorityUID:   ref(a.id),
			schema.AuthorityClass: ref(a.class),
		})
	}
	tp := newTPer(t)
	sid := &session{sp: sp, authorities: []uid.AuthorityObjectUID{uid.AuthoritySID}}
	admin := &session{sp: sp, authorities: []uid.AuthorityObjectUID{admin1}}
	nested := &session{sp: sp, authorities: []uid.AuthorityObjectUID{member}}
	anybody := &session{sp: sp}
	tests := []struct {
		name string
		s    *session
		expr list
		want bool
	}{
		{"Anybody", anybody, list{authorityTerm(uid.AuthorityAnybody)}, true},
		{"SID as Anybody", anybody, list{authorityTerm(uid.AuthoritySID)}, false},
		{"SID", sid, list{authorityTerm(uid.AuthoritySID)}, true},
		{"Admins as SID", sid, list{authorityTerm(uid.AuthorityAdmins)}, false},
		{"Admins as Admin1", admin, list{authorityTerm(uid.AuthorityAdmins)}, true},
		{"Inner as Admin1", admin, list{authorityTerm(inner)}, false},
		{"Inner as Member", nested, list{authorityTerm(inner)}, true},
		{"Admins as Member of Inner", nested, list{authorityTerm(uid.AuthorityAdmins)}, true},
		{"Admins OR SID as SID", sid, list{authorityTerm(uid.AuthorityAdmins), authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACEOr)}, true},
		{"Admins OR SID as Admin1", admin, list{authorityTerm(uid.AuthorityAdmins), authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACEOr)}, true},
		{"Admins OR SID as Anybody", anybody, list{authorityTerm(uid.AuthorityAdmins), authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACEOr)}, false},
		{"Anybody AND SID as SID", sid, list{authorityTerm(uid.AuthorityAnybody), authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACEAnd)}, true},
		{"Anybody AND SID as Anybody", anybody, list{authorityTerm(uid.AuthorityAnybody), authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACEAnd)}, false},
		{"NOT SID as Anybody", anybody, list{authorityTerm(uid.AuthoritySID), operatorTerm(schema.BooleanACENot)}, true},
		{"empty", anybody, list{}, false},
		{"OR without operands", anybody, list{operatorTerm(schema.BooleanACEOr)}, false},
		{"NOT without operand", anybody, list{operatorTerm(schema.BooleanACENot)}, false},
		{"two values", anybody, list{authorityTerm(uid.AuthorityAnybody), authorityTerm(uid.AuthorityAnybody)}, false},
	}
	for _, tc := range tests {
		if got := tp.evaluate(tc.s, tc.expr); got != tc.want {
			t.Errorf("%s: evaluate = %t, want %t", tc.name, got, tc.want)
		}
	}
}
