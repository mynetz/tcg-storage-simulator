package tper

import (
	"bytes"
	"fmt"
	"reflect"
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

// TestNext enumerates the objects of the Admin SP's tables in a session as
// Anybody, in the order of their UIDs: all of them, those after Where, and
// at most Count. Next fails with NOT_AUTHORIZED on tables without an
// association, among them the AccessControl table, and on objects, and
// with INVALID_PARAMETER for a Where that names no object of the table or
// for malformed parameters.
//
// Ref: Core Spec §5.3.3.8; §5.3.4.2.7; Pyrite SSC v2.01 §4.2.1.4, Table 19;
// §4.2.1.5, Table 20. TCG Storage Opal Family Test Cases v1.02, SPF-06.
func TestNext(t *testing.T) {
	methods := []uid.MethodID{uid.OpalNext, uid.OpalGetACL, uid.OpalGet, uid.OpalSet, uid.OpalAuthenticate, uid.OpalRandom}
	uids := func(ids ...uid.MethodID) string {
		s := "F0"
		for _, id := range ids {
			s += hexUID(id)
		}
		return s + " F1"
	}
	tests := []struct {
		name string
		call string
		resp string
	}{
		{"MethodID", methodCall(uid.Base_MethodIDTable, uid.OpalNext, ""), result(uids(methods...))},
		{"MethodID after the first", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 00"+hexUID(uid.OpalNext)+" F3"), result(uids(methods[1:]...))},
		{
			"MethodID, one after the first", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 00"+hexUID(uid.OpalNext)+" F3 F2 01 01 F3"),
			result(uids(uid.OpalGetACL)),
		},
		{"MethodID, the first two", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 01 02 F3"), result(uids(methods[:2]...))},
		{"MethodID, none", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 01 00 F3"), result("F0 F1")},
		{"MethodID after the last", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 00"+hexUID(uid.OpalRandom)+" F3"), result("F0 F1")},
		{
			"C_PIN", methodCall(uid.Admin_C_PINTable, uid.OpalNext, ""),
			result("F0" + hexUID(uid.Admin_C_PIN_SIDRow) + hexUID(uid.Admin_C_PIN_MSIDRow) + " F1"),
		},
		{"SP", methodCall(uid.Admin_SPTable, uid.OpalNext, ""), result("F0" + hexUID(uid.AdminSP) + hexUID(uid.LockingSP) + " F1")},
		{"SPInfo", methodCall(uid.Base_SPInfoTable, uid.OpalNext, ""), hexNotAuthorized},
		{"AccessControl", methodCall(uid.Base_AccessControlTable, uid.OpalNext, ""), hexNotAuthorized},
		{"object", methodCall(uid.Admin_C_PIN_MSIDRow, uid.OpalNext, ""), hexNotAuthorized},
		{"Where in another table", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 00"+hexUID(uid.Admin_C_PIN_SIDRow)+" F3"), hexInvalidParameter},
		{"Where of 7 bytes", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 00 A7 00 00 00 06 00 00 00 F3"), hexInvalidParameter},
		{"Count as bytes", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 01 A1 01 F3"), hexInvalidParameter},
		{"Count before Where", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 01 01 F3 F2 00"+hexUID(uid.OpalNext)+" F3"), hexInvalidParameter},
		{"unknown parameter", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 02 01 F3"), hexInvalidParameter},
		{"required parameter", methodCall(uid.Base_MethodIDTable, uid.OpalNext, "01"), hexInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			invoke(t, tp, tc.call, tc.resp)
		})
	}
}

// TestGetACL reads ACLs of the Admin SP's AccessControl table in a session
// as Anybody, whom every GetACLACL of Pyrite permits. GetACL fails with
// NOT_AUTHORIZED when it is invoked on anything but the AccessControl table
// or names an association that does not exist, and with
// INVALID_PARAMETER unless its parameters are two UIDs.
//
// Ref: Core Spec §5.1.5.2; §5.3.3.13; Pyrite SSC v2.01 §4.2.1.5, Table 20.
func TestGetACL(t *testing.T) {
	getACL := func(params string) string {
		return methodCall(uid.Base_AccessControlTable, uid.OpalGetACL, params)
	}
	tests := []struct {
		name string
		call string
		resp string
	}{
		{"C_PIN_SID.Get", getACL(hexUID(uid.Admin_C_PIN_SIDRow) + hexUID(uid.OpalGet)), result("F0" + hexUID(uid.ACE_C_PIN_SID_Get_NOPIN) + " F1")},
		{"C_PIN_SID.Set", getACL(hexUID(uid.Admin_C_PIN_SIDRow) + hexUID(uid.OpalSet)), result("F0" + hexUID(uid.ACE_C_PIN_SID_Set_PIN) + " F1")},
		{"ThisSP.Authenticate", getACL(hexUID(uid.InvokeIDThisSP) + hexUID(uid.OpalAuthenticate)), result("F0" + hexUID(uid.ACE_Anybody) + " F1")},
		{"C_PIN_MSID.Set", getACL(hexUID(uid.Admin_C_PIN_MSIDRow) + hexUID(uid.OpalSet)), hexNotAuthorized},
		{"AccessControl.GetACL", getACL(hexUID(uid.Base_AccessControlTable) + hexUID(uid.OpalGetACL)), hexNotAuthorized},
		{"invoked on ThisSP", methodCall(uid.InvokeIDThisSP, uid.OpalGetACL, hexUID(uid.InvokeIDThisSP)+hexUID(uid.OpalAuthenticate)), hexNotAuthorized},
		{"one parameter", getACL(hexUID(uid.Admin_C_PIN_SIDRow)), hexInvalidParameter},
		{"three parameters", getACL(hexUID(uid.Admin_C_PIN_SIDRow) + hexUID(uid.OpalGet) + " 00"), hexInvalidParameter},
		{"MethodID of 4 bytes", getACL(hexUID(uid.Admin_C_PIN_SIDRow) + " A4 00 00 00 16"), hexInvalidParameter},
		{"named parameter", getACL(hexUID(uid.Admin_C_PIN_SIDRow) + " F2 00" + hexUID(uid.OpalGet) + " F3"), hexInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			invoke(t, tp, tc.call, tc.resp)
		})
	}
}

// TestGetACLNotPermitted reads an ACL whose GetACLACL the session does not
// satisfy, which Pyrite's AccessControl tables do not have: GetACL fails
// with NOT_AUTHORIZED.
//
// Ref: Core Spec §5.1.5.2; §5.3.3.13; §5.3.4.3.1.
func TestGetACLNotPermitted(t *testing.T) {
	tp := newTPer(t)
	startSession(t, tp, 0x1000, "82 10 00")
	a := association{invokingID: uid.Admin_C_PIN_SIDRow, methodID: uid.OpalGet}
	ac := tp.adminSP().access[a]
	ac.getACLACL = []uid.RowUID{uid.ACE_C_PIN_SID_Set_PIN}
	tp.adminSP().access[a] = ac
	invoke(t, tp, methodCall(uid.Base_AccessControlTable, uid.OpalGetACL, hexUID(uid.Admin_C_PIN_SIDRow)+hexUID(uid.OpalGet)), hexNotAuthorized)
}

// TestSPWithoutTables invokes methods in a session to an SP without
// tables, as the Locking SP is before step 2e, though no StartSession
// opens such a session: every method fails with NOT_AUTHORIZED, GetACL
// included, as the SP has neither an AccessControl table nor a MethodID
// table.
//
// Ref: Core Spec §5.1.5.2; §5.3.3.13.
func TestSPWithoutTables(t *testing.T) {
	tp := newTPer(t)
	tp.sessions = append(tp.sessions, &session{comID: 0x1000, tsn: 4096, hsn: 1, sp: tp.findSP(uid.LockingSP)})
	for _, call := range []string{
		methodCall(uid.Base_AccessControlTable, uid.OpalGetACL, hexUID(uid.InvokeIDThisSP)+hexUID(uid.OpalAuthenticate)),
		methodCall(uid.Base_MethodIDTable, uid.OpalNext, ""),
		hexGetMSIDPIN,
	} {
		invoke(t, tp, call, hexNotAuthorized)
	}
}

// setCall returns the hex of a Set call on an object.
//
// Parameters:
//   - obj: the object.
//   - values: the hex of the named values of the Values parameter.
func setCall[T ~[8]byte](obj T, values string) string {
	return methodCall(obj, uid.OpalSet, "F2 01 F0 "+values+" F1 F3")
}

// startSessionAsSID opens a session to the Admin SP that authenticates
// SID with the MSID of the default profile, and fails the test unless the
// TPer assigns it the TSN.
//
// Parameters:
//   - tsn: the hex of the TSN that the TPer must assign.
func startSessionAsSID(t *testing.T, tp *TPer, tsn string) {
	t.Helper()
	got := exchange(t, tp, 0x1000, startSessionCall("01"+hexAdminSP+"01 F2 00"+hexMSIDAtom+" F3 F2 03"+hexSID+"F3"))
	if want := controlComPacket(unhex(t, syncSessionResponse("01", tsn, 0x00))); !bytes.Equal(got, want) {
		t.Fatalf("StartSession as SID =\n% x\nwant\n% x", got, want)
	}
}

// TestSet changes cells of the Admin SP's objects in a session as SID.
// SID may set its PIN, ProgrammaticResetEnable and the active data
// removal mechanism, to values of their types that the TPer supports.
// Set fails with NOT_AUTHORIZED if the ACEs do not grant a column, and
// then changes no column, and with INVALID_PARAMETER for malformed
// parameters and values that the column does not take.
//
// Ref: Core Spec §5.1.5.11; §5.3.3.7; §5.3.4.2.6; Pyrite SSC v2.01
// §4.2.1.6, Table 21; §4.2.6.1.2. TCG Storage Opal Family Test Cases
// v1.02, UCT-03, ETC-17, ETC-23, SPF-20.
func TestSet(t *testing.T) {
	newPIN := " A3 61 62 63"
	tests := []struct {
		name string
		call string
		resp string
		// cell is the object and column whose value the test checks
		// afterwards, and want its value.
		obj  [8]byte
		col  int
		want any
	}{
		{"PIN of SID", setCall(uid.Admin_C_PIN_SIDRow, "F2 03"+newPIN+" F3"), result(""), uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("abc")},
		{"PIN of 32 bytes", setCall(uid.Admin_C_PIN_SIDRow, "F2 03 D0 20"+hexOf(make([]byte, 32))+"F3"), result(""), uid.Admin_C_PIN_SIDRow, schema.CPINPIN, make([]byte, 32)},
		{"empty PIN", setCall(uid.Admin_C_PIN_SIDRow, "F2 03 A0 F3"), result(""), uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte{}},
		{"PIN of 33 bytes", setCall(uid.Admin_C_PIN_SIDRow, "F2 03 D0 21"+hexOf(make([]byte, 33))+"F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"PIN as a uinteger", setCall(uid.Admin_C_PIN_SIDRow, "F2 03 01 F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"TryLimit of SID", setCall(uid.Admin_C_PIN_SIDRow, "F2 05 05 F3"), hexNotAuthorized, uid.Admin_C_PIN_SIDRow, schema.CPINTryLimit, uint64(0)},
		{"PIN and TryLimit of SID", setCall(uid.Admin_C_PIN_SIDRow, "F2 03"+newPIN+" F3 F2 05 05 F3"), hexNotAuthorized, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"PIN of MSID", setCall(uid.Admin_C_PIN_MSIDRow, "F2 03"+newPIN+" F3"), hexNotAuthorized, uid.Admin_C_PIN_MSIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"ProgrammaticResetEnable", setCall(uid.Admin_TPerInfoObj, "F2 08 01 F3"), result(""), uid.Admin_TPerInfoObj, schema.TPerInfoProgrammaticResetEnable, uint64(1)},
		{"ProgrammaticResetEnable 0xAAAA", setCall(uid.Admin_TPerInfoObj, "F2 08 82 AA AA F3"), hexInvalidParameter, uid.Admin_TPerInfoObj, schema.TPerInfoProgrammaticResetEnable, uint64(0)},
		{"ProgrammaticResetEnable as bytes", setCall(uid.Admin_TPerInfoObj, "F2 08 A1 01 F3"), hexInvalidParameter, uid.Admin_TPerInfoObj, schema.TPerInfoProgrammaticResetEnable, uint64(0)},
		{"GUDID", setCall(uid.Admin_TPerInfoObj, "F2 02"+hexGUDID+"F3"), hexNotAuthorized, uid.Admin_TPerInfoObj, schema.TPerInfoProgrammaticResetEnable, uint64(0)},
		{
			"Overwrite Data Erase", setCall(uid.Admin_DataRemovalMechanismObj, "F2 01 00 F3"), result(""),
			uid.Admin_DataRemovalMechanismObj, schema.DataRemovalMechanismActiveDataRemovalMechanism, uint64(0),
		},
		{
			"Block Erase, which the profile lacks", setCall(uid.Admin_DataRemovalMechanismObj, "F2 01 01 F3"), hexInvalidParameter,
			uid.Admin_DataRemovalMechanismObj, schema.DataRemovalMechanismActiveDataRemovalMechanism, uint64(0),
		},
		{
			"mechanism 8", setCall(uid.Admin_DataRemovalMechanismObj, "F2 01 08 F3"), hexInvalidParameter,
			uid.Admin_DataRemovalMechanismObj, schema.DataRemovalMechanismActiveDataRemovalMechanism, uint64(0),
		},
		{"no Values", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, ""), result(""), uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"no values in Values", setCall(uid.Admin_C_PIN_SIDRow, ""), result(""), uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"Where", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F2 00"+hexUID(uid.Admin_C_PIN_SIDRow)+" F3 F2 01 F0 F2 03"+newPIN+" F3 F1 F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"Values as bytes", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F2 01"+newPIN+" F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"Values twice", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F2 01 F0 F1 F3 F2 01 F0 F1 F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"unknown parameter", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F2 02 01 F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"required parameter", methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F0 F2 03"+newPIN+" F3 F1"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"column twice", setCall(uid.Admin_C_PIN_SIDRow, "F2 03"+newPIN+" F3 F2 03"+newPIN+" F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"column beyond the table", setCall(uid.Admin_C_PIN_SIDRow, "F2 08 00 F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"column named by bytes", setCall(uid.Admin_C_PIN_SIDRow, "F2 A3 50 49 4E"+newPIN+" F3"), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
		{"value in Values", setCall(uid.Admin_C_PIN_SIDRow, newPIN), hexInvalidParameter, uid.Admin_C_PIN_SIDRow, schema.CPINPIN, []byte("TCG-STORAGE-SIMULATOR-MSID")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSessionAsSID(t, tp, "82 10 00")
			invoke(t, tp, tc.call, tc.resp)
			obj, _ := tp.adminSP().object(tc.obj)
			if got := obj.cells[tc.col]; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("column %d of % x = %v, want %v", tc.col, tc.obj, got, tc.want)
			}
		})
	}
}

// TestSetAsAnybody changes cells that only SID may change, in a session as
// Anybody: Set fails with NOT_AUTHORIZED whatever its parameters.
//
// Ref: Core Spec §5.1.5.2; §5.3.4.2.6. TCG Storage Opal Family Test Cases
// v1.02, ETC-12.
func TestSetAsAnybody(t *testing.T) {
	for _, call := range []string{
		setCall(uid.Admin_C_PIN_SIDRow, "F2 03 A3 61 62 63 F3"),
		setCall(uid.Admin_TPerInfoObj, "F2 08 01 F3"),
		setCall(uid.Admin_DataRemovalMechanismObj, "F2 01 00 F3"),
		methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, ""),
		methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F2 00 01 F3"),
	} {
		tp := newTPer(t)
		startSession(t, tp, 0x1000, "82 10 00")
		invoke(t, tp, call, hexNotAuthorized)
	}
}

// TestSetPIN takes ownership: SID changes its PIN, after which SID
// authenticates with the new PIN only, and the Tries of the credential
// return to 0.
//
// Ref: Core Spec §5.3.4.1.1.2; Pyrite SSC v2.01 §4.2.1.8. TCG Storage
// Opal Family Test Cases v1.02, UCT-03.
func TestSetPIN(t *testing.T) {
	p := Pyrite()
	p.SIDTryLimit = 5
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startSessionAsSID(t, tp, "82 10 00")
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00 A1 61 F3"), result("00"))
	if got := tries(tp); got != 1 {
		t.Fatalf("Tries after a wrong password = %d, want 1", got)
	}
	invoke(t, tp, setCall(uid.Admin_C_PIN_SIDRow, "F2 03 A3 61 62 63 F3"), result(""))
	if got := tries(tp); got != 0 {
		t.Errorf("Tries after Set of the PIN = %d, want 0", got)
	}
	sendComPacket(t, tp, sessionComPacket(4096, 1, []byte{0xFA}))
	recvComPacket(t, tp, 2048)

	got := exchange(t, tp, 0x1000, startSessionCall("01"+hexAdminSP+"01 F2 00"+hexMSIDAtom+" F3 F2 03"+hexSID+"F3"))
	if want := controlComPacket(unhex(t, syncSessionResponse("01", "00", 0x01))); !bytes.Equal(got, want) {
		t.Errorf("StartSession as SID with the MSID =\n% x\nwant\n% x", got, want)
	}
	got = exchange(t, tp, 0x1000, startSessionCall("01"+hexAdminSP+"01 F2 00 A3 61 62 63 F3 F2 03"+hexSID+"F3"))
	if want := controlComPacket(unhex(t, syncSessionResponse("01", "82 10 01", 0x00))); !bytes.Equal(got, want) {
		t.Errorf("StartSession as SID with the new PIN =\n% x\nwant\n% x", got, want)
	}
}

// TestSetUID changes the UID of an object, with an ACE that grants all
// columns, which Pyrite's AccessControl tables do not do for Set on
// objects: Set fails with INVALID_PARAMETER, as the UID is no cell that
// the host can change.
//
// Ref: Core Spec §5.3.2.12.1; §5.3.3.7.4 item b.
func TestSetUID(t *testing.T) {
	tp := newTPer(t)
	tp.adminSP().table(uid.Base_ACETable).row(uid.ACE_C_PIN_SID_Set_PIN).cells[schema.ACEColumns] = columnSet()
	startSessionAsSID(t, tp, "82 10 00")
	invoke(t, tp, setCall(uid.Admin_C_PIN_SIDRow, "F2 00"+hexUID(uid.Admin_C_PIN_MSIDRow)+" F3"), hexInvalidParameter)
}
