package tper

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// TestAdminSPTables checks the tables of the Admin SP and the Table table
// that describes them: one row per table, itself included, with the UID,
// name and kind of the table and granularities of 0.
//
// Ref: Core Spec §3.2.5.3; Pyrite SSC v2.01 §4.2.1.3, Table 18; §5.3.1.
func TestAdminSPTables(t *testing.T) {
	sp := newAdminSP(Pyrite())
	want := []struct {
		id   uid.TableUID
		name string
	}{
		{uid.Base_TableTable, "Table"},
		{uid.Base_SPInfoTable, "SPInfo"},
		{uid.Base_SPTemplatesTable, "SPTemplates"},
		{uid.Base_MethodIDTable, "MethodID"},
		{uid.Base_AccessControlTable, "AccessControl"},
		{uid.Base_ACETable, "ACE"},
		{uid.AuthorityTable, "Authority"},
		{uid.Admin_C_PINTable, "C_PIN"},
		{uid.Admin_TPerInfoTable, "TPerInfo"},
		{uid.Admin_TemplateTable, "Template"},
		{uid.Admin_SPTable, "SP"},
		{uid.Admin_DataRemovalMechanismTable, "DataRemovalMechanism"},
	}
	if len(sp.tables) != len(want) {
		t.Fatalf("Admin SP has %d tables, want %d", len(sp.tables), len(want))
	}
	descriptors := sp.table(uid.Base_TableTable)
	for i, w := range want {
		if got := sp.tables[i]; got.uid != w.id || got.name != w.name || got.kind != schema.KindObject {
			t.Errorf("table %d = % x %q %v, want % x %q Object", i, got.uid, got.name, got.kind, w.id, w.name)
		}
		d := descriptors.rows[i]
		wantCells := []any{
			schema.TableUID:                          ref(uid.Base_TableRowForTable(w.id)),
			schema.TableName:                         []byte(w.name),
			schema.TableKind:                         uint64(schema.KindObject),
			schema.TableMandatoryWriteGranularity:    uint64(0),
			schema.TableRecommendedAccessGranularity: uint64(0),
		}
		if !reflect.DeepEqual(d.cells, wantCells) {
			t.Errorf("Table table row %d = %v, want %v", i, d.cells, wantCells)
		}
	}
}

// TestAdminSPCells checks every object of the Admin SP: its UID begins
// as that of its table, its UID column holds its UID, and each cell holds
// a value of its column's type or none.
//
// Ref: Core Spec §3.2.5.3; §5.1.3.
func TestAdminSPCells(t *testing.T) {
	sp := newAdminSP(Pyrite())
	for _, tbl := range sp.tables {
		for _, r := range tbl.rows {
			if !bytes.Equal(r.uid[:4], tbl.uid[:4]) {
				t.Errorf("%s: object % x does not belong to table % x", tbl.name, r.uid, tbl.uid)
			}
			if !bytes.Equal(r.cells[0].([]byte), r.uid[:]) {
				t.Errorf("%s: object % x has UID column % x", tbl.name, r.uid, r.cells[0])
			}
			for col, v := range r.cells {
				if v != nil && !tbl.columns[col].typ.check(v) {
					t.Errorf("%s: object % x: %s = %v is no value of the column's type", tbl.name, r.uid, tbl.columns[col].name, v)
				}
			}
		}
	}
}

// TestAdminSPProfile checks the cells that take the values the profile
// gives: the MSID, which C_PIN_SID starts with, the TryLimit of SID, the
// GUDID, and the active data removal mechanism, the first that the
// profile supports. The cells keep their values when the caller changes
// the profile's MSID.
//
// Ref: Pyrite SSC v2.01 §4.2.1.8, Table 23; §4.2.3.1, Table 25;
// §4.2.6.1.2; §4.2.7.1, Table 31.
func TestAdminSPProfile(t *testing.T) {
	p := Pyrite()
	p.MSID = []byte("0123456789ABCDEF")
	p.SIDTryLimit = 5
	p.GUDID[11] = 0x42
	p.DataRemovalMechanisms = feature.DataRemovalBlockErase | feature.DataRemovalUnmap
	sp := newAdminSP(p)
	p.MSID[0] = 'X'

	cPINs := sp.table(uid.Admin_C_PINTable)
	tests := []struct {
		name string
		got  any
		want any
	}{
		{"C_PIN_SID PIN", cPINs.row(uid.Admin_C_PIN_SIDRow).cells[schema.CPINPIN], []byte("0123456789ABCDEF")},
		{"C_PIN_SID TryLimit", cPINs.row(uid.Admin_C_PIN_SIDRow).cells[schema.CPINTryLimit], uint64(5)},
		{"C_PIN_SID Tries", cPINs.row(uid.Admin_C_PIN_SIDRow).cells[schema.CPINTries], uint64(0)},
		{"C_PIN_MSID PIN", cPINs.row(uid.Admin_C_PIN_MSIDRow).cells[schema.CPINPIN], []byte("0123456789ABCDEF")},
		{"C_PIN_MSID TryLimit", cPINs.row(uid.Admin_C_PIN_MSIDRow).cells[schema.CPINTryLimit], nil},
		{
			"GUDID", sp.table(uid.Admin_TPerInfoTable).row(uid.Admin_TPerInfoObj).cells[schema.TPerInfoGUDID],
			[]byte{0x02, 0x23, 0x00, 0x08, 0x55, 0x25, 0x40, 0x00, 0x00, 0x00, 0x00, 0x42},
		},
		{
			"ActiveDataRemovalMechanism",
			sp.table(uid.Admin_DataRemovalMechanismTable).row(uid.Admin_DataRemovalMechanismObj).cells[schema.DataRemovalMechanismActiveDataRemovalMechanism],
			uint64(schema.DataRemovalMechanismBlockErase),
		},
	}
	for _, tc := range tests {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

// TestAdminSPAccessControl checks the AccessControl table of the Admin SP:
// associations that Pyrite preconfigures, with their ACLs, and
// associations it does not have, among them those of the objects and
// methods that the TPer leaves out.
//
// Ref: Pyrite SSC v2.01 §4.2.1.5, Table 20.
func TestAdminSPAccessControl(t *testing.T) {
	sp := newAdminSP(Pyrite())
	present := []struct {
		name       string
		invokingID [8]byte
		methodID   uid.MethodID
		acl        []uid.RowUID
	}{
		{"Table.Next", uid.Base_TableTable, uid.OpalNext, []uid.RowUID{uid.ACE_Anybody}},
		{"TableObj.Get of the C_PIN table", uid.Base_TableRowForTable(uid.Admin_C_PINTable), uid.OpalGet, []uid.RowUID{uid.ACE_Anybody}},
		{"SPInfoObj.Get", uid.Base_SPInfoObj, uid.OpalGet, []uid.RowUID{uid.ACE_Anybody}},
		{"MethodIDObj.Get of Random", uid.OpalRandom, uid.OpalGet, []uid.RowUID{uid.ACE_Anybody}},
		{"AuthorityObj.Get of SID", uid.AuthoritySID, uid.OpalGet, []uid.RowUID{uid.ACE_Anybody}},
		{"C_PIN.Next", uid.Admin_C_PINTable, uid.OpalNext, []uid.RowUID{uid.ACE_Anybody}},
		{"C_PIN_SID.Get", uid.Admin_C_PIN_SIDRow, uid.OpalGet, []uid.RowUID{uid.ACE_C_PIN_SID_Get_NOPIN}},
		{"C_PIN_SID.Set", uid.Admin_C_PIN_SIDRow, uid.OpalSet, []uid.RowUID{uid.ACE_C_PIN_SID_Set_PIN}},
		{"C_PIN_MSID.Get", uid.Admin_C_PIN_MSIDRow, uid.OpalGet, []uid.RowUID{uid.ACE_C_PIN_MSID_Get_PIN}},
		{"TPerInfoObj.Set", uid.Admin_TPerInfoObj, uid.OpalSet, []uid.RowUID{uid.ACE_TPerInfo_Set_ProgrammaticResetEnable}},
		{"ThisSP.Authenticate", uid.InvokeIDThisSP, uid.OpalAuthenticate, []uid.RowUID{uid.ACE_Anybody}},
		{"ThisSP.Random", uid.InvokeIDThisSP, uid.OpalRandom, []uid.RowUID{uid.ACE_Anybody}},
		{"SPObj.Get of the Locking SP", uid.LockingSP, uid.OpalGet, []uid.RowUID{uid.ACE_Anybody}},
		{
			"DataRemovalMechanismObj.Set", uid.Admin_DataRemovalMechanismObj, uid.OpalSet,
			[]uid.RowUID{uid.ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism},
		},
	}
	for _, tc := range present {
		got, ok := sp.access[association{tc.invokingID, tc.methodID}]
		if !ok || !reflect.DeepEqual(got.acl, tc.acl) || !reflect.DeepEqual(got.getACLACL, []uid.RowUID{uid.ACE_Anybody}) {
			t.Errorf("%s: %+v, %t; want ACL %v and GetACLACL ACE_Anybody", tc.name, got, ok, tc.acl)
		}
	}
	absent := []struct {
		name       string
		invokingID [8]byte
		methodID   uid.MethodID
	}{
		{"AccessControl.Next", uid.Base_AccessControlTable, uid.OpalNext},
		{"SPInfo.Next", uid.Base_SPInfoTable, uid.OpalNext},
		{"TPerInfo.Next", uid.Admin_TPerInfoTable, uid.OpalNext},
		{"C_PIN.Get", uid.Admin_C_PINTable, uid.OpalGet},
		{"C_PIN_MSID.Set", uid.Admin_C_PIN_MSIDRow, uid.OpalSet},
		{"SID.Set", uid.AuthoritySID, uid.OpalSet},
		{"SPObj.Activate", uid.LockingSP, uid.OpalActivate},
		{"SPObj.Revert", uid.AdminSP, uid.OpalRevert},
		{"ThisSP.Get", uid.InvokeIDThisSP, uid.OpalGet},
	}
	for _, tc := range absent {
		if got, ok := sp.access[association{tc.invokingID, tc.methodID}]; ok {
			t.Errorf("%s: %+v, want no association", tc.name, got)
		}
	}
	// Next and Get on the objects of seven tables, Get on SPInfoObj, Next
	// on C_PIN, Get and Set on C_PIN_SID, TPerInfoObj and
	// DataRemovalMechanismObj, Get on C_PIN_MSID, and Authenticate and
	// Random on ThisSP.
	if got, want := len(sp.access), 52; got != want {
		t.Errorf("AccessControl table has %d associations, want %d", got, want)
	}
}

// TestLifeCycle reads the life cycle states of the SPs from the Admin
// SP's SP table.
//
// Ref: Pyrite SSC v2.01 §4.2.3.3, Table 27.
func TestLifeCycle(t *testing.T) {
	tp := newTPer(t)
	if got := tp.lifeCycle(tp.findSP(uid.AdminSP)); got != schema.LifeCycleStateManufactured {
		t.Errorf("Admin SP life cycle = %v, want Manufactured", got)
	}
	if got := tp.lifeCycle(tp.findSP(uid.LockingSP)); got != schema.LifeCycleStateManufacturedInactive {
		t.Errorf("Locking SP life cycle = %v, want Manufactured-Inactive", got)
	}
}

// TestRowOfMissingTable looks up objects in tables that an SP does not
// have, as the Locking SP does not before step 2e: there are none.
func TestRowOfMissingTable(t *testing.T) {
	sp := &securityProvider{uid: uid.LockingSP}
	if r := sp.table(uid.AuthorityTable).row(uid.AuthoritySID); r != nil {
		t.Errorf("row of a missing table = %+v, want nil", r)
	}
}
