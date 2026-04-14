package tpertable_test

import (
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// ---- Status Codes -------------------------------------------------------

func TestStatusCode_Values(t *testing.T) {
	// Spot-check values against Table 166.
	cases := []struct {
		name string
		sc   tpertable.StatusCode
		val  uint8
	}{
		{"SUCCESS", tpertable.StatusSuccess, 0x00},
		{"NOT_AUTHORIZED", tpertable.StatusNotAuthorized, 0x01},
		{"INVALID_PARAMETER", tpertable.StatusInvalidParameter, 0x0C},
		{"FAIL", tpertable.StatusFail, 0x3F},
		{"SP_DISABLED", tpertable.StatusSPDisabled, 0x05},
		{"TPER_MALFUNCTION", tpertable.StatusTPerMalfunction, 0x0F},
	}
	for _, c := range cases {
		if uint8(c.sc) != c.val {
			t.Errorf("%s = 0x%02X, want 0x%02X", c.name, uint8(c.sc), c.val)
		}
	}
}

// ---- Life Cycle ---------------------------------------------------------

func TestLifeCycle_Gate(t *testing.T) {
	cases := []struct {
		lc   tpertable.LifeCycle
		want tpertable.StatusCode
	}{
		{tpertable.LifeIssued, tpertable.StatusSuccess},
		{tpertable.LifeManufactured, tpertable.StatusSuccess},
		{tpertable.LifeIssuedDisabled, tpertable.StatusSPDisabled},
		{tpertable.LifeManufacturedInactive, tpertable.StatusSPDisabled},
		{tpertable.LifeIssuedFrozen, tpertable.StatusSPFrozen},
		{tpertable.LifeIssuedDisabledFrozen, tpertable.StatusSPFrozen},
		{tpertable.LifeFailed, tpertable.StatusSPFailed},
	}
	for _, c := range cases {
		if got := c.lc.GateStatus(); got != c.want {
			t.Errorf("%s.GateStatus = %s, want %s", c.lc, got, c.want)
		}
	}
}

func TestLifeCycle_IsOperational(t *testing.T) {
	if !tpertable.LifeIssued.IsOperational() {
		t.Error("Issued should be operational")
	}
	if !tpertable.LifeManufactured.IsOperational() {
		t.Error("Manufactured should be operational")
	}
	if tpertable.LifeManufacturedInactive.IsOperational() {
		t.Error("Manufactured-Inactive should not be operational")
	}
}

// ---- Object Table -------------------------------------------------------

var (
	testTableUID = uid.New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	testRow1     = uid.New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01)
	testRow2     = uid.New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02)
	testRow3     = uid.New(0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03)
)

func testTable() *tpertable.ObjectTable {
	return tpertable.NewObjectTable(testTableUID, "Test", []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
		{Number: 2, Name: "Value"},
	}, 10)
}

func TestObjectTable_InsertGetSet(t *testing.T) {
	tbl := testTable()
	sc := tbl.InsertRow(testRow1, tpertable.Row{
		0: testRow1.Bytes(),
		1: []byte("hello"),
	})
	if sc != tpertable.StatusSuccess {
		t.Fatalf("InsertRow = %s", sc)
	}
	v, ok := tbl.GetCell(testRow1, 1)
	if !ok || string(v) != "hello" {
		t.Fatalf("GetCell = %q ok=%v", v, ok)
	}
	sc = tbl.SetCell(testRow1, 1, []byte("world"))
	if sc != tpertable.StatusSuccess {
		t.Fatalf("SetCell = %s", sc)
	}
	v, _ = tbl.GetCell(testRow1, 1)
	if string(v) != "world" {
		t.Fatalf("after Set: %q", v)
	}
}

func TestObjectTable_InsertDuplicate(t *testing.T) {
	tbl := testTable()
	tbl.InsertRow(testRow1, nil)
	sc := tbl.InsertRow(testRow1, nil)
	if sc != tpertable.StatusUniquenessConflict {
		t.Fatalf("expected UNIQUENESS_CONFLICT, got %s", sc)
	}
}

func TestObjectTable_MaxRows(t *testing.T) {
	tbl := tpertable.NewObjectTable(testTableUID, "T", nil, 1)
	tbl.InsertRow(testRow1, nil)
	sc := tbl.InsertRow(testRow2, nil)
	if sc != tpertable.StatusInsufficientRows {
		t.Fatalf("expected INSUFFICIENT_ROWS, got %s", sc)
	}
}

func TestObjectTable_Next(t *testing.T) {
	tbl := testTable()
	tbl.InsertRow(testRow1, nil)
	tbl.InsertRow(testRow2, nil)
	tbl.InsertRow(testRow3, nil)

	got := tbl.Next(uid.Null, 2)
	if len(got) != 2 || got[0] != testRow1 || got[1] != testRow2 {
		t.Fatalf("Next(null,2) = %v", got)
	}
	got = tbl.Next(testRow2, 10)
	if len(got) != 1 || got[0] != testRow3 {
		t.Fatalf("Next(row2,10) = %v", got)
	}
	got = tbl.Next(testRow3, 10)
	if len(got) != 0 {
		t.Fatalf("Next(row3,10) = %v", got)
	}
}

func TestObjectTable_DeleteRow(t *testing.T) {
	tbl := testTable()
	tbl.InsertRow(testRow1, nil)
	sc := tbl.DeleteRow(testRow1)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("DeleteRow = %s", sc)
	}
	if tbl.HasRow(testRow1) {
		t.Fatal("row still exists after delete")
	}
	sc = tbl.DeleteRow(testRow1)
	if sc != tpertable.StatusInvalidParameter {
		t.Fatalf("double delete = %s", sc)
	}
}

// ---- Byte Table ---------------------------------------------------------

func TestByteTable_ReadWrite(t *testing.T) {
	bt := tpertable.NewByteTable(testTableUID, "MBR", 1024)
	src := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	sc := bt.Write(100, src)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Write = %s", sc)
	}
	buf := make([]byte, 4)
	sc = bt.Read(100, buf)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Read = %s", sc)
	}
	for i, b := range src {
		if buf[i] != b {
			t.Fatalf("byte %d: %#x vs %#x", i, buf[i], b)
		}
	}
}

func TestByteTable_OutOfBounds(t *testing.T) {
	bt := tpertable.NewByteTable(testTableUID, "T", 10)
	if sc := bt.Write(8, []byte{1, 2, 3}); sc != tpertable.StatusInvalidParameter {
		t.Fatalf("Write OOB = %s", sc)
	}
	if sc := bt.Read(8, make([]byte, 3)); sc != tpertable.StatusInvalidParameter {
		t.Fatalf("Read OOB = %s", sc)
	}
}

// ---- ACE / ACL ----------------------------------------------------------

func TestACE_EvalLeaf(t *testing.T) {
	auth := uid.New(0, 0, 0, 9, 0, 0, 0, 6) // SID
	authed := map[uid.UID]bool{auth: true}
	ace := tpertable.ACEAuthority{Authority: auth}
	if !ace.Eval(authed) {
		t.Fatal("ACEAuthority should match")
	}
	other := uid.New(0, 0, 0, 9, 0, 0, 0, 1) // Anybody
	if ace.Eval(map[uid.UID]bool{other: true}) {
		t.Fatal("ACEAuthority should not match different authority")
	}
}

func TestACE_EvalAndOr(t *testing.T) {
	a1 := uid.New(0, 0, 0, 0, 0, 0, 0, 1)
	a2 := uid.New(0, 0, 0, 0, 0, 0, 0, 2)
	authedBoth := map[uid.UID]bool{a1: true, a2: true}
	authedOne := map[uid.UID]bool{a1: true}

	and := tpertable.ACEAnd{Children: []tpertable.ACEExpr{
		tpertable.ACEAuthority{Authority: a1},
		tpertable.ACEAuthority{Authority: a2},
	}}
	if !and.Eval(authedBoth) {
		t.Fatal("AND(a1,a2) should be true when both authed")
	}
	if and.Eval(authedOne) {
		t.Fatal("AND(a1,a2) should be false with only a1")
	}

	or := tpertable.ACEOr{Children: []tpertable.ACEExpr{
		tpertable.ACEAuthority{Authority: a1},
		tpertable.ACEAuthority{Authority: a2},
	}}
	if !or.Eval(authedOne) {
		t.Fatal("OR(a1,a2) should be true with a1")
	}
	if or.Eval(map[uid.UID]bool{}) {
		t.Fatal("OR(a1,a2) should be false with none")
	}
}

func TestACLStore_CheckAccess(t *testing.T) {
	store := tpertable.NewACLStore()
	invoking := uid.New(0, 0, 0, 2, 0, 0, 0, 1)
	method := uid.New(0, 0, 0, 6, 0, 0, 0, 0x16) // MethodGet

	auth := uid.AuthSID
	store.Add(tpertable.ACL{
		InvokingUID: invoking,
		MethodUID:   method,
		ACEs:        []tpertable.ACEExpr{tpertable.ACEAuthority{Authority: auth}},
	})

	authed := map[uid.UID]bool{auth: true}
	if sc := store.CheckAccess(invoking, method, authed); sc != tpertable.StatusSuccess {
		t.Fatalf("expected SUCCESS, got %s", sc)
	}
	if sc := store.CheckAccess(invoking, method, map[uid.UID]bool{}); sc != tpertable.StatusNotAuthorized {
		t.Fatalf("expected NOT_AUTHORIZED, got %s", sc)
	}
	// Non-existent (invoking, method) pair.
	if sc := store.CheckAccess(invoking, uid.Null, authed); sc != tpertable.StatusNotAuthorized {
		t.Fatalf("expected NOT_AUTHORIZED for missing ACL, got %s", sc)
	}
}

// ---- SP -----------------------------------------------------------------

func TestSP_GateMethod(t *testing.T) {
	sp := tpertable.NewSP(uid.Null, "Test", tpertable.LifeManufacturedInactive)
	if sc := sp.GateMethod(); sc != tpertable.StatusSPDisabled {
		t.Fatalf("expected SP_DISABLED, got %s", sc)
	}
	sp.Life = tpertable.LifeManufactured
	if sc := sp.GateMethod(); sc != tpertable.StatusSuccess {
		t.Fatalf("expected SUCCESS, got %s", sc)
	}
}

// ---- Builder + TPer -----------------------------------------------------

func TestBuilder_EndToEnd(t *testing.T) {
	tper := tpertable.NewTPer()
	adminUID := uid.New(0, 0, 0x02, 0x05, 0, 0, 0, 1)
	lockUID := uid.New(0, 0, 0x02, 0x05, 0, 0, 0, 2)
	tableTableUID := uid.TableTable
	pinTableUID := uid.CPINTable
	row1 := uid.New(0, 0, 0, 0x0B, 0, 0, 0, 1)

	b := tpertable.NewBuilder(tper)
	b.AddSP(adminUID, "Admin", tpertable.LifeIssued).
		AddObjectTable(tableTableUID, "Table", nil, 0).
		AddObjectTable(pinTableUID, "C_PIN", []tpertable.Column{
			{Number: 0, Name: "UID"},
			{Number: 3, Name: "PIN", Secret: true},
		}, 0).
		InsertRow(pinTableUID, row1, tpertable.Row{
			0: row1.Bytes(),
			3: []byte("msid-secret"),
		}).
		AddACL(row1, uid.MethodGet, tpertable.ACEAuthority{Authority: uid.AuthSID})

	b.AddSP(lockUID, "Locking", tpertable.LifeManufacturedInactive).
		AddByteTable(uid.MBRTable, "MBR", 4096)

	// Verify Admin SP.
	admin := tper.SP(adminUID)
	if admin == nil {
		t.Fatal("Admin SP not found")
	}
	pinTbl := admin.ObjectTable(pinTableUID)
	if pinTbl == nil {
		t.Fatal("C_PIN table not found")
	}
	v, ok := pinTbl.GetCell(row1, 3)
	if !ok || string(v) != "msid-secret" {
		t.Fatalf("C_PIN row1 col 3 = %q ok=%v", v, ok)
	}

	// Verify Locking SP.
	lock := tper.SP(lockUID)
	if lock == nil {
		t.Fatal("Locking SP not found")
	}
	if lock.Life != tpertable.LifeManufacturedInactive {
		t.Fatalf("Locking life = %s", lock.Life)
	}
	mbr := lock.ByteTable(uid.MBRTable)
	if mbr == nil || mbr.Size() != 4096 {
		t.Fatal("MBR byte table missing or wrong size")
	}

	// Verify ACL.
	sc := admin.ACLs.CheckAccess(row1, uid.MethodGet, map[uid.UID]bool{uid.AuthSID: true})
	if sc != tpertable.StatusSuccess {
		t.Fatalf("ACL check = %s", sc)
	}
}

func TestTPer_ResetSP(t *testing.T) {
	tper := tpertable.NewTPer()
	spUID := uid.New(0, 0, 0, 0, 0, 0, 0, 1)
	tblUID := uid.New(0, 0, 0, 1, 0, 0, 0, 0)
	rowUID := uid.New(0, 0, 0, 1, 0, 0, 0, 1)

	b := tpertable.NewBuilder(tper)
	b.AddSP(spUID, "Test", tpertable.LifeIssued).
		AddObjectTable(tblUID, "T", nil, 0).
		InsertRow(tblUID, rowUID, tpertable.Row{0: []byte{1}}).
		AddByteTable(uid.MBRTable, "B", 8)

	// Write some data.
	sp := tper.SP(spUID)
	bt := sp.ByteTable(uid.MBRTable)
	bt.Write(0, []byte{0xFF, 0xFF})

	tper.ResetSP(spUID)

	ot := sp.ObjectTable(tblUID)
	if ot.RowCount() != 0 {
		t.Fatalf("expected 0 rows after reset, got %d", ot.RowCount())
	}
	if bt.Data[0] != 0 || bt.Data[1] != 0 {
		t.Fatal("byte table not zeroed after reset")
	}
}
