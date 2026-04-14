package pyrite_test

import (
	"bytes"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/ssc/pyrite"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// testMSID is a fixed MSID used across all tests.
var testMSID = []byte("test-msid-1234567890abcdef")

func applyDefault() pyrite.Result {
	return pyrite.Apply(pyrite.Options{
		MSID:      testMSID,
		BaseComID: 1,
		NumComIDs: 1,
	})
}

// TestApply_CreatesAdminSP verifies that Apply creates an Admin SP in
// the Issued life-cycle state with the expected preconfigured tables.
//
// Reference: Pyrite SSC v2.01 §4.2.
func TestApply_CreatesAdminSP(t *testing.T) {
	r := applyDefault()

	adminSP := r.TPer.SP(uid.RowSPAdmin)
	if adminSP == nil {
		t.Fatal("Admin SP not found")
	}
	if adminSP.Life != tpertable.LifeIssued {
		t.Fatalf("Admin SP life = %s, want Issued", adminSP.Life)
	}
	if adminSP.Name != "Admin" {
		t.Fatalf("Admin SP name = %q, want \"Admin\"", adminSP.Name)
	}

	// C_PIN table should exist with SID and MSID rows.
	cpinTbl := adminSP.ObjectTable(uid.CPINTable)
	if cpinTbl == nil {
		t.Fatal("Admin SP C_PIN table not found")
	}
	if !cpinTbl.HasRow(uid.RowCPINSID) {
		t.Fatal("C_PIN_SID row missing from Admin SP")
	}
	if !cpinTbl.HasRow(pyrite.RowCPINMSID) {
		t.Fatal("C_PIN_MSID row missing from Admin SP")
	}

	// C_PIN_SID.PIN should equal the provided MSID.
	pin, ok := cpinTbl.GetCell(uid.RowCPINSID, 3)
	if !ok {
		t.Fatal("C_PIN_SID PIN column not found")
	}
	if !bytes.Equal(pin, testMSID) {
		t.Fatalf("C_PIN_SID PIN = %q, want %q", pin, testMSID)
	}

	// Authority table with SID.
	authTbl := adminSP.ObjectTable(uid.AuthorityTable)
	if authTbl == nil {
		t.Fatal("Admin SP Authority table not found")
	}
	if !authTbl.HasRow(uid.AuthSID) {
		t.Fatal("SID authority row missing from Admin SP")
	}

	// SPInfo table.
	if adminSP.ObjectTable(uid.SPInfoTable) == nil {
		t.Fatal("Admin SP SPInfo table not found")
	}

	// SPTemplates table.
	if adminSP.ObjectTable(uid.SPTemplatesTable) == nil {
		t.Fatal("Admin SP SPTemplates table not found")
	}

	// SP table lists Admin and Locking SPs.
	spTbl := adminSP.ObjectTable(uid.SPTable)
	if spTbl == nil {
		t.Fatal("Admin SP SP table not found")
	}
	if !spTbl.HasRow(uid.RowSPAdmin) {
		t.Fatal("SP table missing Admin SP row")
	}
	if !spTbl.HasRow(pyrite.RowSPLocking) {
		t.Fatal("SP table missing Locking SP row")
	}
}

// TestApply_CreatesLockingSP verifies that Apply creates a Locking SP
// in the Manufactured-Inactive state with required tables.
//
// Reference: Pyrite SSC v2.01 §4.3.
func TestApply_CreatesLockingSP(t *testing.T) {
	r := applyDefault()

	lockingSP := r.TPer.SP(pyrite.RowSPLocking)
	if lockingSP == nil {
		t.Fatal("Locking SP not found")
	}
	if lockingSP.Life != tpertable.LifeManufacturedInactive {
		t.Fatalf("Locking SP life = %s, want Manufactured-Inactive", lockingSP.Life)
	}
	if lockingSP.Name != "Locking" {
		t.Fatalf("Locking SP name = %q, want \"Locking\"", lockingSP.Name)
	}

	// C_PIN table.
	if lockingSP.ObjectTable(uid.CPINTable) == nil {
		t.Fatal("Locking SP C_PIN table not found")
	}

	// Authority table.
	if lockingSP.ObjectTable(uid.AuthorityTable) == nil {
		t.Fatal("Locking SP Authority table not found")
	}

	// LockingInfo table.
	liTbl := lockingSP.ObjectTable(uid.LockingInfoTable)
	if liTbl == nil {
		t.Fatal("Locking SP LockingInfo table not found")
	}
	if !liTbl.HasRow(uid.RowLockingInfo) {
		t.Fatal("LockingInfo singleton row missing")
	}

	// Locking table with global range.
	lockTbl := lockingSP.ObjectTable(uid.LockingTable)
	if lockTbl == nil {
		t.Fatal("Locking SP Locking table not found")
	}
	if !lockTbl.HasRow(uid.RowLockingGlobalRange) {
		t.Fatal("Global Range row missing from Locking table")
	}

	// DataStore byte table.
	if lockingSP.ByteTable(pyrite.DataStoreTable) == nil {
		t.Fatal("Locking SP DataStore byte table not found")
	}
}

// TestApply_ExtraFeatures verifies that Apply returns the Pyrite SSC
// and Data Removal Mechanism feature descriptors.
//
// Reference: Pyrite SSC v2.01 §3.1.1.4, §3.1.1.5.
func TestApply_ExtraFeatures(t *testing.T) {
	r := applyDefault()

	if len(r.ExtraFeatures) != 2 {
		t.Fatalf("ExtraFeatures count = %d, want 2", len(r.ExtraFeatures))
	}

	var foundPyrite, foundDR bool
	for _, f := range r.ExtraFeatures {
		switch f.Code {
		case pyrite.FeaturePyriteSSC:
			foundPyrite = true
			if f.Version != 0x02 {
				t.Errorf("Pyrite feature version = %d, want 2", f.Version)
			}
			if len(f.Data) != 12 {
				t.Errorf("Pyrite feature data length = %d, want 12", len(f.Data))
			}
		case pyrite.FeatureDataRemoval:
			foundDR = true
			if f.Version != 0x01 {
				t.Errorf("DataRemoval feature version = %d, want 1", f.Version)
			}
			if len(f.Data) != 12 {
				t.Errorf("DataRemoval feature data length = %d, want 12", len(f.Data))
			}
		}
	}
	if !foundPyrite {
		t.Error("Pyrite SSC feature descriptor (0x0303) not found")
	}
	if !foundDR {
		t.Error("Data Removal feature descriptor (0x0404) not found")
	}
}

// TestActivate_TransitionsLockingSP verifies that the Activate method
// transitions the Locking SP from Manufactured-Inactive to
// Manufactured.
//
// Reference: Pyrite SSC v2.01 §5.1.1.
func TestActivate_TransitionsLockingSP(t *testing.T) {
	r := applyDefault()

	lockingSP := r.TPer.SP(pyrite.RowSPLocking)
	if lockingSP.Life != tpertable.LifeManufacturedInactive {
		t.Fatalf("pre-condition: Locking SP life = %s, want Manufactured-Inactive", lockingSP.Life)
	}

	// Invoke Activate on RowSPLocking.
	h := r.Registry.Lookup(pyrite.RowSPLocking, pyrite.MethodActivate)
	if h == nil {
		t.Fatal("Activate handler not found")
	}

	adminSP := r.TPer.SP(uid.RowSPAdmin)
	ctx := &method.Context{
		SP:          adminSP,
		InvokingUID: pyrite.RowSPLocking,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	_, sc := h(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Activate status = %s, want SUCCESS", sc)
	}

	if lockingSP.Life != tpertable.LifeManufactured {
		t.Fatalf("Locking SP life after Activate = %s, want Manufactured", lockingSP.Life)
	}
}

// TestActivate_RejectsAlreadyActivated verifies that calling Activate
// on an already-Manufactured SP returns an error.
func TestActivate_RejectsAlreadyActivated(t *testing.T) {
	r := applyDefault()

	// First activate.
	h := r.Registry.Lookup(pyrite.RowSPLocking, pyrite.MethodActivate)
	ctx := &method.Context{
		SP:          r.TPer.SP(uid.RowSPAdmin),
		InvokingUID: pyrite.RowSPLocking,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	_, sc := h(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("first Activate status = %s", sc)
	}

	// Second activate should fail.
	_, sc = h(ctx, nil)
	if sc == tpertable.StatusSuccess {
		t.Fatal("second Activate should have failed")
	}
}

// TestRevert_RestoresFactoryState verifies that Revert on the Locking
// SP restores it to OFS (tables cleared, life cycle reverted to
// Manufactured-Inactive, C_PIN_SID reset to MSID).
//
// Reference: Pyrite SSC v2.01 §5.1.2.
func TestRevert_RestoresFactoryState(t *testing.T) {
	r := applyDefault()

	// Activate the Locking SP first.
	activateH := r.Registry.Lookup(pyrite.RowSPLocking, pyrite.MethodActivate)
	adminSP := r.TPer.SP(uid.RowSPAdmin)
	ctx := &method.Context{
		SP:          adminSP,
		InvokingUID: pyrite.RowSPLocking,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	_, sc := activateH(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Activate status = %s", sc)
	}

	lockingSP := r.TPer.SP(pyrite.RowSPLocking)
	if lockingSP.Life != tpertable.LifeManufactured {
		t.Fatalf("Locking SP not Manufactured after Activate")
	}

	// Modify the C_PIN_SID PIN to simulate an ownership change.
	cpinTbl := lockingSP.ObjectTable(uid.CPINTable)
	cpinTbl.SetCell(uid.RowCPINSID, 3, []byte("custom-pin"))

	// Revert the Locking SP.
	revertH := r.Registry.Lookup(pyrite.RowSPLocking, pyrite.MethodRevert)
	if revertH == nil {
		t.Fatal("Revert handler not found")
	}
	_, sc = revertH(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Revert status = %s", sc)
	}

	// Life cycle should be back to Manufactured-Inactive.
	if lockingSP.Life != tpertable.LifeManufacturedInactive {
		t.Fatalf("Locking SP life after Revert = %s, want Manufactured-Inactive", lockingSP.Life)
	}

	// C_PIN_SID.PIN should be reset to MSID.
	cpinTbl = lockingSP.ObjectTable(uid.CPINTable)
	if cpinTbl == nil {
		t.Fatal("C_PIN table missing after Revert")
	}
	pin, ok := cpinTbl.GetCell(uid.RowCPINSID, 3)
	if !ok {
		t.Fatal("C_PIN_SID PIN column missing after Revert")
	}
	if !bytes.Equal(pin, testMSID) {
		t.Fatalf("C_PIN_SID PIN after Revert = %q, want %q", pin, testMSID)
	}

	// LockingInfo row should be present again.
	liTbl := lockingSP.ObjectTable(uid.LockingInfoTable)
	if liTbl == nil {
		t.Fatal("LockingInfo table missing after Revert")
	}
	if !liTbl.HasRow(uid.RowLockingInfo) {
		t.Fatal("LockingInfo row missing after Revert")
	}

	// Global range row should be present again.
	lockTbl := lockingSP.ObjectTable(uid.LockingTable)
	if lockTbl == nil {
		t.Fatal("Locking table missing after Revert")
	}
	if !lockTbl.HasRow(uid.RowLockingGlobalRange) {
		t.Fatal("Global Range row missing after Revert")
	}
}

// TestRevert_AdminSP verifies that Revert on the Admin SP restores
// its factory state and resets C_PIN_SID to MSID.
//
// Reference: Pyrite SSC v2.01 §5.1.2.2.1.
func TestRevert_AdminSP(t *testing.T) {
	r := applyDefault()

	adminSP := r.TPer.SP(uid.RowSPAdmin)

	// Change the SID PIN.
	cpinTbl := adminSP.ObjectTable(uid.CPINTable)
	cpinTbl.SetCell(uid.RowCPINSID, 3, []byte("changed"))

	// Revert Admin SP.
	revertH := r.Registry.Lookup(uid.RowSPAdmin, pyrite.MethodRevert)
	if revertH == nil {
		t.Fatal("Revert handler for Admin SP not found")
	}
	ctx := &method.Context{
		SP:          adminSP,
		InvokingUID: uid.RowSPAdmin,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	_, sc := revertH(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Revert status = %s", sc)
	}

	// C_PIN_SID.PIN should be MSID again.
	cpinTbl = adminSP.ObjectTable(uid.CPINTable)
	pin, ok := cpinTbl.GetCell(uid.RowCPINSID, 3)
	if !ok {
		t.Fatal("C_PIN_SID PIN column missing after Revert")
	}
	if !bytes.Equal(pin, testMSID) {
		t.Fatalf("C_PIN_SID PIN after Revert = %q, want MSID", pin)
	}

	// SP table should still have both SP rows.
	spTbl := adminSP.ObjectTable(uid.SPTable)
	if spTbl == nil {
		t.Fatal("SP table missing after Admin Revert")
	}
	if !spTbl.HasRow(uid.RowSPAdmin) {
		t.Fatal("Admin SP row missing from SP table after Revert")
	}
	if !spTbl.HasRow(pyrite.RowSPLocking) {
		t.Fatal("Locking SP row missing from SP table after Revert")
	}
}

// TestRevertSP_SelfRevert verifies that RevertSP from inside the
// Locking SP reverts it and returns an EndOfSession signal.
//
// Reference: Pyrite SSC v2.01 §5.1.3.
func TestRevertSP_SelfRevert(t *testing.T) {
	r := applyDefault()

	// Activate first.
	activateH := r.Registry.Lookup(pyrite.RowSPLocking, pyrite.MethodActivate)
	adminCtx := &method.Context{
		SP:          r.TPer.SP(uid.RowSPAdmin),
		InvokingUID: pyrite.RowSPLocking,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	_, sc := activateH(adminCtx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Activate status = %s", sc)
	}

	lockingSP := r.TPer.SP(pyrite.RowSPLocking)

	// Invoke RevertSP from the Locking SP session.
	revertSPH := r.Registry.Lookup(uid.ThisSP, pyrite.MethodRevertSP)
	if revertSPH == nil {
		t.Fatal("RevertSP handler not found")
	}
	lockingCtx := &method.Context{
		SP:          lockingSP,
		InvokingUID: uid.ThisSP,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	results, sc := revertSPH(lockingCtx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("RevertSP status = %s", sc)
	}

	// Should return EndOfSession token to signal session closure.
	if len(results) == 0 {
		t.Fatal("RevertSP returned no tokens")
	}

	// Life cycle should revert to Manufactured-Inactive.
	if lockingSP.Life != tpertable.LifeManufacturedInactive {
		t.Fatalf("Locking SP life after RevertSP = %s, want Manufactured-Inactive", lockingSP.Life)
	}

	// C_PIN_SID should be MSID.
	cpinTbl := lockingSP.ObjectTable(uid.CPINTable)
	pin, ok := cpinTbl.GetCell(uid.RowCPINSID, 3)
	if !ok {
		t.Fatal("C_PIN_SID PIN missing after RevertSP")
	}
	if !bytes.Equal(pin, testMSID) {
		t.Fatalf("C_PIN_SID PIN after RevertSP = %q, want %q", pin, testMSID)
	}
}

// TestApply_NilMSID verifies that Apply generates a random MSID when
// Options.MSID is nil.
func TestApply_NilMSID(t *testing.T) {
	r := pyrite.Apply(pyrite.Options{
		BaseComID: 1,
		NumComIDs: 1,
	})
	adminSP := r.TPer.SP(uid.RowSPAdmin)
	cpinTbl := adminSP.ObjectTable(uid.CPINTable)
	pin, ok := cpinTbl.GetCell(uid.RowCPINSID, 3)
	if !ok {
		t.Fatal("C_PIN_SID PIN column not found")
	}
	if len(pin) != 32 {
		t.Fatalf("auto-generated MSID length = %d, want 32", len(pin))
	}
}

// TestApply_CustomDataStoreSize verifies that a non-default DataStore
// size is respected.
func TestApply_CustomDataStoreSize(t *testing.T) {
	r := pyrite.Apply(pyrite.Options{
		MSID:          testMSID,
		BaseComID:     1,
		NumComIDs:     1,
		DataStoreSize: 8192,
	})
	lockingSP := r.TPer.SP(pyrite.RowSPLocking)
	ds := lockingSP.ByteTable(pyrite.DataStoreTable)
	if ds == nil {
		t.Fatal("DataStore byte table not found")
	}
	if ds.Size() != 8192 {
		t.Fatalf("DataStore size = %d, want 8192", ds.Size())
	}
}
