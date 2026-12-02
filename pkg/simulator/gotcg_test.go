package simulator_test

import (
	"reflect"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The tests in this file are the gates of the stages and steps in
// docs/roadmap.md: go-tcg-storage, an implementation of the host side that
// the simulator does not share behaviour with, drives the simulated
// Pyrite SSC 2.01 drive through its public API.

// openCore opens a simulated drive through go-tcg-storage's high-level
// API and closes it when the test ends.
func openCore(t *testing.T) *core.Core {
	t.Helper()
	sim, err := simulator.New()
	if err != nil {
		t.Fatalf("simulator.New: %v", err)
	}
	c, err := core.NewCoreFromDrive(sim)
	if err != nil {
		t.Fatalf("core.NewCoreFromDrive: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return c
}

// TestGoTCGStorageDiscovery0 checks every field of go-tcg-storage's
// Level 0 Discovery result: the four descriptors Pyrite SSC 2.01 requires,
// and nothing else.
//
// Ref: Pyrite SSC v2.01 §3.1.1, Tables 3–7.
func TestGoTCGStorageDiscovery0(t *testing.T) {
	c := openCore(t)
	want := core.Level0Discovery{
		MinorVersion: 1,
		TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
		Locking:      &feature.Locking{LockingSupported: true},
		PyriteV2: &feature.PyriteV2{
			CommonSSC: feature.CommonSSC{BaseComID: 0x1000, NumComID: 1},
		},
		DataRemoval: &feature.DataRemoval{
			SupportedMechanisms: feature.DataRemovalOverwriteDataErase,
		},
	}
	// Compare field by field, so a failure names the feature.
	got, w := reflect.ValueOf(*c.Level0Discovery), reflect.ValueOf(want)
	for i := 0; i < got.NumField(); i++ {
		if g, f := got.Field(i).Interface(), w.Field(i).Interface(); !reflect.DeepEqual(g, f) {
			t.Errorf("%s = %+v, want %+v", got.Type().Field(i).Name, g, f)
		}
	}
}

// TestGoTCGStorageComIDManagement runs go-tcg-storage's ComID management
// on the base ComID that Level 0 Discovery reports: the ComID is valid and
// its stack resets. GET_COMID fails, as on drives without dynamic ComIDs,
// so core.FindComID falls back to the base ComID.
//
// Ref: Core Spec §3.3.4.7.4, §3.3.4.7.5; Pyrite SSC v2.01 §3.2.2,
// §3.3.3, Table 4.
func TestGoTCGStorageComIDManagement(t *testing.T) {
	c := openCore(t)
	base := core.ComID(c.PyriteV2.BaseComID)
	if valid, err := core.IsComIDValid(c.DriveIntf, base); err != nil || !valid {
		t.Errorf("core.IsComIDValid(0x%04x) = %t, %v, want true", base, valid, err)
	}
	if err := core.StackReset(c.DriveIntf, base); err != nil {
		t.Errorf("core.StackReset(0x%04x) = %v", base, err)
	}
	if _, err := core.IsComIDValid(c.DriveIntf, base+1); err != drive.ErrNotSupported {
		t.Errorf("core.IsComIDValid(0x%04x) error = %v, want %v", base+1, err, drive.ErrNotSupported)
	}
	if _, err := core.GetComID(c.DriveIntf); err != drive.ErrNotSupported {
		t.Errorf("core.GetComID error = %v, want %v", err, drive.ErrNotSupported)
	}
	comID, level, err := core.FindComID(c.DriveIntf, c.Level0Discovery)
	if err != nil || comID != base || level != core.ProtocolLevelCore {
		t.Errorf("core.FindComID = 0x%04x, %v, %v, want 0x%04x, %v", comID, level, err, base, core.ProtocolLevelCore)
	}
}

// TestGoTCGStorageSecurityProtocols checks the security protocols that
// go-tcg-storage finds: 0x00, 0x01 and 0x02, which every SSC requires.
//
// Ref: SPC-4 §7.7.1.3, Table 512; Pyrite SSC v2.01 §3.3.2.
func TestGoTCGStorageSecurityProtocols(t *testing.T) {
	got, err := drive.SecurityProtocols(openCore(t).DriveIntf)
	if err != nil {
		t.Fatalf("drive.SecurityProtocols: %v", err)
	}
	want := []drive.SecurityProtocol{
		drive.SecurityProtocolInformation, drive.SecurityProtocolTCGManagement, drive.SecurityProtocolTCGTPer,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("drive.SecurityProtocols = %v, want %v", got, want)
	}
}
