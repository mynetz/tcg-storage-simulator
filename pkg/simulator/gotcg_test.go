package simulator_test

import (
	"reflect"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The tests in this file are the gate of stage 1 in docs/roadmap.md:
// go-tcg-storage, an implementation of the host side that the simulator
// does not share behaviour with, discovers the simulated drive as a
// Pyrite SSC 2.01 drive.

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
