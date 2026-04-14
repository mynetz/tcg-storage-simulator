package simdrive_test

import (
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/simdrive"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// TestSimDrive_Discovery0 demonstrates using go-tcg-storage's Core
// package to perform a Level 0 Discovery against the simulator —
// the same operation that tcgdiskstat uses to enumerate drive features.
//
// Reference: Core Spec v2.01 §3.3.6 "Level 0 Discovery".
func TestSimDrive_Discovery0(t *testing.T) {
	sim, err := simdrive.NewPyrite(simdrive.PyriteConfig{
		MSID: []byte("test-discovery-msid"),
	})
	if err != nil {
		t.Fatalf("NewPyrite: %v", err)
	}

	d := simdrive.NewSimDrive(sim)
	ident, err := d.Identify()
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}

	// Construct a Core the same way NewCore does, but using the
	// SimDrive instead of a physical device path.
	c := &core.Core{
		DriveIntf: d,
		DiskInfo: core.DiskInfo{
			Identity:        ident,
			Level0Discovery: &core.Level0Discovery{},
		},
	}

	if err := c.Discovery0(); err != nil {
		t.Fatalf("Discovery0: %v", err)
	}
	d0 := c.Level0Discovery

	// --- Verify features (tcgdiskstat checks these to build its table) ---

	if d0.TPer == nil {
		t.Fatal("TPer feature not present in L0 Discovery")
	}
	if !d0.TPer.SyncSupported {
		t.Error("TPer.SyncSupported should be true")
	}
	if !d0.TPer.ComIDMgmtSupported {
		t.Error("TPer.ComIDMgmtSupported should be true")
	}
	if !d0.TPer.StreamingSupported {
		t.Error("TPer.StreamingSupported should be true")
	}

	if d0.Locking == nil {
		t.Fatal("Locking feature not present in L0 Discovery")
	}
	if !d0.Locking.LockingSupported {
		t.Error("Locking.LockingSupported should be true")
	}

	if d0.PyriteV2 == nil {
		t.Fatal("PyriteV2 feature not present in L0 Discovery")
	}
	if d0.PyriteV2.BaseComID == 0 {
		t.Error("PyriteV2.BaseComID should be non-zero")
	}
	if d0.PyriteV2.NumComID == 0 {
		t.Error("PyriteV2.NumComID should be non-zero")
	}

	if d0.DataRemoval == nil {
		t.Fatal("DataRemoval feature not present in L0 Discovery")
	}

	// --- Log a summary similar to tcgdiskstat ---

	t.Logf("Identity: %s", ident)
	t.Logf("TPer: Sync=%v Async=%v AckNak=%v BufMgmt=%v Streaming=%v ComIDMgmt=%v",
		d0.TPer.SyncSupported, d0.TPer.AsyncSupported,
		d0.TPer.AckNakSupported, d0.TPer.BufferMgmtSupported,
		d0.TPer.StreamingSupported, d0.TPer.ComIDMgmtSupported)
	t.Logf("Locking: Supported=%v Enabled=%v Locked=%v MediaEncryption=%v MBR=%v/%v",
		d0.Locking.LockingSupported, d0.Locking.LockingEnabled,
		d0.Locking.Locked, d0.Locking.MediaEncryption,
		d0.Locking.MBREnabled, d0.Locking.MBRDone)
	t.Logf("Pyrite V2: BaseComID=0x%04X NumComIDs=%d C_PIN_SID_Indicator=%d",
		d0.PyriteV2.BaseComID, d0.PyriteV2.NumComID,
		d0.PyriteV2.InitialCPINSIDIndicator)
	t.Logf("SSC: Pyrite 2")
}

// TestSimDrive_SecurityProtocols verifies that go-tcg-storage's
// SecurityProtocols helper correctly parses the simulator's Security
// Protocol List response.
//
// Reference: SPC-4 §7.7.1, TCG SIIS §2.1.2.
func TestSimDrive_SecurityProtocols(t *testing.T) {
	sim, err := simdrive.NewPyrite(simdrive.PyriteConfig{
		MSID: []byte("test-spl-msid"),
	})
	if err != nil {
		t.Fatalf("NewPyrite: %v", err)
	}

	d := simdrive.NewSimDrive(sim)
	protos, err := drive.SecurityProtocols(d)
	if err != nil {
		t.Fatalf("SecurityProtocols: %v", err)
	}

	// The simulator reports protocols 0x00, 0x01, 0x02.
	want := map[drive.SecurityProtocol]bool{
		drive.SecurityProtocolInformation:   false,
		drive.SecurityProtocolTCGManagement: false,
		drive.SecurityProtocolTCGTPer:       false,
	}
	for _, p := range protos {
		if _, ok := want[p]; ok {
			want[p] = true
		}
	}
	for p, found := range want {
		if !found {
			t.Errorf("security protocol %d not reported", p)
		}
	}
	t.Logf("Supported protocols: %v", protos)
}
