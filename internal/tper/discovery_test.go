package tper

import (
	"bytes"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// level0Pyrite is the Level 0 Discovery response of the default profile,
// written down from the specification tables rather than produced by the
// encoders. Its TPer and Locking descriptors equal those of a WD PC SN740,
// a Pyrite SSC 2.01 drive in its factory state.
var level0Pyrite = []byte{
	// Header (Core Spec Table 39): length 0x84, data structure version
	// 0x0000/0x0001, 8 reserved and 32 vendor specific bytes.
	0x00, 0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x01,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	// TPer (Core Spec Table 42): version 1; Sync and Streaming supported.
	0x00, 0x01, 0x10, 0x0C, 0x11, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	// Locking (Pyrite SSC Table 5): version 2; Locking Supported, MBR
	// Shadowing Not Supported.
	0x00, 0x02, 0x20, 0x0C, 0x41, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	// Pyrite SSC V2.00 (Pyrite SSC Table 6): version 1; base ComID
	// 0x1000, one ComID, C_PIN_SID fields 0x00.
	0x03, 0x03, 0x10, 0x10, 0x10, 0x00, 0x00, 0x01,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	// Supported Data Removal Mechanism (Pyrite SSC Table 7): version 1;
	// Overwrite Data Erase, no removal times.
	0x04, 0x04, 0x10, 0x20, 0x00, 0x00, 0x01, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
}

// TestLevel0Discovery checks the Level 0 Discovery response of the
// default profile byte for byte.
//
// Ref: Core Spec §3.3.6, Tables 38–42; Pyrite SSC v2.01 §3.1.1,
// Tables 3–7.
func TestLevel0Discovery(t *testing.T) {
	got, err := newTPer(t).IFRecv(ProtocolTCG, comIDLevel0Discovery, 2048)
	if err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	if !bytes.Equal(got, level0Pyrite) {
		t.Errorf("IFRecv =\n% x\nwant\n% x", got, level0Pyrite)
	}
}

// TestLevel0DiscoveryTruncated checks that an allocation length shorter
// than the response truncates it.
//
// Ref: Core Spec §3.3.6.2.
func TestLevel0DiscoveryTruncated(t *testing.T) {
	tp := newTPer(t)
	for _, n := range []uint32{0, 4, 47, uint32(len(level0Pyrite)) - 1, uint32(len(level0Pyrite))} {
		got, err := tp.IFRecv(ProtocolTCG, comIDLevel0Discovery, n)
		if err != nil {
			t.Fatalf("IFRecv(%d): %v", n, err)
		}
		if !bytes.Equal(got, level0Pyrite[:n]) {
			t.Errorf("IFRecv(%d) = % x, want % x", n, got, level0Pyrite[:n])
		}
	}
}

// TestSSC checks that the SSC the TPer reports is the SSC feature of its
// Level 0 Discovery response.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
func TestSSC(t *testing.T) {
	tp := newTPer(t)
	resp, err := tp.IFRecv(ProtocolTCG, comIDLevel0Discovery, 2048)
	if err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	_, descs, err := feature.ParseLevel0(resp)
	if err != nil {
		t.Fatalf("ParseLevel0: %v", err)
	}
	for _, d := range descs {
		if d.Code == tp.SSC() {
			return
		}
	}
	t.Errorf("Level 0 Discovery has no descriptor for SSC 0x%04x", uint16(tp.SSC()))
}

// TestLevel0DiscoveryProfile checks that the profile values reach the
// Pyrite SSC V2.00 and Supported Data Removal Mechanism descriptors.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §3.1.1.5, Table 7.
func TestLevel0DiscoveryProfile(t *testing.T) {
	tp, err := New(Profile{
		BaseComID:             0x07FE,
		NumComIDs:             2,
		MaxComPacketSize:      2048,
		DataRemovalMechanisms: feature.DataRemovalBlockErase | feature.DataRemovalUnmap,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := tp.IFRecv(ProtocolTCG, comIDLevel0Discovery, 2048)
	if err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	// The Pyrite SSC V2.00 descriptor starts at byte 80, after the header
	// and the TPer and Locking descriptors; its base ComID and number of
	// ComIDs are bytes 4 to 7. The Supported Data Removal Mechanism
	// descriptor starts at byte 100; its mechanism byte is byte 6.
	if want := []byte{0x07, 0xFE, 0x00, 0x02}; !bytes.Equal(got[84:88], want) {
		t.Errorf("ComID bytes = % x, want % x", got[84:88], want)
	}
	if got[106] != 0x0A {
		t.Errorf("mechanism byte = %#02x, want 0x0a", got[106])
	}
}
