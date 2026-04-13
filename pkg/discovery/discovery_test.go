package discovery_test

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/discovery"
)

// TestTPerDescriptor_Canonical verifies the canonical 16-byte TPer
// feature descriptor from Core Spec §3.3.6.4 Table 42.
func TestTPerDescriptor_Canonical(t *testing.T) {
	f := discovery.TPerFeature{
		SyncSupported:      true,
		ACKNAKSupported:    true,
		ComIDMgmtSupported: true,
	}
	d := discovery.TPerFeatureDescriptor(f)
	got := d.MarshalAppend(nil)

	// Expected bytes per Table 41 + Table 42:
	//  00 01            feature code 0x0001
	//  10               version 0x01 (upper nibble) | reserved
	//  0C               length 12
	//  45 00 00 00 ...  body: Sync+ACK+ComIDMgmt bits set in byte 0
	want := make([]byte, 16)
	want[0], want[1] = 0x00, 0x01
	want[2] = 0x10
	want[3] = 0x0C
	want[4] = (1 << 6) | (1 << 2) | (1 << 0) // ComIDMgmt|ACK/NAK|Sync
	if !bytes.Equal(got, want) {
		t.Fatalf("TPer descriptor:\n got=% X\nwant=% X", got, want)
	}
}

// TestLockingDescriptor_Canonical verifies the canonical 16-byte
// Locking feature descriptor from Core Spec §3.3.6.5 Table 43.
func TestLockingDescriptor_Canonical(t *testing.T) {
	f := discovery.LockingFeature{
		LockingSupported: true,
		LockingEnabled:   false,
	}
	d := discovery.LockingFeatureDescriptor(f)
	got := d.MarshalAppend(nil)

	want := make([]byte, 16)
	want[0], want[1] = 0x00, 0x02
	want[2] = 0x10
	want[3] = 0x0C
	want[4] = 1 << 0 // LockingSupported only
	if !bytes.Equal(got, want) {
		t.Fatalf("Locking descriptor:\n got=% X\nwant=% X", got, want)
	}
}

// TestResponse_HeaderShape verifies the Level 0 Discovery header
// format (Core Spec §3.3.6.2 Table 39).
func TestResponse_HeaderShape(t *testing.T) {
	var vu [32]byte
	for i := range vu {
		vu[i] = byte(0xA0 + i)
	}
	r := discovery.Response{
		MajorVersion: 0x0000,
		MinorVersion: 0x0001,
		VendorUnique: vu,
		Features: []discovery.FeatureDescriptor{
			discovery.TPerFeatureDescriptor(discovery.TPerFeature{SyncSupported: true}),
			discovery.LockingFeatureDescriptor(discovery.LockingFeature{LockingSupported: true}),
		},
	}
	b := r.Marshal()

	if got := binary.BigEndian.Uint32(b[0:4]); got != uint32(len(b)-4) {
		t.Fatalf("Length = %d, want %d", got, len(b)-4)
	}
	if got := binary.BigEndian.Uint16(b[4:6]); got != 0x0000 {
		t.Fatalf("Major = %#x", got)
	}
	if got := binary.BigEndian.Uint16(b[6:8]); got != 0x0001 {
		t.Fatalf("Minor = %#x", got)
	}
	for i := 8; i < 16; i++ {
		if b[i] != 0 {
			t.Fatalf("byte %d of reserved = %#x", i, b[i])
		}
	}
	if !bytes.Equal(b[16:48], vu[:]) {
		t.Fatal("vendor unique not copied verbatim")
	}
}

// TestResponse_FeaturesSortedByCode verifies §3.3.6.3: "The feature
// descriptors SHALL be returned in ... order of increasing feature
// code values."
func TestResponse_FeaturesSortedByCode(t *testing.T) {
	r := discovery.Response{
		Features: []discovery.FeatureDescriptor{
			// Fed in reverse order on purpose.
			discovery.LockingFeatureDescriptor(discovery.LockingFeature{}),
			discovery.TPerFeatureDescriptor(discovery.TPerFeature{}),
		},
	}
	b := r.Marshal()
	// After the 48-byte header, the first descriptor must be 0x0001.
	if binary.BigEndian.Uint16(b[discovery.HeaderSize:discovery.HeaderSize+2]) != discovery.FeatureTPer {
		t.Fatal("first descriptor is not TPer (0x0001)")
	}
	// Then at offset 48+16 = 64 comes Locking.
	if binary.BigEndian.Uint16(b[64:66]) != discovery.FeatureLocking {
		t.Fatal("second descriptor is not Locking (0x0002)")
	}
}

// TestResponse_ParseRoundTrip marshals, then parses, then re-marshals
// a Response and expects byte-exact equivalence.
func TestResponse_ParseRoundTrip(t *testing.T) {
	r := discovery.Response{
		MajorVersion: 0x0000,
		MinorVersion: 0x0001,
		Features: []discovery.FeatureDescriptor{
			discovery.TPerFeatureDescriptor(discovery.TPerFeature{
				SyncSupported:      true,
				ComIDMgmtSupported: true,
			}),
			discovery.LockingFeatureDescriptor(discovery.LockingFeature{LockingSupported: true}),
		},
	}
	enc := r.Marshal()
	parsed, err := discovery.Parse(enc)
	if err != nil {
		t.Fatalf("Parse err=%v", err)
	}
	if parsed.MajorVersion != r.MajorVersion || parsed.MinorVersion != r.MinorVersion {
		t.Fatalf("version mismatch: %+v", parsed)
	}
	if len(parsed.Features) != len(r.Features) {
		t.Fatalf("got %d features, want %d", len(parsed.Features), len(r.Features))
	}
	for i := range r.Features {
		if parsed.Features[i].Code != r.Features[i].Code {
			t.Fatalf("feature[%d] code %#x vs %#x", i, parsed.Features[i].Code, r.Features[i].Code)
		}
		if parsed.Features[i].Version != r.Features[i].Version {
			t.Fatalf("feature[%d] version %d vs %d", i, parsed.Features[i].Version, r.Features[i].Version)
		}
		if !bytes.Equal(parsed.Features[i].Data, r.Features[i].Data) {
			t.Fatalf("feature[%d] data differs", i)
		}
	}
	re := parsed.Marshal()
	if !bytes.Equal(re, enc) {
		t.Fatalf("re-marshal differs")
	}
}

// TestFeatureDescriptor_MultipleOfFour verifies the SHALL in
// §3.3.6.3.1.3 that body length is a multiple of 4.
func TestFeatureDescriptor_MultipleOfFour(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for body of 3 bytes")
		}
	}()
	_ = discovery.FeatureDescriptor{Code: 0x1234, Version: 1, Data: []byte{1, 2, 3}}.MarshalAppend(nil)
}

// TestParseErrors exercises typed errors.
func TestParseErrors(t *testing.T) {
	if _, err := discovery.Parse(nil); err == nil {
		t.Fatal("expected error for nil input")
	}
	// Header claiming longer payload than slice.
	b := make([]byte, discovery.HeaderSize)
	binary.BigEndian.PutUint32(b[0:4], 1<<30)
	if _, err := discovery.Parse(b); err == nil {
		t.Fatal("expected error for oversized Length field")
	}
}

// sanity ensures reflect.DeepEqual treats zero-valued responses as
// equal (guarding future refactors that might introduce pointer
// fields).
func TestResponse_DeepEqualZeroValue(t *testing.T) {
	var a, b discovery.Response
	if !reflect.DeepEqual(a, b) {
		t.Fatal("zero-value Responses differ")
	}
}
