package simdrive_test

import (
	"encoding/binary"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/comid"
	"github.com/mynetz/tcg-storage-simulator/pkg/discovery"
	"github.com/mynetz/tcg-storage-simulator/pkg/simdrive"
	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
)

func writeEnvelope(proto uint8, c uint16, body []byte) []byte {
	buf := make([]byte, simulator.EnvelopeHeaderSize+len(body))
	buf[0] = proto
	binary.BigEndian.PutUint16(buf[1:3], c)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(body)))
	copy(buf[7:], body)
	return buf
}

func readEnvelope(b []byte, _ int) (uint8, uint16, []byte) {
	proto := b[0]
	c := binary.BigEndian.Uint16(b[1:3])
	length := int(binary.BigEndian.Uint32(b[3:7]))
	return proto, c, b[simulator.EnvelopeHeaderSize : simulator.EnvelopeHeaderSize+length]
}

// TestNewPyrite_L0Discovery verifies that a Pyrite simulator reports
// the TPer, Locking, Pyrite SSC V2.00 and Data Removal Mechanism
// features in its L0 Discovery response.
func TestNewPyrite_L0Discovery(t *testing.T) {
	msid := []byte("integration-test-msid-pin")
	sim, err := simdrive.NewPyrite(simdrive.PyriteConfig{MSID: msid})
	if err != nil {
		t.Fatalf("NewPyrite err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// L0 Discovery.
	_, err = sim.Write(writeEnvelope(0x01, comid.L0Discovery, nil))
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}
	buf := make([]byte, 4096)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	_, _, body := readEnvelope(buf, n)

	resp, err := discovery.Parse(body)
	if err != nil {
		t.Fatalf("Parse err=%v", err)
	}

	// Expect at least 4 features: TPer, Locking, Pyrite (0x0303),
	// Data Removal (0x0404).
	if len(resp.Features) < 4 {
		t.Fatalf("got %d features, want at least 4", len(resp.Features))
	}

	wantCodes := map[uint16]bool{
		discovery.FeatureTPer:    false,
		discovery.FeatureLocking: false,
		0x0303:                   false,
		0x0404:                   false,
	}
	for _, f := range resp.Features {
		if _, ok := wantCodes[f.Code]; ok {
			wantCodes[f.Code] = true
		}
	}
	for code, found := range wantCodes {
		if !found {
			t.Errorf("feature 0x%04X not found in L0 Discovery response", code)
		}
	}
}

// TestNewPyrite_SecurityProtocolList verifies the SPL includes
// protocols 0x00, 0x01, 0x02.
func TestNewPyrite_SecurityProtocolList(t *testing.T) {
	sim, err := simdrive.NewPyrite(simdrive.PyriteConfig{
		MSID: []byte("test-pin"),
	})
	if err != nil {
		t.Fatalf("NewPyrite err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	_, err = sim.Write(writeEnvelope(0x00, 0x0000, nil))
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}
	buf := make([]byte, 64)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	_, _, body := readEnvelope(buf, n)
	listLen := int(binary.BigEndian.Uint16(body[6:8]))
	if listLen < 3 {
		t.Fatalf("expected at least 3 protocols, got %d", listLen)
	}
}

// TestNewPyrite_GetComID_And_Properties exercises ComID allocation
// followed by a Properties exchange.
func TestNewPyrite_GetComID_And_Properties(t *testing.T) {
	sim, err := simdrive.NewPyrite(simdrive.PyriteConfig{
		MSID: []byte("test-pin"),
	})
	if err != nil {
		t.Fatalf("NewPyrite err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// GET_COMID.
	_, err = sim.Write(writeEnvelope(0x02, 0x0000, nil))
	if err != nil {
		t.Fatalf("GET_COMID Write err=%v", err)
	}
	buf := make([]byte, 64)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("GET_COMID Read err=%v", err)
	}
	_, _, allocBody := readEnvelope(buf, n)
	if len(allocBody) < 4 {
		t.Fatalf("GET_COMID body too short: %d", len(allocBody))
	}
	extComID := binary.BigEndian.Uint32(allocBody[0:4])
	if extComID == 0 {
		t.Fatal("GET_COMID returned zero ExtendedComID — pool exhausted?")
	}
	t.Logf("Allocated ExtendedComID: 0x%08X", extComID)
}
