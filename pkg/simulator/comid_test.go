package simulator_test

import (
	"encoding/binary"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/comid"
	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
)

// TestGetComID_ViaSim exercises GET_COMID through the full
// Writer/Reader path.
//
// Reference: Core Spec §3.3.4.3.1 Tables 27–28.
func TestGetComID_ViaSim(t *testing.T) {
	sim, err := simulator.New(simulator.Config{BaseComID: 0x1000, NumComIDs: 2})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// Write an IF-RECV priming envelope for GET_COMID:
	// ProtocolID=0x02, ComID=0x0000, body=nil.
	_, err = sim.Write(writeEnvelope(0x02, 0x0000, nil))
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}

	buf := make([]byte, 64)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	proto, c, body, err := readEnvelope(buf, n)
	if err != nil {
		t.Fatalf("readEnvelope err=%v", err)
	}
	if proto != 0x02 || c != 0x0000 {
		t.Fatalf("envelope = (%#x, %#x)", proto, c)
	}
	if len(body) != 4 {
		t.Fatalf("body len=%d, want 4", len(body))
	}
	extComID := comid.GetExtendedComID(body)
	allocatedComID, ext := comid.SplitExtendedComID(extComID)
	if allocatedComID < 0x1000 || allocatedComID > 0x1001 {
		t.Fatalf("allocatedComID=%#x", allocatedComID)
	}
	if ext == 0 || ext == 0xFFFF {
		t.Fatalf("extension=%#x", ext)
	}
}

// TestStackReset_ViaSim exercises HANDLE_COMID_REQUEST(STACK_RESET)
// + GET_COMID_RESPONSE through the full path.
//
// Reference: Core Spec §3.3.4.7.5 Tables 35–36.
func TestStackReset_ViaSim(t *testing.T) {
	sim, err := simulator.New(simulator.Config{BaseComID: 0x1000, NumComIDs: 1})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// Step 1: GET_COMID to allocate.
	_, err = sim.Write(writeEnvelope(0x02, 0x0000, nil))
	if err != nil {
		t.Fatalf("GET_COMID Write err=%v", err)
	}
	buf := make([]byte, 64)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("GET_COMID Read err=%v", err)
	}
	_, _, allocBody, _ := readEnvelope(buf, n)
	extComID := comid.GetExtendedComID(allocBody)
	allocC, _ := comid.SplitExtendedComID(extComID)

	// Step 2: HANDLE_COMID_REQUEST with STACK_RESET.
	req := make([]byte, 8)
	comid.PutExtendedComID(req[0:4], extComID)
	binary.BigEndian.PutUint32(req[4:8], comid.RequestStackReset)
	_, err = sim.Write(writeEnvelope(0x02, allocC, req))
	if err != nil {
		t.Fatalf("HANDLE_COMID_REQUEST Write err=%v", err)
	}
	// HANDLE_COMID_REQUEST produces no inline response; must issue
	// GET_COMID_RESPONSE.
	n, err = sim.Read(buf)
	if err != nil {
		t.Fatalf("HANDLE_COMID_REQUEST Read err=%v", err)
	}
	// This read yields an empty envelope because
	// HANDLE_COMID_REQUEST returns nil from Dispatch (response is
	// buffered internally for GET_COMID_RESPONSE).
	_, _, midBody, _ := readEnvelope(buf, n)
	if len(midBody) != 0 {
		t.Fatalf("expected empty inline response, got %d bytes", len(midBody))
	}

	// Step 3: GET_COMID_RESPONSE to retrieve the STACK_RESET result.
	_, err = sim.Write(writeEnvelope(0x02, allocC, nil))
	if err != nil {
		t.Fatalf("GET_COMID_RESPONSE Write err=%v", err)
	}
	n, err = sim.Read(buf)
	if err != nil {
		t.Fatalf("GET_COMID_RESPONSE Read err=%v", err)
	}
	_, _, respBody, _ := readEnvelope(buf, n)
	if len(respBody) < 16 {
		t.Fatalf("response too short: %d", len(respBody))
	}
	// Table 36: bytes 4-7 = RequestCode = 0x00000002 (STACK_RESET).
	rc := binary.BigEndian.Uint32(respBody[4:8])
	if rc != comid.RequestStackReset {
		t.Fatalf("RequestCode = %#x", rc)
	}
	// Success = 0.
	result := binary.BigEndian.Uint32(respBody[12:16])
	if result != 0 {
		t.Fatalf("result = %d, want 0 (Success)", result)
	}
}

// TestProtocol02_NowAccepted verifies that ProtocolID 0x02, which
// returned an error in M2, is now handled.
func TestProtocol02_NowAccepted(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	_, err = sim.Write(writeEnvelope(0x02, 0x0000, nil))
	if err != nil {
		t.Fatalf("ProtocolID 0x02 should be accepted, got err=%v", err)
	}
}

// TestTPERReset_ViaSim exercises the TPER_RESET command that resets
// all ComIDs.
//
// Reference: Pyrite SSC v2.01 §3.2.3 Table 11.
func TestTPERReset_ViaSim(t *testing.T) {
	sim, err := simulator.New(simulator.Config{BaseComID: 0x1000, NumComIDs: 1})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// Allocate a ComID.
	_, err = sim.Write(writeEnvelope(0x02, 0x0000, nil))
	if err != nil {
		t.Fatalf("GET_COMID err=%v", err)
	}
	buf := make([]byte, 64)
	_, _ = sim.Read(buf)

	// Issue TPER_RESET on ProtocolID 0x01, ComID 0x0004.
	_, err = sim.Write(writeEnvelope(0x01, 0x0004, nil))
	if err != nil {
		t.Fatalf("TPER_RESET err=%v", err)
	}
	// Drain the response (empty).
	_, _ = sim.Read(buf)

	// The allocated ComID should now be Inactive (freed).
	st, _, _ := sim.ComIDManager().Lookup(0x1000)
	if st != comid.StateInactive {
		t.Fatalf("post TPER_RESET state = %v, want Inactive", st)
	}
}
