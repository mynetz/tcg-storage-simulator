package comid_test

import (
	"encoding/binary"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/comid"
)

func TestGetComID_AllocatesFromPool(t *testing.T) {
	m := comid.NewManager(0x1000, 2, nil)

	// First allocation should succeed.
	resp1, err := m.HandleProtocol02(0x0000, nil)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if len(resp1) != 4 {
		t.Fatalf("resp len=%d", len(resp1))
	}
	ext1 := comid.GetExtendedComID(resp1)
	c1, _ := comid.SplitExtendedComID(ext1)
	if c1 < 0x1000 || c1 > 0x1001 {
		t.Fatalf("allocated ComID=%#x", c1)
	}

	// ComID should now be Issued.
	st, _, ok := m.Lookup(c1)
	if !ok || st != comid.StateIssued {
		t.Fatalf("state=%v ok=%v", st, ok)
	}

	// Second allocation should also succeed.
	resp2, err := m.HandleProtocol02(0x0000, nil)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	ext2 := comid.GetExtendedComID(resp2)
	c2, _ := comid.SplitExtendedComID(ext2)
	if c2 == c1 {
		t.Fatal("same ComID allocated twice")
	}

	// Third allocation should fail (pool exhausted).
	resp3, err := m.HandleProtocol02(0x0000, nil)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if comid.GetExtendedComID(resp3) != 0 {
		t.Fatal("expected zero ExtendedComID when pool is full")
	}
}

func TestVerifyComIDValid(t *testing.T) {
	m := comid.NewManager(0x1000, 1, nil)

	// Allocate a ComID.
	allocResp, _ := m.HandleProtocol02(0x0000, nil)
	ext := comid.GetExtendedComID(allocResp)
	c, _ := comid.SplitExtendedComID(ext)

	// Send HANDLE_COMID_REQUEST with VERIFY_COMID_VALID.
	req := make([]byte, 8)
	comid.PutExtendedComID(req[0:4], ext)
	binary.BigEndian.PutUint32(req[4:8], comid.RequestVerifyComIDValid)
	_, err := m.HandleProtocol02(c, req)
	if err != nil {
		t.Fatalf("HANDLE_COMID_REQUEST err=%v", err)
	}

	// GET_COMID_RESPONSE.
	resp, err := m.HandleProtocol02(c, nil)
	if err != nil {
		t.Fatalf("GET_COMID_RESPONSE err=%v", err)
	}
	if len(resp) < 16 {
		t.Fatalf("response too short: %d", len(resp))
	}
	// Request Code should be 0x00000001.
	rc := binary.BigEndian.Uint32(resp[4:8])
	if rc != comid.RequestVerifyComIDValid {
		t.Fatalf("request code = %#x", rc)
	}
	// State should be 2 (Issued).
	state := binary.BigEndian.Uint32(resp[12:16])
	if state != 2 {
		t.Fatalf("state = %d, want 2 (Issued)", state)
	}
}

func TestStackReset(t *testing.T) {
	resetCalled := false
	m := comid.NewManager(0x1000, 1, func(c uint16) {
		resetCalled = true
		if c != 0x1000 {
			t.Fatalf("reset callback ComID=%#x", c)
		}
	})

	// Allocate.
	allocResp, _ := m.HandleProtocol02(0x0000, nil)
	ext := comid.GetExtendedComID(allocResp)
	c, _ := comid.SplitExtendedComID(ext)

	// Send STACK_RESET.
	req := make([]byte, 8)
	comid.PutExtendedComID(req[0:4], ext)
	binary.BigEndian.PutUint32(req[4:8], comid.RequestStackReset)
	_, _ = m.HandleProtocol02(c, req)

	// Retrieve response.
	resp, _ := m.HandleProtocol02(c, nil)
	if len(resp) < 16 {
		t.Fatalf("response too short: %d", len(resp))
	}
	// Success = 0.
	result := binary.BigEndian.Uint32(resp[12:16])
	if result != 0 {
		t.Fatalf("STACK_RESET result = %d, want 0 (Success)", result)
	}
	if !resetCalled {
		t.Fatal("onStackReset callback not called")
	}

	// ComID should now be Inactive.
	st, _, _ := m.Lookup(c)
	if st != comid.StateInactive {
		t.Fatalf("post-reset state = %v", st)
	}
}

func TestNoResponseAvailable(t *testing.T) {
	m := comid.NewManager(0x1000, 1, nil)

	// Allocate.
	allocResp, _ := m.HandleProtocol02(0x0000, nil)
	c, _ := comid.SplitExtendedComID(comid.GetExtendedComID(allocResp))

	// GET_COMID_RESPONSE without a preceding HANDLE_COMID_REQUEST →
	// "No Response Available" (Table 31).
	resp, _ := m.HandleProtocol02(c, nil)
	if len(resp) < 12 {
		t.Fatalf("response too short: %d", len(resp))
	}
	// Request Code = 0 and Available Data Length = 0.
	rc := binary.BigEndian.Uint32(resp[4:8])
	avail := binary.BigEndian.Uint16(resp[10:12])
	if rc != 0 || avail != 0 {
		t.Fatalf("expected No Response Available, got rc=%d avail=%d", rc, avail)
	}
}

func TestMarkAssociated(t *testing.T) {
	m := comid.NewManager(0x1000, 1, nil)
	allocResp, _ := m.HandleProtocol02(0x0000, nil)
	c, _ := comid.SplitExtendedComID(comid.GetExtendedComID(allocResp))

	m.MarkAssociated(c)
	st, _, _ := m.Lookup(c)
	if st != comid.StateAssociated {
		t.Fatalf("state = %v, want Associated", st)
	}
}

func TestExtendedComID_RoundTrip(t *testing.T) {
	ext := comid.ExtendedComID(0x1234, 0x5678)
	c, e := comid.SplitExtendedComID(ext)
	if c != 0x1234 || e != 0x5678 {
		t.Fatalf("split = (%#x, %#x)", c, e)
	}
	b := make([]byte, 4)
	comid.PutExtendedComID(b, ext)
	back := comid.GetExtendedComID(b)
	if back != ext {
		t.Fatalf("round-trip = %#x vs %#x", back, ext)
	}
}
