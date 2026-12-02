package tper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// request builds the payload of a HANDLE_COMID_REQUEST by hand, padded to
// the 512 bytes that go-tcg-storage sends.
//
// Parameters:
//   - comID: the ComID of the Extended ComID.
//   - ext: the ComID Extension.
//   - code: the request code.
//
// Returns the payload.
func request(comID, ext uint16, code uint32) []byte {
	b := make([]byte, 512)
	binary.BigEndian.PutUint16(b[0:2], comID)
	binary.BigEndian.PutUint16(b[2:4], ext)
	binary.BigEndian.PutUint32(b[4:8], code)
	return b
}

// send sends a HANDLE_COMID_REQUEST and fails the test if the TPer
// rejects it.
func send(t *testing.T, tp *TPer, comID uint16, payload []byte) {
	t.Helper()
	if err := tp.IFSend(ProtocolTPer, comID, payload); err != nil {
		t.Fatalf("IFSend(0x02, 0x%04x): %v", comID, err)
	}
}

// receive reads a GET_COMID_RESPONSE and fails the test if the TPer
// rejects it.
func receive(t *testing.T, tp *TPer, comID uint16, allocLen uint32) []byte {
	t.Helper()
	resp, err := tp.IFRecv(ProtocolTPer, comID, allocLen)
	if err != nil {
		t.Fatalf("IFRecv(0x02, 0x%04x): %v", comID, err)
	}
	return resp
}

// verifyResponse returns the VERIFY_COMID_VALID response of a TPer
// without a real-time clock, written from Table 33.
//
// Parameters:
//   - comID: the ComID of the verified Extended ComID.
//   - ext: its ComID Extension.
//   - state: the state the TPer reports.
//
// Returns the 46 bytes of the response.
func verifyResponse(comID, ext uint16, state byte) []byte {
	b := []byte{
		byte(comID >> 8), byte(comID), byte(ext >> 8), byte(ext), // Extended ComID
		0x00, 0x00, 0x00, 0x01, // Request Code: VERIFY_COMID_VALID
		0x00, 0x00, // Reserved
		0x00, 0x22, // Available Data Length: 34
		0x00, 0x00, 0x00, state, // Current state of the Extended ComID
	}
	// Times of allocation, of expiry and since the last reset: all zero
	// without a real-time clock.
	return append(b, make([]byte, 30)...)
}

// stackResetResponse is the response to a STACK_RESET of the base ComID,
// written from Table 36.
var stackResetResponse = []byte{
	0x10, 0x00, 0x00, 0x00, // Extended ComID: 0x1000, extension 0x0000
	0x00, 0x00, 0x00, 0x02, // Request Code: STACK_RESET
	0x00, 0x00, // Reserved
	0x00, 0x04, // Available Data Length: 4
	0x00, 0x00, 0x00, 0x00, // Success
}

// noResponse is "No Response Available" without a preceding request,
// written from Table 31: all fields are zero.
var noResponse = make([]byte, 12)

// TestVerifyComIDValid verifies the base ComID, which is statically
// allocated and therefore active, and reads the response twice.
//
// Ref: Core Spec §3.3.4.7, §3.3.4.7.4, Tables 32 and 33; Pyrite SSC v2.01
// §3.3.3.
func TestVerifyComIDValid(t *testing.T) {
	tp := newTPer(t)
	send(t, tp, 0x1000, request(0x1000, 0x0000, 1))
	want := verifyResponse(0x1000, 0x0000, 0x02) // Issued
	for i := range 2 {
		if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, want) {
			t.Errorf("GET_COMID_RESPONSE #%d =\n% x\nwant\n% x", i+1, got, want)
		}
	}
}

// TestVerifyComIDValidInvalid verifies Extended ComIDs that the TPer never
// issued. The request goes to the base ComID, and the response names the
// verified Extended ComID.
//
// Ref: Core Spec §3.3.3.1, §3.3.4.7.4, Table 33.
func TestVerifyComIDValidInvalid(t *testing.T) {
	tests := []struct {
		name       string
		comID, ext uint16
	}{
		{name: "static ComID with an extension", comID: 0x1000, ext: 0x0001},
		{name: "ComID the TPer does not serve", comID: 0x1001, ext: 0x0000},
		{name: "reserved ComID", comID: 0x0001, ext: 0x0000},
	}
	tp := newTPer(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			send(t, tp, 0x1000, request(tc.comID, tc.ext, 1))
			want := verifyResponse(tc.comID, tc.ext, 0x00) // Invalid
			if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, want) {
				t.Errorf("GET_COMID_RESPONSE =\n% x\nwant\n% x", got, want)
			}
		})
	}
}

// TestStackReset resets the stack of the base ComID. The response is
// cleared once the host has retrieved it entirely, and not before.
//
// Ref: Core Spec §3.3.4.7.5, Tables 35 and 36; §3.3.4.7.3, Table 31.
func TestStackReset(t *testing.T) {
	tp := newTPer(t)
	send(t, tp, 0x1000, request(0x1000, 0x0000, 2))
	if got := receive(t, tp, 0x1000, 12); !bytes.Equal(got, stackResetResponse[:12]) {
		t.Errorf("truncated GET_COMID_RESPONSE = % x, want % x", got, stackResetResponse[:12])
	}
	if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, stackResetResponse) {
		t.Errorf("GET_COMID_RESPONSE = % x, want % x", got, stackResetResponse)
	}
	if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, noResponse) {
		t.Errorf("GET_COMID_RESPONSE after the response = % x, want No Response Available % x", got, noResponse)
	}
}

// TestStackResetFailure resets the stack of an Extended ComID that is not
// active, which fails.
//
// Ref: Core Spec §3.3.4.7.5, Table 36.
func TestStackResetFailure(t *testing.T) {
	tp := newTPer(t)
	send(t, tp, 0x1000, request(0x1000, 0x0001, 2))
	want := []byte{
		0x10, 0x00, 0x00, 0x01, // Extended ComID: 0x1000, extension 0x0001
		0x00, 0x00, 0x00, 0x02, // Request Code: STACK_RESET
		0x00, 0x00, // Reserved
		0x00, 0x04, // Available Data Length: 4
		0x00, 0x00, 0x00, 0x01, // Failure
	}
	if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, want) {
		t.Errorf("GET_COMID_RESPONSE = % x, want % x", got, want)
	}
}

// TestNoResponseAvailable reads a response before any request.
//
// Ref: Core Spec §3.3.4.7.3, Table 31; §3.3.4.7.5.
func TestNoResponseAvailable(t *testing.T) {
	if got := receive(t, newTPer(t), 0x1000, 512); !bytes.Equal(got, noResponse) {
		t.Errorf("GET_COMID_RESPONSE = % x, want % x", got, noResponse)
	}
}

// TestUnknownRequestCode sends a request code the Core Spec does not
// define, an error in the payload, which "No Response Available" for the
// ComID answers.
//
// Ref: Core Spec §3.3.4.7.3, Table 31; §3.3.4.7.5.
func TestUnknownRequestCode(t *testing.T) {
	tp := newTPer(t)
	send(t, tp, 0x1000, request(0x1000, 0x0000, 3))
	want := []byte{
		0x10, 0x00, 0x00, 0x00, // Extended ComID: 0x1000, extension 0x0000
		0x00, 0x00, 0x00, 0x00, // Request Code: none
		0x00, 0x00, // Reserved
		0x00, 0x00, // Available Data Length: 0
	}
	if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, want) {
		t.Errorf("GET_COMID_RESPONSE = % x, want % x", got, want)
	}
}

// TestLatestRequest checks that GET_COMID_RESPONSE answers the latest
// request on its ComID, and that each statically allocated ComID keeps a
// response of its own.
//
// Ref: Core Spec §3.3.4.7.
func TestLatestRequest(t *testing.T) {
	p := Pyrite()
	p.NumComIDs = 2
	tp, err := New(p)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	send(t, tp, 0x1000, request(0x1000, 0x0000, 1))
	send(t, tp, 0x1001, request(0x1001, 0x0000, 1))
	send(t, tp, 0x1000, request(0x1000, 0x0000, 2))
	if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, stackResetResponse) {
		t.Errorf("base ComID: GET_COMID_RESPONSE = % x, want the STACK_RESET response", got)
	}
	if got, want := receive(t, tp, 0x1001, 512), verifyResponse(0x1001, 0x0000, 0x02); !bytes.Equal(got, want) {
		t.Errorf("second ComID: GET_COMID_RESPONSE = % x, want % x", got, want)
	}
}

// TestHandleComIDRequestShort sends fewer than the 8 bytes of a request,
// which the TPer rejects at the interface level and which leaves the
// latest response in place.
//
// Ref: Core Spec §3.3.4.7.5.
func TestHandleComIDRequestShort(t *testing.T) {
	tp := newTPer(t)
	send(t, tp, 0x1000, request(0x1000, 0x0000, 1))
	for _, n := range []int{0, 4, 7} {
		if err := tp.IFSend(ProtocolTPer, 0x1000, request(0x1000, 0x0000, 2)[:n]); !errors.Is(err, ErrInvalidTransferLength) {
			t.Errorf("IFSend of %d bytes: error = %v, want %v", n, err, ErrInvalidTransferLength)
		}
	}
	if got, want := receive(t, tp, 0x1000, 512), verifyResponse(0x1000, 0x0000, 0x02); !bytes.Equal(got, want) {
		t.Errorf("GET_COMID_RESPONSE = % x, want the VERIFY_COMID_VALID response", got)
	}
}
