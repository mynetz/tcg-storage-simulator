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

// TestVerifyComIDValidAssociated verifies two ComIDs while a session is
// open on the first: it is Associated, the second Issued. Once the
// session ends, the first is Issued again.
//
// Ref: Core Spec §3.3.3, §3.3.3.1; §3.3.4.7.4, Table 33.
func TestVerifyComIDValidAssociated(t *testing.T) {
	p := Pyrite()
	p.NumComIDs = 2
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	verify := func(comID uint16, state byte) {
		t.Helper()
		send(t, tp, 0x1000, request(comID, 0x0000, 1))
		if got, want := receive(t, tp, 0x1000, 512), verifyResponse(comID, 0x0000, state); !bytes.Equal(got, want) {
			t.Errorf("GET_COMID_RESPONSE for 0x%04x =\n% x\nwant\n% x", comID, got, want)
		}
	}
	startSession(t, tp, 0x1000, "82 10 00")
	verify(0x1000, 0x03) // Associated
	verify(0x1001, 0x02) // Issued
	sendComPacket(t, tp, sessionComPacket(4096, 1, []byte{0xFA}))
	recvComPacket(t, tp, 2048)
	verify(0x1000, 0x02) // Issued
}

// TestStackResetSessions resets the stacks of two ComIDs while a session
// is open on the first. Resetting the second leaves the session open;
// resetting the first aborts it without a CloseSession, so that the
// ComID has no response and is Issued again.
//
// Ref: Core Spec §3.3.3.1; §3.3.4.7.5 item 1, Table 36. TCG Storage Opal
// Family Test Cases v1.02, SPF-11.
func TestStackResetSessions(t *testing.T) {
	p := Pyrite()
	p.NumComIDs = 2
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startSession(t, tp, 0x1000, "82 10 00")
	send(t, tp, 0x1000, request(0x1001, 0x0000, 2))
	if len(tp.sessions) != 1 {
		t.Errorf("sessions after resetting the other ComID = %+v, want the open session", tp.sessions)
	}
	send(t, tp, 0x1000, request(0x1000, 0x0000, 2))
	if got := receive(t, tp, 0x1000, 512); !bytes.Equal(got, stackResetResponse) {
		t.Errorf("GET_COMID_RESPONSE = % x, want % x", got, stackResetResponse)
	}
	if len(tp.sessions) != 0 {
		t.Errorf("sessions after STACK_RESET = %+v, want none", tp.sessions)
	}
	if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
		t.Errorf("IF-RECV after STACK_RESET = % x, want % x", got, emptyComPacket1000)
	}
	startSession(t, tp, 0x1000, "82 10 01")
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

// TestStackResetSyncStack resets the synchronous protocol stack of a
// ComID that has a pending response and HostProperties set: the response
// is gone, the ComID takes an IF-SEND again, and the HostProperties are
// back at the initial assumptions. The request goes to the base ComID and
// resets the second one, which it names; a failed reset changes nothing.
//
// Ref: Core Spec §3.3.4.7.5 items 4, 6 and 7, Table 36; §3.3.10.6
// S3:S1 b; §5.2.2.4.5.
func TestStackResetSyncStack(t *testing.T) {
	p := Pyrite()
	p.NumComIDs = 2
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hostComPacketSize := func(comID uint16) uint64 {
		t.Helper()
		_, host := responseProperties(t, exchange(t, tp, comID, propertiesCall(hostPropertiesParam(""))))
		return host["MaxComPacketSize"]
	}
	call := propertiesCall(hostPropertiesParam(hexProperty("MaxComPacketSize", 4096)))
	for _, comID := range []uint16{0x1000, 0x1001} {
		exchange(t, tp, comID, call)
	}
	pending := comPacketOf(0x1001, 0, packetOf(0, 0, subPacketOf(0, unhex(t, call))))
	if err := tp.IFSend(ProtocolTCG, 0x1001, pending); err != nil {
		t.Fatalf("IFSend(0x01, 0x1001): %v", err)
	}

	send(t, tp, 0x1000, request(0x1001, 0x0001, 2))
	if err := tp.IFSend(ProtocolTCG, 0x1001, pending); !errors.Is(err, ErrSyncProtocolViolation) {
		t.Errorf("IF-SEND after a failed STACK_RESET = %v, want %v", err, ErrSyncProtocolViolation)
	}

	send(t, tp, 0x1000, request(0x1001, 0x0000, 2))
	empty := []byte{0, 0, 0, 0, 0x10, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if got, err := tp.IFRecv(ProtocolTCG, 0x1001, 2048); err != nil || !bytes.Equal(got, empty) {
		t.Errorf("IF-RECV after STACK_RESET = % x, %v; want % x", got, err, empty)
	}
	if got := hostComPacketSize(0x1001); got != 2048 {
		t.Errorf("MaxComPacketSize of the reset ComID = %d, want 2048", got)
	}
	if got := hostComPacketSize(0x1000); got != 4096 {
		t.Errorf("MaxComPacketSize of the other ComID = %d, want 4096", got)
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
	tp, err := New(p, &countingReader{})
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
