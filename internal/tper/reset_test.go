package tper

import (
	"bytes"
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// TestTPerResetDisabled sends TPER_RESET, which is disabled in the
// factory state, and reads from its ComID, which has no IF-RECV.
//
// Ref: Pyrite SSC v2.01 §3.2.3, Table 11; §4.2.3.1, Table 25.
func TestTPerResetDisabled(t *testing.T) {
	tp := newTPer(t)
	for _, n := range []int{1, 512} {
		if err := tp.IFSend(ProtocolTPer, comIDTPerReset, make([]byte, n)); !errors.Is(err, ErrInvalidCommandParameter) {
			t.Errorf("TPER_RESET of %d bytes: error = %v, want %v", n, err, ErrInvalidCommandParameter)
		}
	}
	if _, err := tp.IFRecv(ProtocolTPer, comIDTPerReset, 512); !errors.Is(err, ErrUnsupportedComID) {
		t.Errorf("IF-RECV from the TPER_RESET ComID: error = %v, want %v", err, ErrUnsupportedComID)
	}
}

// TestTPerReset enables TPER_RESET as SID, then sends it while the
// session has a response pending. The TPer accepts it, aborts the
// session, drops the response and returns the host properties to the
// initial assumptions, so that the ComID awaits an IF-SEND and a new
// session opens. A TPER_RESET without data fails with "Other Invalid
// Command Parameter". The Tries of a credential survive the reset, which
// only a power cycle clears.
//
// Ref: Core Spec §5.3.4.1.1.2; Pyrite SSC v2.01 §3.2.3, Table 11;
// §4.2.3.1. TCG Storage Opal Family Test Cases v1.02, SPF-12.
func TestTPerReset(t *testing.T) {
	p := Pyrite()
	p.SIDTryLimit = 3
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tp.comIDs[0].host.maxComPacketSize = 1 << 20
	startSessionAsSID(t, tp, "82 10 00")
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00 A1 61 F3"), result("00"))
	invoke(t, tp, setCall(uid.Admin_TPerInfoObj, "F2 08 01 F3"), result(""))
	sendComPacket(t, tp, sessionComPacket(4096, 1, unhex(t, hexGetMSIDPIN)))

	if err := tp.IFSend(ProtocolTPer, comIDTPerReset, nil); !errors.Is(err, ErrInvalidCommandParameter) {
		t.Errorf("TPER_RESET without data: error = %v, want %v", err, ErrInvalidCommandParameter)
	}
	if err := tp.IFSend(ProtocolTPer, comIDTPerReset, []byte{0xFF}); err != nil {
		t.Fatalf("TPER_RESET: %v", err)
	}
	if len(tp.sessions) != 0 {
		t.Errorf("sessions after TPER_RESET = %+v, want none", tp.sessions)
	}
	if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
		t.Errorf("IF-RECV after TPER_RESET = % x, want an empty ComPacket", got)
	}
	if got, want := tp.comIDs[0].host, initialHostProperties(); got != want {
		t.Errorf("host properties after TPER_RESET = %+v, want %+v", got, want)
	}
	if got := tries(tp); got != 1 {
		t.Errorf("Tries after TPER_RESET = %d, want 1", got)
	}
	startSessionAsSID(t, tp, "82 10 01")
}
