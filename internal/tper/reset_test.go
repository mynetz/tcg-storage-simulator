package tper

import (
	"errors"
	"testing"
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
