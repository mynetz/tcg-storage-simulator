package tper

import (
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// randomCall returns the hex of a Random call on ThisSP.
//
// Parameters:
//   - params: the hex of the parameters.
func randomCall(params string) string {
	return methodCall(uid.InvokeIDThisSP, uid.OpalRandom, params)
}

// TestRandom draws random bytes in a session as Anybody, from the TPer's
// source of randomness, which counts up in the tests: two Counts of 32
// return different bytes, none of them all zeros or all ones. Random
// fails with INVALID_PARAMETER for a Count above 32, for BufferOut and for
// malformed parameters, and with NOT_AUTHORIZED on anything but ThisSP.
//
// Ref: Core Spec §5.6.4.1; Pyrite SSC v2.01 §4.2.9.1; §4.2.1.5, Table 20.
// TCG Storage Opal Family Test Cases v1.02, SPF-15.
func TestRandom(t *testing.T) {
	first, second := make([]byte, 32), make([]byte, 32)
	for i := range first {
		first[i], second[i] = byte(i), byte(32+i)
	}
	tp := newTPer(t)
	startSession(t, tp, 0x1000, "82 10 00")
	invoke(t, tp, randomCall("20"), result("D0 20"+hexOf(first)))
	invoke(t, tp, randomCall("20"), result("D0 20"+hexOf(second)))
	invoke(t, tp, randomCall("00"), result("A0"))
	invoke(t, tp, randomCall("03"), result("A3 40 41 42"))

	tests := []struct {
		name string
		call string
		resp string
	}{
		{"Count of 33", randomCall("21"), hexInvalidParameter},
		{"no Count", randomCall(""), hexInvalidParameter},
		{"Count as bytes", randomCall("A1 20"), hexInvalidParameter},
		{"BufferOut", randomCall("20 F2 00 F0 F1 F3"), hexInvalidParameter},
		{"Count named", randomCall("F2 00 20 F3"), hexInvalidParameter},
		{"invoked on the SP's object", methodCall(uid.AdminSP, uid.OpalRandom, "20"), hexNotAuthorized},
		{"invoked on a table", methodCall(uid.Admin_C_PINTable, uid.OpalRandom, "20"), hexNotAuthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			invoke(t, tp, tc.call, tc.resp)
		})
	}
}

// failingReader is a source of randomness that fails.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("no entropy")
}

// TestRandomSourceFails draws random bytes from a source that fails:
// Random fails with TPER_MALFUNCTION.
//
// Ref: Core Spec §5.1.5.12; §5.6.4.1.
func TestRandomSourceFails(t *testing.T) {
	tp, err := New(Pyrite(), failingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startSession(t, tp, 0x1000, "82 10 00")
	invoke(t, tp, randomCall("20"), "F0 F1 F9 F0 0F 00 00 F1")
}
