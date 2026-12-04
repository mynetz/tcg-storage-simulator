package tper

import (
	"errors"
	"reflect"
	"testing"
)

// countingReader is the source of randomness of the TPers of the tests:
// it returns the bytes 0x00, 0x01 and so on, and starts again after 0xFF,
// so that random bytes are known and never repeat within 256 bytes.
type countingReader struct {
	next byte
}

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.next
		r.next++
	}
	return len(p), nil
}

// newTPer returns a TPer with the default profile and fails the test if
// that is not possible.
func newTPer(t *testing.T) *TPer {
	t.Helper()
	tp, err := New(Pyrite(), &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return tp
}

// TestProtocols checks the security protocols the core implements: both
// that the Core Spec defines and every SSC requires.
//
// Ref: Core Spec §3.3, Table 25; Pyrite SSC v2.01 §3.3.2.
func TestProtocols(t *testing.T) {
	if got, want := newTPer(t).Protocols(), []uint8{ProtocolTCG, ProtocolTPer}; !reflect.DeepEqual(got, want) {
		t.Errorf("Protocols = %v, want %v", got, want)
	}
}

// TestIFSendLevel0Discovery checks that an IF-SEND to the Level 0
// Discovery ComID is accepted and discarded.
//
// Ref: Core Spec §3.3.6.1.
func TestIFSendLevel0Discovery(t *testing.T) {
	if err := newTPer(t).IFSend(ProtocolTCG, comIDLevel0Discovery, []byte{1, 2, 3}); err != nil {
		t.Errorf("IFSend = %v, want nil", err)
	}
}

// TestUnsupportedCommands checks the errors for commands the core does
// not implement.
//
// Ref: Core Spec §3.3, Table 25; §3.3.3.2, §3.3.3.3; Pyrite SSC v2.01
// §3.3.3.
func TestUnsupportedCommands(t *testing.T) {
	tests := []struct {
		name  string
		proto uint8
		comID uint16
		want  error
	}{
		// Security protocol 0x00 belongs to the front end.
		{name: "protocol 0x00", proto: 0x00, comID: 0x0000, want: ErrUnsupportedProtocol},
		{name: "protocol 0x03", proto: 0x03, comID: 0x1000, want: ErrUnsupportedProtocol},
		{name: "protocol 0xEE", proto: 0xEE, comID: 0x0001, want: ErrUnsupportedProtocol},
		{name: "ComID after the static ComIDs", proto: ProtocolTCG, comID: 0x1001, want: ErrUnsupportedComID},
		{name: "reserved ComID", proto: ProtocolTCG, comID: 0x0000, want: ErrUnsupportedComID},
		// GET_COMID needs dynamic ComIDs, which the TPer does not have.
		{name: "GET_COMID", proto: ProtocolTPer, comID: 0x0000, want: ErrUnsupportedComID},
		{name: "Level 0 Discovery on protocol 0x02", proto: ProtocolTPer, comID: 0x0001, want: ErrUnsupportedComID},
		{name: "inactive ComID", proto: ProtocolTPer, comID: 0x1001, want: ErrUnsupportedComID},
	}
	tp := newTPer(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tp.IFSend(tc.proto, tc.comID, nil); !errors.Is(err, tc.want) {
				t.Errorf("IFSend error = %v, want %v", err, tc.want)
			}
			if _, err := tp.IFRecv(tc.proto, tc.comID, 512); !errors.Is(err, tc.want) {
				t.Errorf("IFRecv error = %v, want %v", err, tc.want)
			}
		})
	}
}
