package tper

import (
	"bytes"
	"errors"
	"testing"
)

// emptyComPacket1000 is the ComPacket that the base ComID returns while
// it has no response, written from Table 17: ComID 0x1000, no payload,
// OutstandingData and MinTransfer zero.
var emptyComPacket1000 = []byte{
	0x00, 0x00, 0x00, 0x00, // Reserved
	0x10, 0x00, // ComID
	0x00, 0x00, // ComID Extension
	0x00, 0x00, 0x00, 0x00, // OutstandingData
	0x00, 0x00, 0x00, 0x00, // MinTransfer
	0x00, 0x00, 0x00, 0x00, // Length
}

// recvComPacket reads the base ComID on security protocol 0x01 and fails
// the test if the TPer rejects it.
func recvComPacket(t *testing.T, tp *TPer, allocLen uint32) []byte {
	t.Helper()
	resp, err := tp.IFRecv(ProtocolTCG, 0x1000, allocLen)
	if err != nil {
		t.Fatalf("IFRecv(0x01, 0x1000, %d): %v", allocLen, err)
	}
	return resp
}

// TestComPacketRecvEmpty reads the base ComID before any IF-SEND: an
// empty ComPacket, truncated to the allocation length.
//
// Ref: Core Spec §3.3.10.2.1, Table 45; §3.3.10.5 "Awaiting IF-SEND (S1)".
func TestComPacketRecvEmpty(t *testing.T) {
	tp := newTPer(t)
	for _, allocLen := range []uint32{2048, 20, 8, 0} {
		want := emptyComPacket1000[:min(allocLen, uint32(len(emptyComPacket1000)))]
		if got := recvComPacket(t, tp, allocLen); !bytes.Equal(got, want) {
			t.Errorf("IF-RECV of %d bytes = % x, want % x", allocLen, got, want)
		}
	}
}

// TestComPacketSendDiscarded sends payloads that hold no method the TPer
// recognizes. The TPer takes them, and the ComID still has no response.
//
// Ref: Core Spec §3.3.10.6 S1:S1 c, S2:S1 d; §3.3.10.7 a; Pyrite SSC
// v2.01 §3.3.4.1.3.
func TestComPacketSendDiscarded(t *testing.T) {
	tp := newTPer(t)
	for _, data := range [][]byte{nil, {0x01, 0x02, 0x03}, make([]byte, 512), bytes.Repeat([]byte{0xFF}, 2048)} {
		if err := tp.IFSend(ProtocolTCG, 0x1000, data); err != nil {
			t.Fatalf("IF-SEND of % x: %v", data, err)
		}
		if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
			t.Errorf("IF-RECV after IF-SEND of %d bytes = % x, want % x", len(data), got, emptyComPacket1000)
		}
	}
}

// TestComPacketSendTransferLength sends payloads up to and beyond the
// TPer's MaxComPacketSize, for the default buffer and a larger one.
//
// Ref: Core Spec §3.3.10.7 c; Pyrite SSC v2.01 §3.3.1.
func TestComPacketSendTransferLength(t *testing.T) {
	for _, size := range []uint32{2048, 4096} {
		p := Pyrite()
		p.MaxComPacketSize = size
		tp, err := New(p)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := tp.IFSend(ProtocolTCG, 0x1000, make([]byte, size)); err != nil {
			t.Errorf("IF-SEND of %d bytes = %v, want nil", size, err)
		}
		if err := tp.IFSend(ProtocolTCG, 0x1000, make([]byte, size+1)); !errors.Is(err, ErrInvalidTransferLength) {
			t.Errorf("IF-SEND of %d bytes = %v, want %v", size+1, err, ErrInvalidTransferLength)
		}
	}
}
