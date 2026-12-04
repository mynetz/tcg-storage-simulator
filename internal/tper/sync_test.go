package tper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// subPacketOf encodes a SubPacket by hand, with the layout of Core Spec
// §3.2.3.4.1, Table 20: Kind at byte 6, Length at byte 8, then the data
// and the pad.
func subPacketOf(kind uint16, data []byte) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[6:8], kind)
	binary.BigEndian.PutUint32(b[8:12], uint32(len(data)))
	b = append(b, data...)
	return append(b, make([]byte, (4-len(data)%4)%4)...)
}

// packetOf encodes a Packet by hand, with the layout of Core Spec
// §3.2.3.3, Table 18: TSN at byte 0, HSN at byte 4, Length at byte 20,
// then the payload.
func packetOf(tsn, hsn uint32, payload ...[]byte) []byte {
	p := bytes.Join(payload, nil)
	b := make([]byte, 24)
	binary.BigEndian.PutUint32(b[0:4], tsn)
	binary.BigEndian.PutUint32(b[4:8], hsn)
	binary.BigEndian.PutUint32(b[20:24], uint32(len(p)))
	return append(b, p...)
}

// comPacketOf encodes a ComPacket by hand, with the layout of Core Spec
// §3.2.3.2, Table 17: ComID at byte 4, its extension at byte 6, Length at
// byte 16, then the payload.
func comPacketOf(comID, ext uint16, payload ...[]byte) []byte {
	p := bytes.Join(payload, nil)
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[4:6], comID)
	binary.BigEndian.PutUint16(b[6:8], ext)
	binary.BigEndian.PutUint32(b[16:20], uint32(len(p)))
	return append(b, p...)
}

// controlComPacket frames tokens for the control session of the base
// ComID: one Packet with TSN and HSN 0 and one Data SubPacket.
func controlComPacket(tokens []byte) []byte {
	return comPacketOf(0x1000, 0x0000, packetOf(0, 0, subPacketOf(0x0000, tokens)))
}

// sendComPacket sends an IF-SEND on security protocol 0x01 to the base
// ComID and fails the test if the TPer rejects it.
func sendComPacket(t *testing.T, tp *TPer, data []byte) {
	t.Helper()
	if err := tp.IFSend(ProtocolTCG, 0x1000, data); err != nil {
		t.Fatalf("IFSend(0x01, 0x1000): %v", err)
	}
}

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

// TestComPacketDiscarded sends a valid Properties call in ComPackets that
// the TPer discards, because their framing is broken or names a session
// other than the control session. The ComID has no response afterwards.
//
// Ref: Core Spec §3.3.10.7 a; §5.2.2.4.1.1; §5.2.2.4.1.11; Pyrite SSC
// v2.01 §3.3.4.1.3.
func TestComPacketDiscarded(t *testing.T) {
	call := unhex(t, propertiesCall(""))
	data := subPacketOf(0x0000, call)
	tests := map[string][]byte{
		"ComPacket of another ComID":            comPacketOf(0x1001, 0x0000, packetOf(0, 0, data)),
		"ComPacket with an extension":           comPacketOf(0x1000, 0x0001, packetOf(0, 0, data)),
		"ComPacket beyond the transfer":         comPacketOf(0x1000, 0x0000, packetOf(0, 0, data))[:40],
		"no Packet":                             comPacketOf(0x1000, 0x0000),
		"bytes after the Packet":                comPacketOf(0x1000, 0x0000, packetOf(0, 0, data), []byte{0, 0, 0}),
		"Packet of a regular session":           comPacketOf(0x1000, 0x0000, packetOf(1, 0x0105, data)),
		"Packet with an HSN":                    comPacketOf(0x1000, 0x0000, packetOf(0, 1, data)),
		"two SubPackets":                        comPacketOf(0x1000, 0x0000, packetOf(0, 0, data, data)),
		"Credit Control SubPacket":              comPacketOf(0x1000, 0x0000, packetOf(0, 0, subPacketOf(0x8001, []byte{0, 0, 0x10, 0}))),
		"SubPacket of an unknown kind":          comPacketOf(0x1000, 0x0000, packetOf(0, 0, subPacketOf(0x0001, call))),
		"SubPacket beyond its Packet":           comPacketOf(0x1000, 0x0000, packetOf(0, 0, data[:len(data)-8])),
		"signed atom in the call":               controlComPacket(unhex(t, "F8"+hexSMUID+hexProperties+"F0 41 F1"+hexStatusOK)),
		"reserved token after the call":         controlComPacket(append(bytes.Clone(call), 0xF4)),
		"call without End of Data":              controlComPacket(unhex(t, "F8"+hexSMUID+hexProperties+"F0 F1 F0 00 00 00 F1")),
		"empty SubPacket":                       controlComPacket(nil),
		"Empty atoms only":                      controlComPacket([]byte{0xFF, 0xFF, 0xFF}),
		"Properties on ThisSP":                  controlComPacket(unhex(t, "F8 A8 00 00 00 00 00 00 00 01"+hexProperties+"F0 F1"+hexStatusOK)),
		"StartSession before step 2c":           controlComPacket(unhex(t, "F8"+hexSMUID+"A8 00 00 00 00 00 00 FF 02 F0 01 A8 00 00 02 05 00 00 00 01 01 F1"+hexStatusOK)),
		"End of Session on the control session": controlComPacket([]byte{0xFA}),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			tp := newTPer(t)
			sendComPacket(t, tp, data)
			if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
				t.Errorf("IF-RECV = % x, want % x", got, emptyComPacket1000)
			}
		})
	}
}

// TestComPacketExtraPackets sends a Properties call in the first of two
// Packets. The TPer answers the call and ignores the second Packet, as a
// TPer with a MaxPackets of 1 may.
//
// Ref: Core Spec §5.2.2.4.1.3.
func TestComPacketExtraPackets(t *testing.T) {
	tp := newTPer(t)
	call := subPacketOf(0x0000, unhex(t, propertiesCall("")))
	sendComPacket(t, tp, comPacketOf(0x1000, 0x0000, packetOf(0, 0, call), packetOf(0, 0, call)))
	if got, want := recvComPacket(t, tp, 2048), controlComPacket(unhex(t, propertiesResponse(""))); !bytes.Equal(got, want) {
		t.Errorf("IF-RECV =\n% x\nwant\n% x", got, want)
	}
}

// TestComPacketRecvShort reads a response with allocation lengths that
// are too small for it. The response stays pending, and empty ComPackets
// report its whole size, headers included, in OutstandingData and
// MinTransfer, until an IF-RECV can take it.
//
// Ref: Core Spec §3.2.3.2.1.4, §3.2.3.2.1.5; §3.3.10.2.1, Table 45
// "Response ready, insufficient transfer length request"; §3.3.10.6
// S3:S3 b, S3:S1 c.
func TestComPacketRecvShort(t *testing.T) {
	tp := newTPer(t)
	sendComPacket(t, tp, controlComPacket(unhex(t, propertiesCall(""))))
	resp := controlComPacket(unhex(t, propertiesResponse("")))
	size := uint32(len(resp))
	want := bytes.Clone(emptyComPacket1000)
	binary.BigEndian.PutUint32(want[8:12], size)  // OutstandingData
	binary.BigEndian.PutUint32(want[12:16], size) // MinTransfer
	for _, allocLen := range []uint32{20, 64, size - 1} {
		if got := recvComPacket(t, tp, allocLen); !bytes.Equal(got, want) {
			t.Errorf("IF-RECV of %d bytes = % x, want % x", allocLen, got, want)
		}
	}
	if got := recvComPacket(t, tp, size); !bytes.Equal(got, resp) {
		t.Errorf("IF-RECV of %d bytes =\n% x\nwant\n% x", size, got, resp)
	}
	if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
		t.Errorf("IF-RECV after the response = % x, want % x", got, emptyComPacket1000)
	}
}

// TestComPacketSyncViolation sends IF-SENDs to a ComID that awaits an
// IF-RECV, also after an IF-RECV that was too short for the response.
// They fail with a Synchronous Protocol Violation, whatever their length,
// and leave the response pending. Level 0 Discovery and ComID management
// are not part of the synchronous protocol. Once the host has the
// response, the ComID takes IF-SENDs again.
//
// Ref: Core Spec §3.3.10.2.1; §3.3.10.3 b; §3.3.10.5 "Awaiting IF-RECV
// (S3)"; §3.3.10.6 S3:S3 a, S3:S1 c.
func TestComPacketSyncViolation(t *testing.T) {
	tp := newTPer(t)
	call := controlComPacket(unhex(t, propertiesCall("")))
	resp := controlComPacket(unhex(t, propertiesResponse("")))
	sendComPacket(t, tp, call)
	if err := tp.IFSend(ProtocolTCG, 0x1000, call); !errors.Is(err, ErrSyncProtocolViolation) {
		t.Errorf("IF-SEND with a pending response = %v, want %v", err, ErrSyncProtocolViolation)
	}
	recvComPacket(t, tp, 20)
	if err := tp.IFSend(ProtocolTCG, 0x1000, make([]byte, 4096)); !errors.Is(err, ErrSyncProtocolViolation) {
		t.Errorf("IF-SEND of 4096 bytes with a pending response = %v, want %v", err, ErrSyncProtocolViolation)
	}
	if err := tp.IFSend(ProtocolTCG, comIDLevel0Discovery, nil); err != nil {
		t.Errorf("IF-SEND to Level 0 Discovery with a pending response = %v, want nil", err)
	}
	send(t, tp, 0x1000, request(0x1000, 0x0000, 1))
	if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, resp) {
		t.Errorf("IF-RECV =\n% x\nwant\n% x", got, resp)
	}
	sendComPacket(t, tp, call)
	if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, resp) {
		t.Errorf("IF-RECV after the next IF-SEND =\n% x\nwant\n% x", got, resp)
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
