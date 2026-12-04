package tper

import (
	"bytes"
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/comid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
)

// FuzzCommands sends an arbitrary IF-SEND and IF-RECV to the core. The
// core must not panic and must keep its response within the allocation
// length. Afterwards it must still answer Level 0 Discovery, and
// GET_COMID_RESPONSE on the base ComID must return a response that
// decodes.
func FuzzCommands(f *testing.F) {
	f.Add(uint8(0x01), uint16(0x0001), []byte{}, uint32(2048))
	f.Add(uint8(0x01), uint16(0x1000), []byte{0x00, 0x00, 0x10, 0x00}, uint32(0))
	f.Add(uint8(0x01), uint16(0x1000), controlComPacket(unhex(f, propertiesCall(goTCGStorageHostProperties))), uint32(2048))
	f.Add(uint8(0x01), uint16(0x1000), controlComPacket(unhex(f, propertiesCall(""))), uint32(100))
	f.Add(uint8(0x02), uint16(0x0000), []byte{0x01, 0x02, 0x03, 0x04}, uint32(512))
	f.Add(uint8(0x02), uint16(0x1000), request(0x1000, 0x0000, 1)[:8], uint32(512))
	f.Add(uint8(0x02), uint16(0x1000), request(0x1000, 0x0000, 2)[:8], uint32(12))
	f.Fuzz(func(t *testing.T, proto uint8, comID uint16, data []byte, allocLen uint32) {
		tp := newTPer(t)
		_ = tp.IFSend(proto, comID, data)
		resp, err := tp.IFRecv(proto, comID, allocLen)
		if err == nil && uint64(len(resp)) > uint64(allocLen) {
			t.Errorf("IFRecv returned %d bytes for an allocation of %d", len(resp), allocLen)
		}

		got, err := tp.IFRecv(ProtocolTCG, comIDLevel0Discovery, 2048)
		if err != nil || !bytes.Equal(got, level0Pyrite) {
			t.Errorf("Level 0 Discovery after the command: % x, %v", got, err)
		}
		got, err = tp.IFRecv(ProtocolTPer, tp.profile.BaseComID, 512)
		if err != nil {
			t.Fatalf("GET_COMID_RESPONSE after the command: %v", err)
		}
		var r comid.Response
		if err := r.UnmarshalBinary(got); err != nil {
			t.Errorf("GET_COMID_RESPONSE after the command: % x: %v", got, err)
		}
	})
}

// FuzzControlSession sends arbitrary data to the control session of the
// base ComID, framed in a well-formed ComPacket. The core must not panic.
// If it answers, the response must be one ComPacket of the base ComID
// with one Packet of the control session and one Data SubPacket, whose
// data is a Properties or SyncSession call from the TPer. Properties ends
// with SUCCESS, INVALID_PARAMETER, or the status with which the host
// aborted the call; SyncSession also with NOT_AUTHORIZED or
// NO_SESSIONS_AVAILABLE. The next IF-RECV must then be empty.
//
// Ref: Core Spec §3.2.4.2; §3.3.10.6; §5.2.2.1; §5.2.3.2; Table 166.
func FuzzControlSession(f *testing.F) {
	f.Add(unhex(f, propertiesCall("")))
	f.Add(unhex(f, propertiesCall(goTCGStorageHostProperties)))
	f.Add(unhex(f, propertiesCall(hostPropertiesParam(hexProperty("MaxComPacketSize", 4096)+"F2 A3"+ascii("Foo")+"F0 01 F1 F3"))))
	f.Add(unhex(f, "F8"+hexSMUID+hexProperties+"F0 F2 00 01 F3 F1 F9 F0 3F 00 00 F1"))
	f.Add(unhex(f, "F8"+hexSMUID+"A8 00 00 00 00 00 00 FF 02 F0 01 F1"+hexStatusOK))
	f.Fuzz(func(t *testing.T, data []byte) {
		tp := newTPer(t)
		if err := tp.IFSend(ProtocolTCG, 0x1000, controlComPacket(data)); err != nil {
			if !errors.Is(err, ErrInvalidTransferLength) {
				t.Fatalf("IFSend: %v", err)
			}
			return
		}
		resp := recvComPacket(t, tp, 2048)
		if bytes.Equal(resp, emptyComPacket1000) {
			return
		}

		var c packet.ComPacket
		if err := c.UnmarshalBinary(resp); err != nil || c.ComID != 0x1000 || c.ComIDExtension != 0 || c.OutstandingData != 0 {
			t.Fatalf("response % x: %+v, %v", resp, c, err)
		}
		pkts, err := c.Packets()
		if err != nil || len(pkts) != 1 || pkts[0].TSN != 0 || pkts[0].HSN != 0 {
			t.Fatalf("response % x: Packets %+v, %v", resp, pkts, err)
		}
		subs, err := pkts[0].SubPackets()
		if err != nil || len(subs) != 1 || subs[0].Kind != packet.KindData {
			t.Fatalf("response % x: SubPackets %+v, %v", resp, subs, err)
		}
		toks, ok := payloadTokens(subs[0].Data)
		if !ok {
			t.Fatalf("response % x has unsupported tokens", resp)
		}
		got, err := parseCall(toks)
		if err != nil || got.invokingID != smuid || got.methodID != properties && got.methodID != syncSessionID {
			t.Fatalf("response % x: call %+v, %v", resp, got, err)
		}
		reqToks, _ := payloadTokens(data)
		req, _ := parseCall(reqToks)
		statuses := map[uint64]bool{0x00: true, 0x0C: true, req.status: true}
		if got.methodID == syncSessionID {
			statuses[0x01], statuses[0x07] = true, true
		}
		if !statuses[got.status] {
			t.Fatalf("response % x has status 0x%02x to a call with status 0x%02x", resp, got.status, req.status)
		}
		if again := recvComPacket(t, tp, 2048); !bytes.Equal(again, emptyComPacket1000) {
			t.Fatalf("second IF-RECV = % x, want % x", again, emptyComPacket1000)
		}
	})
}
