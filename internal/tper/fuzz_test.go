package tper

import (
	"bytes"
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/comid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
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

// closeSessionID is the UID of the CloseSession method.
var closeSessionID = [8]byte{0, 0, 0, 0, 0, 0, 0xFF, 0x06}

// isUint tells whether a token is an unsigned integer.
func isUint(tok stream.RawToken) bool {
	_, ok := tok.Value.(uint64)
	return ok
}

// isMethodResponse tells whether tokens are the response to a method: a
// result list, End of Data, and a status list of a uinteger and two
// zeros.
//
// Ref: Core Spec §3.2.4.2.
func isMethodResponse(toks []stream.RawToken) bool {
	if len(toks) < 7 || !isToken(toks[0], stream.StartList) {
		return false
	}
	end := newParser(toks).match[0]
	return end >= 0 && len(toks) == end+7 && isToken(toks[end+1], stream.EndOfData) &&
		isToken(toks[end+2], stream.StartList) && isUint(toks[end+3]) && toks[end+4].Value == uint64(0) &&
		toks[end+5].Value == uint64(0) && isToken(toks[end+6], stream.EndList)
}

// FuzzSession sends arbitrary data to an open session on the base ComID,
// framed in a well-formed ComPacket. The core must not panic. If it
// answers, the response must be one ComPacket of the base ComID with one
// Packet and one Data SubPacket: in a Packet of the session, End of
// Session, or the response to a method, possibly followed by End of
// Session; or CloseSession for the session on the control session. After
// End of Session and CloseSession, the session is closed; without a
// response, it is open; after a method's response, it may be either, as
// an error after the method aborts it. The next IF-RECV must then be
// empty.
//
// Ref: Core Spec §3.2.4.2; §3.3.7.1.5; §3.3.10.6; §5.2.3.5.
func FuzzSession(f *testing.F) {
	f.Add(unhex(f, hexGetMSIDPIN))
	f.Add([]byte{0xFA})
	f.Add(unhex(f, hexGetMSIDPIN+"FA"))
	f.Add(unhex(f, "F1"+hexGetMSIDPIN))
	f.Add(unhex(f, hexGetMSIDPIN+hexGetMSIDPIN))
	f.Add(unhex(f, "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 FA F1"+hexStatusOK))
	f.Add(unhex(f, "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F1 F9 F0 87 30 30 30 30 30 30 30 F1"))
	f.Add(unhex(f, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00"+hexMSIDAtom+" F3")))
	f.Add(unhex(f, methodCall(uid.Base_MethodIDTable, uid.OpalNext, "F2 00"+hexUID(uid.OpalNext)+" F3 F2 01 01 F3")))
	f.Add(unhex(f, methodCall(uid.Base_AccessControlTable, uid.OpalGetACL, hexUID(uid.Admin_C_PIN_SIDRow)+hexUID(uid.OpalGet))))
	f.Fuzz(func(t *testing.T, data []byte) {
		tp := newTPer(t)
		startSession(t, tp, 0x1000, "82 10 00")
		fuzzSessionData(t, tp, data)
	})
}

// FuzzSessionAsSID sends arbitrary data to an open session as SID, which
// SID's ACEs let reach the parsing of Set's values, with the same checks
// as FuzzSession.
//
// Ref: Core Spec §3.2.4.2; §5.3.3.7.
func FuzzSessionAsSID(f *testing.F) {
	f.Add(unhex(f, setCall(uid.Admin_C_PIN_SIDRow, "F2 03 A3 61 62 63 F3")))
	f.Add(unhex(f, setCall(uid.Admin_TPerInfoObj, "F2 08 01 F3")))
	f.Add(unhex(f, setCall(uid.Admin_DataRemovalMechanismObj, "F2 01 00 F3")))
	f.Add(unhex(f, setCall(uid.Admin_C_PIN_SIDRow, "F2 03 F0 F2 01 F0 01 F1 F3 F1 F3")))
	f.Add(unhex(f, methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalSet, "F2 00 01 F3 F2 01 F0 F2 03 A1 61 F3 F1 F3")))
	f.Add(unhex(f, methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalGet, "F0 F1")))
	f.Fuzz(func(t *testing.T, data []byte) {
		tp := newTPer(t)
		startSessionAsSID(t, tp, "82 10 00")
		fuzzSessionData(t, tp, data)
	})
}

// fuzzSessionData sends data to the session with TSN 4096 and HSN 1 on
// the base ComID, framed in a well-formed ComPacket, and checks the
// response as FuzzSession describes.
func fuzzSessionData(t *testing.T, tp *TPer, data []byte) {
	t.Helper()
	if err := tp.IFSend(ProtocolTCG, 0x1000, sessionComPacket(4096, 1, data)); err != nil {
		if !errors.Is(err, ErrInvalidTransferLength) {
			t.Fatalf("IFSend: %v", err)
		}
		return
	}
	resp := recvComPacket(t, tp, 2048)
	if bytes.Equal(resp, emptyComPacket1000) {
		if len(tp.sessions) != 1 {
			t.Fatalf("session closed without a response")
		}
		return
	}

	var c packet.ComPacket
	if err := c.UnmarshalBinary(resp); err != nil || c.ComID != 0x1000 || c.ComIDExtension != 0 || c.OutstandingData != 0 {
		t.Fatalf("response % x: %+v, %v", resp, c, err)
	}
	pkts, err := c.Packets()
	if err != nil || len(pkts) != 1 {
		t.Fatalf("response % x: Packets %+v, %v", resp, pkts, err)
	}
	subs, err := pkts[0].SubPackets()
	if err != nil || len(subs) != 1 || subs[0].Kind != packet.KindData {
		t.Fatalf("response % x: SubPackets %+v, %v", resp, subs, err)
	}
	d := subs[0].Data
	switch p := pkts[0]; {
	case p.TSN == 0 && p.HSN == 0:
		toks, _ := payloadTokens(d)
		got, err := parseCall(toks)
		if err != nil || got.invokingID != smuid || got.methodID != closeSessionID || len(got.params) != 2 ||
			got.params[0] != uint64(1) || got.params[1] != uint64(4096) || len(tp.sessions) != 0 {
			t.Fatalf("response % x: control session call %+v, %v; %d sessions", resp, got, err, len(tp.sessions))
		}
	case p.TSN == 4096 && p.HSN == 1:
		toks, ok := payloadTokens(d)
		if !ok {
			t.Fatalf("response % x has unsupported tokens", resp)
		}
		eos := len(toks) > 0 && isEndOfSession(toks[len(toks)-1])
		if eos {
			toks = toks[:len(toks)-1]
		}
		if len(toks) != 0 && !isMethodResponse(toks) {
			t.Fatalf("response % x: data of the session is no method response", resp)
		}
		if len(toks) == 0 && !eos || eos && len(tp.sessions) != 0 {
			t.Fatalf("response % x: %d sessions open", resp, len(tp.sessions))
		}
	default:
		t.Fatalf("response % x: Packet of TSN %d, HSN %d", resp, p.TSN, p.HSN)
	}
	if again := recvComPacket(t, tp, 2048); !bytes.Equal(again, emptyComPacket1000) {
		t.Fatalf("second IF-RECV = % x, want % x", again, emptyComPacket1000)
	}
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
