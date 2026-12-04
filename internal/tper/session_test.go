package tper

import (
	"bytes"
	"fmt"
	"testing"
)

// Parts of the Session Manager methods that start sessions and of the
// SPs, written from Core Spec Tables 240 and 241 and Pyrite SSC v2.01
// Table 27.
const (
	hexStartSession = " A8 00 00 00 00 00 00 FF 02 "
	hexSyncSession  = " A8 00 00 00 00 00 00 FF 03 "
	hexAdminSP      = " A8 00 00 02 05 00 00 00 01 "
	hexLockingSP    = " A8 00 00 02 05 00 00 00 02 "
	hexAnybody      = " A8 00 00 00 09 00 00 00 01 "
	hexSID          = " A8 00 00 00 09 00 00 00 06 "
)

// syncSessionID is the UID of the SyncSession method.
var syncSessionID = [8]byte{0, 0, 0, 0, 0, 0, 0xFF, 0x03}

// startSessionCall returns the hex of a StartSession call from the host.
//
// Parameters:
//   - params: the hex of its parameters.
//
// Ref: Core Spec §3.2.4.2; §5.2.3.1.
func startSessionCall(params string) string {
	return "F8" + hexSMUID + hexStartSession + "F0 " + params + " F1" + hexStatusOK
}

// syncSessionResponse returns the hex of the SyncSession with which the
// TPer answers StartSession.
//
// Parameters:
//   - hsn, tsn: the hex of the HostSessionID and the SPSessionID.
//   - status: the status of StartSession.
//
// Ref: Core Spec §5.2.3.2; §5.3.4.1.5.
func syncSessionResponse(hsn, tsn string, status byte) string {
	return "F8" + hexSMUID + hexSyncSession + "F0 " + hsn + " " + tsn + fmt.Sprintf(" F1 F9 F0 %02X 00 00 F1", status)
}

// startSession opens a session on a ComID with HSN 1 and fails the test
// unless the TPer answers with a SyncSession that assigns a TSN.
//
// Parameters:
//   - tsn: the hex of the TSN that the TPer must assign.
func startSession(t *testing.T, tp *TPer, comID uint16, tsn string) {
	t.Helper()
	got := exchange(t, tp, comID, startSessionCall("01"+hexAdminSP+"01"))
	want := comPacketOf(comID, 0x0000, packetOf(0, 0, subPacketOf(0x0000, unhex(t, syncSessionResponse("01", tsn, 0x00)))))
	if !bytes.Equal(got, want) {
		t.Fatalf("StartSession on ComID 0x%04x =\n% x\nwant\n% x", comID, got, want)
	}
}

// sessionComPacket frames tokens for a regular session on the base ComID:
// one Packet with the session numbers and one Data SubPacket.
func sessionComPacket(tsn, hsn uint32, tokens []byte) []byte {
	return comPacketOf(0x1000, 0x0000, packetOf(tsn, hsn, subPacketOf(0x0000, tokens)))
}

// TestEndOfSession ends a session with End of Session. The TPer answers
// with End of Session in a Packet of the session, as the Opal Application
// Note shows, and releases the session, so that the next session opens
// with the next TSN. Empty atoms and the tokens after End of Session are
// ignored.
//
// Ref: Core Spec §3.2.2.3.1.5; §3.2.2.3.3.3; §3.3.7.1.5. TCG Storage
// Application Note: Encrypting Drives Compliant with Opal SSC v1.00
// r1.00, §3.2.2.3, Tables 6 and 7.
func TestEndOfSession(t *testing.T) {
	tests := map[string]string{
		"End of Session":                    "FA",
		"Empty atoms around End of Session": "FF FA FF",
		"tokens after End of Session":       "FA 01 02",
	}
	for name, tokens := range tests {
		t.Run(name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			sendComPacket(t, tp, sessionComPacket(4096, 1, unhex(t, tokens)))
			if got, want := recvComPacket(t, tp, 2048), sessionComPacket(4096, 1, []byte{0xFA}); !bytes.Equal(got, want) {
				t.Errorf("IF-RECV =\n% x\nwant\n% x", got, want)
			}
			if len(tp.sessions) != 0 {
				t.Errorf("sessions = %+v, want none", tp.sessions)
			}
			startSession(t, tp, 0x1000, "82 10 01")
		})
	}
}

// hexGetMSIDPIN is the hex of a Get on the PIN column of C_PIN_MSID, as
// the Opal Application Note writes it (§3.2.3.2).
const hexGetMSIDPIN = "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16" +
	"F0 F0 F2 03 03 F3 F2 04 03 F3 F1 F1" + hexStatusOK

// hexMSIDPIN is the hex of the response to hexGetMSIDPIN with the MSID
// of the default profile, in the form of the Opal Application Note
// (§3.2.3.2, Table 10).
var hexMSIDPIN = "F0 F0 F2 03 D0 1A" + ascii("TCG-STORAGE-SIMULATOR-MSID") + "F3 F1 F1 F9 F0 00 00 00 F1"

// TestSessionMethods invokes methods within a session: Get on the MSID,
// which anybody may read, and methods that fail with NOT_AUTHORIZED and
// an empty result list, because the SP's access control does not permit
// them or their header holds an unexpected token. A method that the host
// aborts fails with its status, and an unexpected token in its parameters
// fails it with INVALID_PARAMETER. The session stays open; End of Session
// after a method ends it, after the method's response.
//
// Ref: Core Spec §3.2.2.4.2 items 3 and 4; §3.2.4.2; §3.3.7.1.5;
// §5.1.5.2. TCG Storage Opal Family Test Cases v1.02, ETC-06.
func TestSessionMethods(t *testing.T) {
	tests := []struct {
		name string
		call string
		resp string
		open bool
	}{
		{"Get", hexGetMSIDPIN, hexMSIDPIN, true},
		{"Properties within a session", propertiesCall(""), "F0 F1 F9 F0 01 00 00 F1", true},
		{"aborted by the host", "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F1 F9 F0 3F 00 00 F1", "F0 F1 F9 F0 3F 00 00 F1", true},
		{"aborted with a wide status", "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F1 F9 F0 87 30 30 30 30 30 30 30 F1", "F0 F1 F9 F0 88 00 30 30 30 30 30 30 30 00 00 F1", true},
		{"unexpected token in the parameters", "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F9 F1" + hexStatusOK, "F0 F1 F9 F0 0C 00 00 F1", true},
		{"End List after Call", "F8 F1 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F1" + hexStatusOK, "F0 F1 F9 F0 01 00 00 F1", true},
		{"End of Session after the method", hexGetMSIDPIN + "FA", hexMSIDPIN + "FA", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			sendComPacket(t, tp, sessionComPacket(4096, 1, unhex(t, tc.call)))
			if got, want := recvComPacket(t, tp, 2048), sessionComPacket(4096, 1, unhex(t, tc.resp)); !bytes.Equal(got, want) {
				t.Errorf("IF-RECV =\n% x\nwant\n% x", got, want)
			}
			if open := len(tp.sessions) == 1; open != tc.open {
				t.Errorf("session open = %t, want %t", open, tc.open)
			}
		})
	}
}

// hexCloseSession is the hex of the CloseSession with which the TPer
// aborts the session that startSession opens, written from Core Spec
// §5.2.3.5: the HSN first, then the TSN.
const hexCloseSession = "F8" + hexSMUID + " A8 00 00 00 00 00 00 FF 06 F0 01 82 10 00 F1" + hexStatusOK

// TestSessionAbort sends payloads with errors to an open session. The
// TPer aborts the session and answers with CloseSession on the control
// session, unless a method completed before the error: then it answers
// with the method's response in a Packet of the session.
//
// Ref: Core Spec §3.2.2.4.1; §3.2.2.4.2 items 2 and 5; §3.3.7.1.5;
// §3.3.10.3 a; §3.3.10.7 b; §5.2.2.4.1.1; §5.2.2.4.1.7; §5.2.3.5; Pyrite
// SSC v2.01 §3.3.4.1.3; §4.1.1.4. TCG Storage Opal Family Test Cases
// v1.02, ETC-05, ETC-14.
func TestSessionAbort(t *testing.T) {
	get := subPacketOf(0x0000, unhex(t, hexGetMSIDPIN))
	msidPIN := sessionComPacket(4096, 1, unhex(t, hexMSIDPIN))
	tests := []struct {
		name string
		data []byte
		resp []byte
	}{
		{"signed atom", sessionComPacket(4096, 1, unhex(t, "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 41 F1"+hexStatusOK)), nil},
		{"Start Transaction", sessionComPacket(4096, 1, unhex(t, "FB 00"+hexGetMSIDPIN)), nil},
		{"reserved token", sessionComPacket(4096, 1, unhex(t, hexGetMSIDPIN+"F4")), nil},
		{"End List before Call", sessionComPacket(4096, 1, unhex(t, "F1"+hexGetMSIDPIN)), nil},
		{"value outside a method", sessionComPacket(4096, 1, []byte{0x01}), nil},
		{"unexpected token in the status list", sessionComPacket(4096, 1, unhex(t, "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F1 F9 F0 A1 00 00 00 F1")), nil},
		{"method without End of Data", sessionComPacket(4096, 1, unhex(t, "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 F1")), nil},
		{"End of Session within a method", sessionComPacket(4096, 1, unhex(t, "F8 A8 00 00 00 0B 00 00 84 02 A8 00 00 00 06 00 00 00 16 F0 FA F1"+hexStatusOK)), nil},
		{"two SubPackets", comPacketOf(0x1000, 0x0000, packetOf(4096, 1, get, get)), nil},
		{"SubPacket of an unknown kind", comPacketOf(0x1000, 0x0000, packetOf(4096, 1, subPacketOf(0x0001, unhex(t, hexGetMSIDPIN)))), nil},
		{"SubPacket beyond its Packet", comPacketOf(0x1000, 0x0000, packetOf(4096, 1, get[:len(get)-8])), nil},
		{"second method", sessionComPacket(4096, 1, unhex(t, hexGetMSIDPIN+hexGetMSIDPIN)), msidPIN},
		{"value after the method", sessionComPacket(4096, 1, unhex(t, hexGetMSIDPIN+"01")), msidPIN},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			sendComPacket(t, tp, tc.data)
			want := tc.resp
			if want == nil {
				want = controlComPacket(unhex(t, hexCloseSession))
			}
			if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, want) {
				t.Errorf("IF-RECV =\n% x\nwant\n% x", got, want)
			}
			if len(tp.sessions) != 0 {
				t.Errorf("sessions = %+v, want none", tp.sessions)
			}
		})
	}
}

// TestSessionIgnored sends payloads to an open session that the TPer
// takes without a response: an empty Packet, a Credit Control SubPacket,
// which the synchronous protocol ignores, and Empty atoms. Tokens after
// End of Session are ignored, even those that the TPer does not support.
//
// Ref: Core Spec §3.2.2.3.1.5; §3.2.2.3.4; §3.3.10.6 S2:S1 d;
// §5.2.2.4.1.11.
func TestSessionIgnored(t *testing.T) {
	tests := map[string][]byte{
		"empty Packet":             comPacketOf(0x1000, 0x0000, packetOf(4096, 1)),
		"Credit Control SubPacket": comPacketOf(0x1000, 0x0000, packetOf(4096, 1, subPacketOf(0x8001, []byte{0, 0, 0x10, 0}))),
		"Empty atoms":              sessionComPacket(4096, 1, []byte{0xFF, 0xFF}),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			sendComPacket(t, tp, data)
			if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
				t.Errorf("IF-RECV = % x, want % x", got, emptyComPacket1000)
			}
			if len(tp.sessions) != 1 {
				t.Errorf("sessions = %+v, want the open session", tp.sessions)
			}
		})
	}
	for name, tokens := range map[string]string{"reserved token": "FA F4", "signed atom": "FA 41"} {
		t.Run("End of Session and "+name, func(t *testing.T) {
			tp := newTPer(t)
			startSession(t, tp, 0x1000, "82 10 00")
			sendComPacket(t, tp, sessionComPacket(4096, 1, unhex(t, tokens)))
			if got, want := recvComPacket(t, tp, 2048), sessionComPacket(4096, 1, []byte{0xFA}); !bytes.Equal(got, want) {
				t.Errorf("IF-RECV =\n% x\nwant\n% x", got, want)
			}
		})
	}
}

// TestSessionPacketDiscarded sends End of Session in Packets that name no
// open session on the ComID. The TPer cannot resolve their session, so it
// discards them, and the session stays open.
//
// Ref: Core Spec §3.3.2; §3.3.7.1.1; §3.3.10.7 a; Pyrite SSC v2.01
// §3.3.4.1.3. TCG Storage Opal Family Test Cases v1.02, ETC-04.
func TestSessionPacketDiscarded(t *testing.T) {
	eos := subPacketOf(0x0000, []byte{0xFA})
	tests := map[string]struct {
		comID uint16
		data  []byte
	}{
		"other HSN":   {0x1000, comPacketOf(0x1000, 0x0000, packetOf(4096, 2, eos))},
		"other TSN":   {0x1000, comPacketOf(0x1000, 0x0000, packetOf(4097, 1, eos))},
		"TSN 0":       {0x1000, comPacketOf(0x1000, 0x0000, packetOf(0, 1, eos))},
		"other ComID": {0x1001, comPacketOf(0x1001, 0x0000, packetOf(4096, 1, eos))},
		"two Packets": {0x1000, comPacketOf(0x1000, 0x0000, packetOf(4097, 1, eos), packetOf(4096, 1, eos))},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			p := Pyrite()
			p.NumComIDs = 2
			tp, err := New(p)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			startSession(t, tp, 0x1000, "82 10 00")
			if err := tp.IFSend(ProtocolTCG, tc.comID, tc.data); err != nil {
				t.Fatalf("IFSend: %v", err)
			}
			resp, err := tp.IFRecv(ProtocolTCG, tc.comID, 2048)
			if want := comPacketOf(tc.comID, 0x0000); err != nil || !bytes.Equal(resp, want) {
				t.Errorf("IF-RECV = % x, %v; want % x", resp, err, want)
			}
			if len(tp.sessions) != 1 {
				t.Errorf("sessions = %+v, want the one open session", tp.sessions)
			}
		})
	}
}

// TestStartSession opens read-write sessions to the Admin SP as Anybody:
// without a HostSigningAuthority, and naming Anybody with a HostChallenge,
// which the TPer ignores. SyncSession echoes the HostSessionID and assigns
// the first TSN outside the reserved range.
//
// Ref: Core Spec §3.3.7.1.1; §5.2.3.1, §5.2.3.2; §5.3.4.1.2.1; Pyrite SSC
// v2.01 §4.1.1.2, §4.1.1.3.
func TestStartSession(t *testing.T) {
	tests := []struct {
		name   string
		params string
		hsn    string
	}{
		{"Anybody", "01" + hexAdminSP + "01", "01"},
		{"HSN of 4 bytes", "84 12 34 56 78" + hexAdminSP + "01", "84 12 34 56 78"},
		{"Anybody with a HostChallenge", "01" + hexAdminSP + "01 F2 00 A3 61 62 63 F3 F2 03" + hexAnybody + "F3", "01"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			got := exchange(t, tp, 0x1000, startSessionCall(tc.params))
			if want := controlComPacket(unhex(t, syncSessionResponse(tc.hsn, "82 10 00", 0x00))); !bytes.Equal(got, want) {
				t.Errorf("SyncSession =\n% x\nwant\n% x", got, want)
			}
			if len(tp.sessions) != 1 || tp.sessions[0].comID != 0x1000 || tp.sessions[0].tsn != 4096 || tp.sessions[0].sp.uid != tp.sps[0].uid {
				t.Errorf("sessions = %+v, want one to the Admin SP on ComID 0x1000 with TSN 4096", tp.sessions)
			}
		})
	}
}

// TestStartSessionFailures sends StartSession calls that fail. SyncSession
// echoes the HostSessionID with an SPSessionID of 0 and the status, and
// no session opens.
//
// Ref: Core Spec §3.2.4.2; §5.1.5; §5.2.3.1; §5.3.4.1.5; Pyrite SSC v2.01
// §4.1.1.2; §5.2.2.1. TCG Storage Opal Family Test Cases v1.02, ETC-20.
func TestStartSessionFailures(t *testing.T) {
	tests := []struct {
		name   string
		call   string
		hsn    string
		status byte
	}{
		{"Locking SP, Manufactured-Inactive", startSessionCall("01" + hexLockingSP + "01"), "01", 0x0C},
		{"SPID of no SP", startSessionCall("01 A8 00 00 02 05 00 00 00 03 01"), "01", 0x0C},
		{"SPID of 7 bytes", startSessionCall("01 A7 00 00 02 05 00 00 01 01"), "01", 0x0C},
		{"read-only", startSessionCall("01" + hexAdminSP + "00"), "01", 0x0C},
		{"Write not a boolean", startSessionCall("01" + hexAdminSP + "02"), "01", 0x0C},
		{"Write missing", startSessionCall("01" + hexAdminSP), "01", 0x0C},
		{"extra required parameter", startSessionCall("01" + hexAdminSP + "01 01"), "01", 0x0C},
		{"HSN beyond 32 bits", startSessionCall("85 01 00 00 00 00" + hexAdminSP + "01"), "88 00 00 00 01 00 00 00 00", 0x0C},
		{"SessionTimeout", startSessionCall("01" + hexAdminSP + "01 F2 05 82 EA 60 F3"), "01", 0x0C},
		{"TransTimeout", startSessionCall("01" + hexAdminSP + "01 F2 06 82 EA 60 F3"), "01", 0x0C},
		{"optional parameter 9", startSessionCall("01" + hexAdminSP + "01 F2 09 01 F3"), "01", 0x0C},
		{"optional parameter named by a string", startSessionCall("01" + hexAdminSP + "01 F2 AD" + ascii("HostChallenge") + "A1 61 F3"), "01", 0x0C},
		{"HostChallenge twice", startSessionCall("01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 00 A1 61 F3"), "01", 0x0C},
		{"HostChallenge not bytes", startSessionCall("01" + hexAdminSP + "01 F2 00 01 F3"), "01", 0x0C},
		{"HostSigningAuthority of 4 bytes", startSessionCall("01" + hexAdminSP + "01 F2 03 A4 00 00 00 09 F3"), "01", 0x0C},
		{"SID before step 2d", startSessionCall("01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 03" + hexSID + "F3"), "01", 0x01},
		{"aborted by the host", "F8" + hexSMUID + hexStartSession + "F0 01" + hexAdminSP + "01 F1 F9 F0 3F 00 00 F1", "01", 0x3F},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			got := exchange(t, tp, 0x1000, tc.call)
			if want := controlComPacket(unhex(t, syncSessionResponse(tc.hsn, "00", tc.status))); !bytes.Equal(got, want) {
				t.Errorf("SyncSession =\n% x\nwant\n% x", got, want)
			}
			if len(tp.sessions) != 0 {
				t.Errorf("sessions = %+v, want none", tp.sessions)
			}
		})
	}
}

// TestStartSessionIgnored sends StartSession calls that the TPer cannot
// answer, because it cannot read their HostSessionID. It ignores them, as
// it may, and the ComID has no response.
//
// Ref: Core Spec §3.2.4.2; §3.2.2.4.2.
func TestStartSessionIgnored(t *testing.T) {
	tests := map[string]string{
		"no parameters":                      startSessionCall(""),
		"HostSessionID of bytes":             startSessionCall("A1 01" + hexAdminSP + "01"),
		"unexpected token in the parameters": startSessionCall("01" + hexAdminSP + "01 F9"),
	}
	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			tp := newTPer(t)
			sendComPacket(t, tp, controlComPacket(unhex(t, call)))
			if got := recvComPacket(t, tp, 2048); !bytes.Equal(got, emptyComPacket1000) {
				t.Errorf("IF-RECV = % x, want % x", got, emptyComPacket1000)
			}
		})
	}
}

// TestStartSessionLimit opens a session and starts another, on the same
// ComID and on a second one. The TPer supports one session at a time
// across all ComIDs, so both fail with NO_SESSIONS_AVAILABLE.
//
// Ref: Core Spec §5.1.5.7; §5.2.2.2, Table 167. TCG Storage Opal Family
// Test Cases v1.02, ETC-22.
func TestStartSessionLimit(t *testing.T) {
	p := Pyrite()
	p.NumComIDs = 2
	tp, err := New(p)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startSession(t, tp, 0x1000, "82 10 00")
	for _, comID := range []uint16{0x1000, 0x1001} {
		got := exchange(t, tp, comID, startSessionCall("02"+hexAdminSP+"01"))
		want := comPacketOf(comID, 0x0000, packetOf(0, 0, subPacketOf(0x0000, unhex(t, syncSessionResponse("02", "00", 0x07)))))
		if !bytes.Equal(got, want) {
			t.Errorf("second StartSession on ComID 0x%04x =\n% x\nwant\n% x", comID, got, want)
		}
	}
}
