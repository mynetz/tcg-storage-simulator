package tper

import (
	"bytes"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// The Admin SP's Admin1 authority and its credential, which Pyrite makes
// optional (Pyrite SSC v2.01 Tables 22 and 23).
var (
	admin1      = uid.AuthorityObjectUID{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x02, 0x01}
	cPINAdmin1  = uid.RowUID{0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x02, 0x01}
	hexMSIDAtom = " D0 1A" + ascii("TCG-STORAGE-SIMULATOR-MSID")
)

// addAdmin1 adds Admin1 and its credential to the Admin SP of a TPer, so
// that a test can authenticate an authority besides SID.
//
// Parameters:
//   - enabled: whether Admin1 is enabled.
//   - pin: the PIN of C_PIN_Admin1.
func addAdmin1(tp *TPer, enabled bool, pin string) {
	sp := tp.adminSP()
	sp.table(uid.AuthorityTable).add(uid.RowUID(admin1), map[int]any{
		schema.AuthorityUID:        ref(admin1),
		schema.AuthorityIsClass:    boolean(false),
		schema.AuthorityClass:      ref(uid.AuthorityAdmins),
		schema.AuthorityEnabled:    boolean(enabled),
		schema.AuthorityOperation:  uint64(schema.AuthMethodPassword),
		schema.AuthorityCredential: ref(cPINAdmin1),
	})
	sp.table(uid.Admin_C_PINTable).add(cPINAdmin1, map[int]any{
		schema.CPINUID:      ref(cPINAdmin1),
		schema.CPINPIN:      []byte(pin),
		schema.CPINTryLimit: uint64(0),
		schema.CPINTries:    uint64(0),
	})
}

// Authorities that Pyrite does not have, which tests add to the Admin SP:
// one that needs no password, as Anybody does, and one whose operation is
// Password but that has no credential.
var (
	noPassword   = uid.AuthorityObjectUID{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x03, 0x01}
	noCredential = uid.AuthorityObjectUID{0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x03, 0x02}
)

// addAuthorities adds noPassword and noCredential to the Admin SP of a
// TPer, both enabled.
func addAuthorities(tp *TPer) {
	for _, a := range []struct {
		id uid.AuthorityObjectUID
		op schema.AuthMethod
	}{{noPassword, schema.AuthMethodNone}, {noCredential, schema.AuthMethodPassword}} {
		tp.adminSP().table(uid.AuthorityTable).add(uid.RowUID(a.id), map[int]any{
			schema.AuthorityUID:        ref(a.id),
			schema.AuthorityIsClass:    boolean(false),
			schema.AuthorityClass:      null(),
			schema.AuthorityEnabled:    boolean(true),
			schema.AuthorityOperation:  uint64(a.op),
			schema.AuthorityCredential: null(),
		})
	}
}

// authenticateCall returns the hex of an Authenticate call on ThisSP.
//
// Parameters:
//   - params: the hex of the parameters.
func authenticateCall(params string) string {
	return methodCall(uid.InvokeIDThisSP, uid.OpalAuthenticate, params)
}

// tries returns the Tries of C_PIN_SID.
func tries(tp *TPer) uint64 {
	return tp.adminSP().table(uid.Admin_C_PINTable).row(uid.Admin_C_PIN_SIDRow).cells[schema.CPINTries].(uint64)
}

// TestAuthenticate authenticates authorities with Authenticate in a session
// as Anybody. SID with the MSID returns True and opens SID's columns of
// C_PIN_SID to Get; a wrong or missing password returns False, as do a
// disabled authority and one without a credential. Anybody returns True
// whatever the proof, and an authority that needs no password without
// one. A class, an authority that does not exist, a proof for an authority
// that needs no password, and malformed parameters fail with
// INVALID_PARAMETER.
//
// Ref: Core Spec §5.3.3.12; §5.3.4.1.2.1; §5.3.4.1.4; §5.3.4.1.14.1;
// Pyrite SSC v2.01 §4.2.1.7. TCG Storage Opal Family Test Cases v1.02,
// SPF-13.
func TestAuthenticate(t *testing.T) {
	tests := []struct {
		name string
		call string
		resp string
		sid  bool
	}{
		{"SID with the MSID", authenticateCall(hexUID(uid.AuthoritySID) + " F2 00" + hexMSIDAtom + " F3"), result("01"), true},
		{"SID with a wrong password", authenticateCall(hexUID(uid.AuthoritySID) + " F2 00 A1 61 F3"), result("00"), false},
		{"SID without a password", authenticateCall(hexUID(uid.AuthoritySID)), result("00"), false},
		{"Anybody", authenticateCall(hexUID(uid.AuthorityAnybody)), result("01"), false},
		{"Anybody with a proof", authenticateCall(hexUID(uid.AuthorityAnybody) + " F2 00 A1 61 F3"), result("01"), false},
		{"disabled Admin1", authenticateCall(hexUID(admin1) + " F2 00 A3 61 62 63 F3"), result("00"), false},
		{"authority without a credential", authenticateCall(hexUID(noCredential) + " F2 00 A1 61 F3"), result("00"), false},
		{"authority without a password", authenticateCall(hexUID(noPassword)), result("01"), false},
		{"authority without a password, with a proof", authenticateCall(hexUID(noPassword) + " F2 00 A1 61 F3"), hexInvalidParameter, false},
		{"Admins", authenticateCall(hexUID(uid.AuthorityAdmins)), hexInvalidParameter, false},
		{"Admins with a proof", authenticateCall(hexUID(uid.AuthorityAdmins) + " F2 00 A1 61 F3"), hexInvalidParameter, false},
		{"authority that does not exist", authenticateCall(hexUID(uid.AuthorityPSID)), hexInvalidParameter, false},
		{"no authority", authenticateCall(""), hexInvalidParameter, false},
		{"authority of 4 bytes", authenticateCall("A4 00 00 00 09"), hexInvalidParameter, false},
		{"Proof named 1", authenticateCall(hexUID(uid.AuthoritySID) + " F2 01" + hexMSIDAtom + " F3"), hexInvalidParameter, false},
		{"Proof not bytes", authenticateCall(hexUID(uid.AuthoritySID) + " F2 00 01 F3"), hexInvalidParameter, false},
		{"Proof not named", authenticateCall(hexUID(uid.AuthoritySID) + hexMSIDAtom), hexInvalidParameter, false},
		{"three parameters", authenticateCall(hexUID(uid.AuthoritySID) + " F2 00" + hexMSIDAtom + " F3 01"), hexInvalidParameter, false},
		{"invoked on the SP's object", methodCall(uid.AdminSP, uid.OpalAuthenticate, hexUID(uid.AuthoritySID)+" F2 00"+hexMSIDAtom+" F3"), hexNotAuthorized, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			addAdmin1(tp, false, "abc")
			addAuthorities(tp)
			startSession(t, tp, 0x1000, "82 10 00")
			invoke(t, tp, tc.call, tc.resp)
			get := methodCall(uid.Admin_C_PIN_SIDRow, uid.OpalGet, "F0 F2 03 00 F3 F2 04 00 F3 F1")
			if tc.sid {
				invoke(t, tp, get, result("F0 F2 00"+hexUID(uid.Admin_C_PIN_SIDRow)+" F3 F1"))
			} else {
				invoke(t, tp, get, hexNotAuthorized)
			}
		})
	}
}

// TestMaxAuthentications authenticates authorities beyond
// MaxAuthentications, which counts Anybody: a session as SID can
// authenticate SID again, but Admin1 only returns False, while a session
// as Anybody authenticates Admin1, which also authenticates its class
// Admins.
//
// Ref: Core Spec §3.4.2.2; §5.3.4.1.2.1; §5.3.4.1.14; Pyrite SSC v2.01
// §4.1.1.1, Table 15.
func TestMaxAuthentications(t *testing.T) {
	tp := newTPer(t)
	addAdmin1(tp, true, "abc")
	got := exchange(t, tp, 0x1000, startSessionCall("01"+hexAdminSP+"01 F2 00"+hexMSIDAtom+" F3 F2 03"+hexSID+"F3"))
	if want := controlComPacket(unhex(t, syncSessionResponse("01", "82 10 00", 0x00))); !bytes.Equal(got, want) {
		t.Fatalf("StartSession as SID =\n% x\nwant\n% x", got, want)
	}
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00"+hexMSIDAtom+" F3"), result("01"))
	invoke(t, tp, authenticateCall(hexUID(admin1)+" F2 00 A3 61 62 63 F3"), result("00"))
	if got := tp.sessions[0].authorities; len(got) != 1 || got[0] != uid.AuthoritySID {
		t.Errorf("authorities = % x, want SID", got)
	}

	tp = newTPer(t)
	addAdmin1(tp, true, "abc")
	startSession(t, tp, 0x1000, "82 10 00")
	invoke(t, tp, authenticateCall(hexUID(admin1)+" F2 00 A3 61 62 63 F3"), result("01"))
	if !tp.authenticated(tp.sessions[0], uid.AuthorityAdmins) {
		t.Errorf("Admins is not authenticated with Admin1")
	}
}

// TestStartSessionAuthorities opens sessions that authenticate their
// HostSigningAuthority with the HostChallenge: SID with the MSID, whose
// columns of C_PIN_SID the session can read then, and Anybody.
//
// Ref: Core Spec §5.2.3.1; §5.3.4.1.10; Pyrite SSC v2.01 §4.1.1.2. TCG
// Storage Opal Family Test Cases v1.02, UCT-03, SPF-07.
func TestStartSessionAuthorities(t *testing.T) {
	tests := []struct {
		name        string
		params      string
		authorities []uid.AuthorityObjectUID
	}{
		{"SID", "01" + hexAdminSP + "01 F2 00" + hexMSIDAtom + " F3 F2 03" + hexSID + "F3", []uid.AuthorityObjectUID{uid.AuthoritySID}},
		{"authority without a password", "01" + hexAdminSP + "01 F2 03" + hexUID(noPassword) + "F3", []uid.AuthorityObjectUID{noPassword}},
		{"Anybody with a HostChallenge", "01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 03" + hexAnybody + "F3", nil},
		{"HostChallenge alone", "01" + hexAdminSP + "01 F2 00 A1 61 F3", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			addAuthorities(tp)
			got := exchange(t, tp, 0x1000, startSessionCall(tc.params))
			if want := controlComPacket(unhex(t, syncSessionResponse("01", "82 10 00", 0x00))); !bytes.Equal(got, want) {
				t.Fatalf("SyncSession =\n% x\nwant\n% x", got, want)
			}
			if got := tp.sessions[0].authorities; len(got) != len(tc.authorities) || len(got) == 1 && got[0] != tc.authorities[0] {
				t.Errorf("authorities = % x, want % x", got, tc.authorities)
			}
		})
	}
}

// TestStartSessionAuthorityFailures starts sessions whose
// HostSigningAuthority does not authenticate: a wrong or missing password,
// a disabled authority and one without a credential fail with
// NOT_AUTHORIZED; a class, an authority that the SP does not have, and a
// HostChallenge for an authority that needs no password with
// INVALID_PARAMETER.
//
// Ref: Core Spec §5.1.5.2; §5.1.5.11; §5.3.4.1.4; §5.3.4.1.10. TCG Storage
// Opal Family Test Cases v1.02, ETC-21.
func TestStartSessionAuthorityFailures(t *testing.T) {
	tests := []struct {
		name   string
		params string
		status byte
	}{
		{"SID with a wrong password", "01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 03" + hexSID + "F3", 0x01},
		{"SID without a password", "01" + hexAdminSP + "01 F2 03" + hexSID + "F3", 0x01},
		{"disabled Admin1", "01" + hexAdminSP + "01 F2 00 A3 61 62 63 F3 F2 03" + hexUID(admin1) + "F3", 0x01},
		{"authority without a credential", "01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 03" + hexUID(noCredential) + "F3", 0x01},
		{"authority without a password, with a HostChallenge", "01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 03" + hexUID(noPassword) + "F3", 0x0C},
		{"Admins", "01" + hexAdminSP + "01 F2 03" + hexUID(uid.AuthorityAdmins) + "F3", 0x0C},
		{"authority that does not exist", "01" + hexAdminSP + "01 F2 03" + hexUID(uid.AuthorityPSID) + "F3", 0x0C},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			addAdmin1(tp, false, "abc")
			addAuthorities(tp)
			got := exchange(t, tp, 0x1000, startSessionCall(tc.params))
			if want := controlComPacket(unhex(t, syncSessionResponse("01", "00", tc.status))); !bytes.Equal(got, want) {
				t.Errorf("SyncSession =\n% x\nwant\n% x", got, want)
			}
			if len(tp.sessions) != 0 {
				t.Errorf("sessions = %+v, want none", tp.sessions)
			}
		})
	}
}

// TestTryLimit locks SID out with wrong passwords, with a profile that
// gives C_PIN_SID a TryLimit of 2. Each failed StartSession counts, up to
// the TryLimit; then StartSession with the MSID fails with
// AUTHORITY_LOCKED_OUT, as does Authenticate, and Tries stays at the
// limit.
//
// Ref: Core Spec §5.1.5.15; §5.3.4.1.1.2. TCG Storage Opal Family Test
// Cases v1.02, SPF-03.
func TestTryLimit(t *testing.T) {
	p := Pyrite()
	p.SIDTryLimit = 2
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	wrong := startSessionCall("01" + hexAdminSP + "01 F2 00 A1 61 F3 F2 03" + hexSID + "F3")
	right := startSessionCall("01" + hexAdminSP + "01 F2 00" + hexMSIDAtom + " F3 F2 03" + hexSID + "F3")
	for i, tc := range []struct {
		call   string
		status byte
		tries  uint64
	}{
		{wrong, 0x01, 1},
		{wrong, 0x01, 2},
		{wrong, 0x12, 2},
		{right, 0x12, 2},
	} {
		got := exchange(t, tp, 0x1000, tc.call)
		if want := controlComPacket(unhex(t, syncSessionResponse("01", "00", tc.status))); !bytes.Equal(got, want) {
			t.Errorf("StartSession %d =\n% x\nwant\n% x", i, got, want)
		}
		if got := tries(tp); got != tc.tries {
			t.Errorf("Tries after StartSession %d = %d, want %d", i, got, tc.tries)
		}
	}
	startSession(t, tp, 0x1000, "82 10 00")
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00"+hexMSIDAtom+" F3"), "F0 F1 F9 F0 12 00 00 F1")
}

// TestTriesReset resets the Tries of C_PIN_SID: a wrong password counts,
// and a successful authentication, with StartSession or Authenticate,
// resets the count to 0. Without a TryLimit, wrong passwords do not count.
//
// Ref: Core Spec §5.3.4.1.1.2. TCG Storage Opal Family Test Cases v1.02,
// SPF-04.
func TestTriesReset(t *testing.T) {
	p := Pyrite()
	p.SIDTryLimit = 3
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	startSession(t, tp, 0x1000, "82 10 00")
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00 A1 61 F3"), result("00"))
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00 A1 61 F3"), result("00"))
	if got := tries(tp); got != 2 {
		t.Errorf("Tries after two wrong passwords = %d, want 2", got)
	}
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00"+hexMSIDAtom+" F3"), result("01"))
	if got := tries(tp); got != 0 {
		t.Errorf("Tries after the right password = %d, want 0", got)
	}
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00 A1 61 F3"), result("00"))
	sendComPacket(t, tp, sessionComPacket(4096, 1, []byte{0xFA}))
	recvComPacket(t, tp, 2048)
	got := exchange(t, tp, 0x1000, startSessionCall("01"+hexAdminSP+"01 F2 00"+hexMSIDAtom+" F3 F2 03"+hexSID+"F3"))
	if want := controlComPacket(unhex(t, syncSessionResponse("01", "82 10 01", 0x00))); !bytes.Equal(got, want) {
		t.Errorf("StartSession as SID =\n% x\nwant\n% x", got, want)
	}
	if got := tries(tp); got != 0 {
		t.Errorf("Tries after StartSession as SID = %d, want 0", got)
	}

	tp = newTPer(t)
	startSession(t, tp, 0x1000, "82 10 00")
	invoke(t, tp, authenticateCall(hexUID(uid.AuthoritySID)+" F2 00 A1 61 F3"), result("00"))
	if got := tries(tp); got != 0 {
		t.Errorf("Tries without a TryLimit = %d, want 0", got)
	}
}

// TestAuthenticateWithoutTables authenticates an authority of an SP
// without tables, as the Locking SP is before step 2e: the authority does
// not exist.
//
// Ref: Core Spec §5.3.4.1.14.1.
func TestAuthenticateWithoutTables(t *testing.T) {
	sp := &securityProvider{uid: uid.LockingSP}
	if got := sp.authenticate(uid.AuthoritySID, []byte("abc"), true); got != authInvalid {
		t.Errorf("authenticate = %v, want authInvalid", got)
	}
}
