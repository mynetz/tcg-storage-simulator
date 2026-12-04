package simulator_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/table"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The tests in this file are the gates of the stages and steps in
// docs/roadmap.md: go-tcg-storage, an implementation of the host side that
// the simulator does not share behaviour with, drives the simulated
// Pyrite SSC 2.01 drive through its public API.

// openCore opens a simulated drive through go-tcg-storage's high-level
// API and closes it when the test ends.
func openCore(t *testing.T) *core.Core {
	t.Helper()
	sim, err := simulator.New()
	if err != nil {
		t.Fatalf("simulator.New: %v", err)
	}
	c, err := core.NewCoreFromDrive(sim)
	if err != nil {
		t.Fatalf("core.NewCoreFromDrive: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return c
}

// TestGoTCGStorageDiscovery0 checks every field of go-tcg-storage's
// Level 0 Discovery result: the four descriptors Pyrite SSC 2.01 requires,
// and nothing else.
//
// Ref: Pyrite SSC v2.01 §3.1.1, Tables 3–7.
func TestGoTCGStorageDiscovery0(t *testing.T) {
	c := openCore(t)
	want := core.Level0Discovery{
		MinorVersion: 1,
		TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
		Locking:      &feature.Locking{LockingSupported: true},
		PyriteV2: &feature.PyriteV2{
			CommonSSC: feature.CommonSSC{BaseComID: 0x1000, NumComID: 1},
		},
		DataRemoval: &feature.DataRemoval{
			SupportedMechanisms: feature.DataRemovalOverwriteDataErase,
		},
	}
	// Compare field by field, so a failure names the feature.
	got, w := reflect.ValueOf(*c.Level0Discovery), reflect.ValueOf(want)
	for i := 0; i < got.NumField(); i++ {
		if g, f := got.Field(i).Interface(), w.Field(i).Interface(); !reflect.DeepEqual(g, f) {
			t.Errorf("%s = %+v, want %+v", got.Type().Field(i).Name, g, f)
		}
	}
}

// TestGoTCGStorageComIDManagement runs go-tcg-storage's ComID management
// on the base ComID that Level 0 Discovery reports: the ComID is valid and
// its stack resets. GET_COMID fails, as on drives without dynamic ComIDs,
// so core.FindComID falls back to the base ComID.
//
// Ref: Core Spec §3.3.4.7.4, §3.3.4.7.5; Pyrite SSC v2.01 §3.2.2,
// §3.3.3, Table 4.
func TestGoTCGStorageComIDManagement(t *testing.T) {
	c := openCore(t)
	base := core.ComID(c.PyriteV2.BaseComID)
	if valid, err := core.IsComIDValid(c.DriveIntf, base); err != nil || !valid {
		t.Errorf("core.IsComIDValid(0x%04x) = %t, %v, want true", base, valid, err)
	}
	if err := core.StackReset(c.DriveIntf, base); err != nil {
		t.Errorf("core.StackReset(0x%04x) = %v", base, err)
	}
	if _, err := core.IsComIDValid(c.DriveIntf, base+1); err != drive.ErrNotSupported {
		t.Errorf("core.IsComIDValid(0x%04x) error = %v, want %v", base+1, err, drive.ErrNotSupported)
	}
	if _, err := core.GetComID(c.DriveIntf); err != drive.ErrNotSupported {
		t.Errorf("core.GetComID error = %v, want %v", err, drive.ErrNotSupported)
	}
	comID, level, err := core.FindComID(c.DriveIntf, c.Level0Discovery)
	if err != nil || comID != base || level != core.ProtocolLevelCore {
		t.Errorf("core.FindComID = 0x%04x, %v, %v, want 0x%04x, %v", comID, level, err, base, core.ProtocolLevelCore)
	}
}

// controlSessionOpts are the options with which go-tcg-storage's tools
// open control sessions: sedlockctl's defaults, and the combinations that
// tcgsdiag probes, with and without the extended HostProperties and with
// the smallest MaxComPacketSize, and a buffer in between. Each comes with
// the MaxComPacketSize that it offers.
var controlSessionOpts = []struct {
	name string
	size uint
	opts []core.ControlSessionOpt
}{
	{"defaults", core.DefaultMaxComPacketSize, nil},
	{"MaxComPacketSize 2048", 2048, []core.ControlSessionOpt{core.WithMaxComPacketSize(2048)}},
	{"without extended", core.DefaultMaxComPacketSize, []core.ControlSessionOpt{core.WithoutExtendedProperties()}},
	{"without extended, 2048", 2048, []core.ControlSessionOpt{core.WithoutExtendedProperties(), core.WithMaxComPacketSize(2048)}},
	{"MaxComPacketSize 65536", 65536, []core.ControlSessionOpt{core.WithMaxComPacketSize(65536)}},
	{"without extended, 65536", 65536, []core.ControlSessionOpt{core.WithoutExtendedProperties(), core.WithMaxComPacketSize(65536)}},
}

// TestGoTCGStorageControlSession opens a control session on the base
// ComID with go-tcg-storage's core.NewControlSession, which resets the
// ComID's stack and exchanges the Properties, with every option set that
// go-tcg-storage's tools use. The TPer reports the Pyrite minimums, no
// limit for responses and, without transactions, no MaxTransactionLimit.
// The HostProperties come back as go-tcg-storage offers them: the buffer
// of the options, the sizes it derives from it, and 1024 Packets and
// SubPackets. For the properties the TPer omits, go-tcg-storage keeps its
// initial assumptions.
//
// Ref: Core Spec §5.2.2.1 to §5.2.2.4; §3.3.7.3.1; Pyrite SSC v2.01
// §4.1.1.1, Table 15.
func TestGoTCGStorageControlSession(t *testing.T) {
	ptr := func(v uint) *uint { return &v }
	wantTPer := core.TPerProperties{
		MaxMethods:               1,
		MaxSubpackets:            1,
		MaxPacketSize:            2028,
		MaxPackets:               1,
		MaxComPacketSize:         2048,
		MaxResponseComPacketSize: ptr(4294967295),
		MaxSessions:              ptr(1),
		MaxIndTokenSize:          1992,
		MaxAggTokenSize:          core.InitialTPerProperties.MaxAggTokenSize,
		MaxAuthentications:       ptr(2),
		DefSessionTimeout:        ptr(0),
	}
	for _, tc := range controlSessionOpts {
		t.Run(tc.name, func(t *testing.T) {
			c := openCore(t)
			opts := append([]core.ControlSessionOpt{core.WithComID(core.ComID(c.PyriteV2.BaseComID))}, tc.opts...)
			cs, err := core.NewControlSession(c.DriveIntf, c.Level0Discovery, opts...)
			if err != nil {
				t.Fatalf("core.NewControlSession: %v", err)
			}
			if !reflect.DeepEqual(cs.TPerProperties, wantTPer) {
				t.Errorf("TPerProperties = %+v, want %+v", cs.TPerProperties, wantTPer)
			}
			// go-tcg-storage derives the sizes of Packets and tokens from
			// the buffer, less the headers of 20, 24 and 12 bytes.
			wantHost := core.HostProperties{
				MaxMethods:       1,
				MaxSubpackets:    1024,
				MaxPacketSize:    tc.size - 20,
				MaxPackets:       1024,
				MaxComPacketSize: tc.size,
				MaxIndTokenSize:  tc.size - 20 - 24 - 12,
				MaxAggTokenSize:  core.InitialHostProperties.MaxAggTokenSize,
			}
			if !reflect.DeepEqual(cs.HostProperties, wantHost) {
				t.Errorf("HostProperties = %+v, want %+v", cs.HostProperties, wantHost)
			}
		})
	}
}

// controlSession opens a control session on the base ComID of a
// simulator that go-tcg-storage reaches in-process, and fails the test
// if it cannot.
func controlSession(t *testing.T) *core.ControlSession {
	t.Helper()
	c := openCore(t)
	cs, err := core.NewControlSession(c.DriveIntf, c.Level0Discovery,
		core.WithComID(core.ComID(c.PyriteV2.BaseComID)), core.WithReceiveTimeout(0, 0))
	if err != nil {
		t.Fatalf("core.NewControlSession: %v", err)
	}
	return cs
}

// TestGoTCGStorageSessions opens and closes sessions with go-tcg-storage's
// ControlSession.NewSession and Session.Close. A session to the Admin SP
// opens with a TSN outside the reserved range, and reads the MSID in it.
// A second session fails with NO_SESSIONS_AVAILABLE, as the TPer supports
// one at a time. Once the first is closed, the next opens with another
// TSN. A session to the Locking SP, which is Manufactured-Inactive, fails
// with INVALID_PARAMETER.
//
// Ref: Core Spec §3.3.7.1.1, §3.3.7.1.5; §5.2.3.1, §5.2.3.2; Pyrite SSC
// v2.01 §4.2.1.8; §5.2.2.1. TCG Storage Opal Family Test Cases v1.02,
// ETC-20, ETC-22.
func TestGoTCGStorageSessions(t *testing.T) {
	cs := controlSession(t)
	s, err := cs.NewSession(uid.AdminSP)
	if err != nil {
		t.Fatalf("NewSession(Admin SP): %v", err)
	}
	if s.TSN < 4096 {
		t.Errorf("TSN = %d, want at least 4096", s.TSN)
	}
	if msid, err := table.Admin_C_PIN_MSID_GetPIN(s); err != nil || string(msid) != "TCG-STORAGE-SIMULATOR-MSID" {
		t.Errorf("Admin_C_PIN_MSID_GetPIN = %q, %v; want the MSID of the default profile", msid, err)
	}
	if _, err := cs.NewSession(uid.AdminSP); !errors.Is(err, method.ErrMethodStatusNoSessionsAvailable) {
		t.Errorf("second NewSession(Admin SP) error = %v, want %v", err, method.ErrMethodStatusNoSessionsAvailable)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	next, err := cs.NewSession(uid.AdminSP)
	if err != nil {
		t.Fatalf("NewSession(Admin SP) after Close: %v", err)
	}
	if next.TSN == s.TSN {
		t.Errorf("TSN after Close = %d, want another than %d", next.TSN, s.TSN)
	}
	if err := next.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := controlSession(t).NewSession(uid.LockingSP); !errors.Is(err, method.ErrMethodStatusInvalidParameter) {
		t.Errorf("NewSession(Locking SP) error = %v, want %v", err, method.ErrMethodStatusInvalidParameter)
	}
}

// TestGoTCGStorageLeftSession leaves a session open, as go-tcg-storage's
// tools do when they fail, and opens a control session again, whose
// STACK_RESET aborts the session. A new session then opens.
//
// Ref: Core Spec §3.3.4.7.5 item 1.
func TestGoTCGStorageLeftSession(t *testing.T) {
	c := openCore(t)
	for i := range 2 {
		cs, err := core.NewControlSession(c.DriveIntf, c.Level0Discovery,
			core.WithComID(core.ComID(c.PyriteV2.BaseComID)), core.WithReceiveTimeout(0, 0))
		if err != nil {
			t.Fatalf("core.NewControlSession #%d: %v", i+1, err)
		}
		if _, err := cs.NewSession(uid.AdminSP); err != nil {
			t.Fatalf("NewSession(Admin SP) #%d: %v", i+1, err)
		}
	}
}

// TestGoTCGStorageSecurityProtocols checks the security protocols that
// go-tcg-storage finds: 0x00, 0x01 and 0x02, which every SSC requires.
//
// Ref: SPC-4 §7.7.1.3, Table 512; Pyrite SSC v2.01 §3.3.2.
func TestGoTCGStorageSecurityProtocols(t *testing.T) {
	got, err := drive.SecurityProtocols(openCore(t).DriveIntf)
	if err != nil {
		t.Fatalf("drive.SecurityProtocols: %v", err)
	}
	want := []drive.SecurityProtocol{
		drive.SecurityProtocolInformation, drive.SecurityProtocolTCGManagement, drive.SecurityProtocolTCGTPer,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("drive.SecurityProtocols = %v, want %v", got, want)
	}
}

// TestGoTCGStorageAdminSP reads the Admin SP and takes ownership of the
// drive with go-tcg-storage's table API, as gosedctl does: a session as
// Anybody reads the MSID, random bytes, TPerInfo and the life cycle of
// the Locking SP, authenticates SID with the MSID but not with another
// password, reads C_PIN_SID without its PIN, and sets SID's PIN. Then a
// session as SID opens with the new PIN but not with the MSID, and gives
// the PIN back, as `gosedctl reset-sid` does.
//
// Ref: Core Spec §5.2.3.1; §5.3.3; §5.6.4.1; Pyrite SSC v2.01 §4.2. TCG
// Storage Opal Family Test Cases v1.02, UCT-03, SPF-13. TCG Storage
// Application Note: Encrypting Drives Compliant with Opal SSC v1.00
// r1.00, §3.2.3.
func TestGoTCGStorageAdminSP(t *testing.T) {
	cs := controlSession(t)
	s, err := cs.NewSession(uid.AdminSP)
	if err != nil {
		t.Fatalf("NewSession(Admin SP): %v", err)
	}
	msid, err := table.Admin_C_PIN_MSID_GetPIN(s)
	if err != nil || string(msid) != "TCG-STORAGE-SIMULATOR-MSID" {
		t.Fatalf("Admin_C_PIN_MSID_GetPIN = %q, %v; want the MSID of the default profile", msid, err)
	}
	if b, err := table.ThisSP_Random(s, 8); err != nil || len(b) != 8 {
		t.Errorf("ThisSP_Random(8) = % x, %v; want 8 bytes", b, err)
	}
	info, err := table.Admin_TPerInfo(s)
	if err != nil {
		t.Fatalf("Admin_TPerInfo: %v", err)
	}
	row := info[uid.Admin_TPerInfoObj]
	wantGUDID := [12]byte{0x02, 0x23, 0x00, 0x08, 0x55, 0x25, 0x40, 0x00, 0x00, 0x00, 0x00, 0x01}
	if row.GUDID == nil || *row.GUDID != wantGUDID || row.ProtocolVersion == nil || *row.ProtocolVersion != 1 ||
		!reflect.DeepEqual(row.SSC, []string{"Pyrite"}) || row.ProgrammaticResetEnable == nil || *row.ProgrammaticResetEnable {
		t.Errorf("Admin_TPerInfo = %+v, want GUDID % x, ProtocolVersion 1, SSC Pyrite and ProgrammaticResetEnable false", row, wantGUDID)
	}
	if lcs, err := table.Admin_SP_GetLifeCycleState(s, uid.LockingSP); err != nil || lcs != table.ManufacturedInactive {
		t.Errorf("Admin_SP_GetLifeCycleState(Locking SP) = %v, %v; want %v", lcs, err, table.ManufacturedInactive)
	}
	if err := table.ThisSP_Authenticate(s, uid.AuthoritySID, []byte("wrong")); !errors.Is(err, table.ErrAuthenticationFailed) {
		t.Errorf("ThisSP_Authenticate(SID, wrong) = %v, want %v", err, table.ErrAuthenticationFailed)
	}
	if err := table.ThisSP_Authenticate(s, uid.AuthoritySID, msid); err != nil {
		t.Fatalf("ThisSP_Authenticate(SID, MSID): %v", err)
	}
	pin, err := table.CPINInfo(s)
	if err != nil {
		t.Fatalf("CPINInfo: %v", err)
	}
	if pin.UID != uid.Admin_C_PIN_SIDRow || pin.PIN != nil || pin.TryLimit == nil || *pin.TryLimit != 0 || pin.Tries == nil || *pin.Tries != 0 {
		t.Errorf("CPINInfo = %+v, want C_PIN_SID without its PIN, with TryLimit and Tries 0", pin)
	}
	owner := []byte("0123456789abcdef0123456789abcdef")
	if err := table.Admin_C_Pin_SID_SetPIN(s, owner); err != nil {
		t.Fatalf("Admin_C_Pin_SID_SetPIN: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := cs.NewSession(uid.AdminSP, core.WithAuthority(uid.AuthoritySID), core.WithPassword(msid)); !errors.Is(err, method.ErrMethodStatusNotAuthorized) {
		t.Errorf("NewSession as SID with the MSID error = %v, want %v", err, method.ErrMethodStatusNotAuthorized)
	}
	s, err = cs.NewSession(uid.AdminSP, core.WithAuthority(uid.AuthoritySID), core.WithPassword(owner))
	if err != nil {
		t.Fatalf("NewSession as SID with the new PIN: %v", err)
	}
	if err := table.Admin_C_Pin_SID_SetPIN(s, msid); err != nil {
		t.Errorf("Admin_C_Pin_SID_SetPIN(MSID): %v", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
