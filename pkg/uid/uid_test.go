package uid_test

import (
	"bytes"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

func TestUID_StringAndParse(t *testing.T) {
	u := uid.New(0x00, 0x01, 0x02, 0x03, 0xA0, 0xB0, 0xC0, 0xFF)
	if got, want := u.String(), "00-01-02-03-A0-B0-C0-FF"; got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}
	for _, in := range []string{
		"00-01-02-03-A0-B0-C0-FF",
		"00:01:02:03:a0:b0:c0:ff",
		"000102 03a0b0 c0ff",
	} {
		got, err := uid.FromHex(in)
		if err != nil {
			t.Fatalf("FromHex(%q) err=%v", in, err)
		}
		if got != u {
			t.Fatalf("FromHex(%q) = %s, want %s", in, got, u)
		}
	}
}

func TestUID_FromBytes(t *testing.T) {
	_, ok := uid.FromBytes(make([]byte, 7))
	if ok {
		t.Fatal("FromBytes accepted 7 bytes")
	}
	_, ok = uid.FromBytes(make([]byte, 9))
	if ok {
		t.Fatal("FromBytes accepted 9 bytes")
	}
	u, ok := uid.FromBytes(bytes.Repeat([]byte{0xAA}, uid.Size))
	if !ok {
		t.Fatal("FromBytes rejected 8 bytes")
	}
	if !bytes.Equal(u.Bytes(), bytes.Repeat([]byte{0xAA}, uid.Size)) {
		t.Fatalf("bytes mismatch: %X", u.Bytes())
	}
}

func TestUID_Null(t *testing.T) {
	if !(uid.UID{}).IsNull() {
		t.Fatal("zero value not null")
	}
	if !uid.Null.IsNull() {
		t.Fatal("Null not null")
	}
	if uid.SMUID.IsNull() {
		t.Fatal("SMUID reported null")
	}
}

// TestCatalog_Unique guards against copy/paste mistakes in the
// hand-written catalogue. Every named UID must be unique.
func TestCatalog_Unique(t *testing.T) {
	// Every UID exported from the catalogue that should be distinct.
	all := map[string]uid.UID{
		"Null":   uid.Null,
		"ThisSP": uid.ThisSP,
		"SMUID":  uid.SMUID,

		// Base Template tables.
		"TableTable":         uid.TableTable,
		"SPInfoTable":        uid.SPInfoTable,
		"SPTemplatesTable":   uid.SPTemplatesTable,
		"ColumnTable":        uid.ColumnTable,
		"TypeTable":          uid.TypeTable,
		"MethodIDTable":      uid.MethodIDTable,
		"AccessControlTable": uid.AccessControlTable,
		"ACETable":           uid.ACETable,
		"AuthorityTable":     uid.AuthorityTable,
		"CertificatesTable":  uid.CertificatesTable,
		"CPINTable":          uid.CPINTable,
		"SecretProtectTable": uid.SecretProtectTable,

		// Admin Template tables.
		"TPerInfoTable":    uid.TPerInfoTable,
		"CryptoSuiteTable": uid.CryptoSuiteTable,
		"TemplateTable":    uid.TemplateTable,
		"SPTable":          uid.SPTable,

		// Locking / Clock / Log tables.
		"ClockTimeTable":   uid.ClockTimeTable,
		"LogTable":         uid.LogTable,
		"LogListTable":     uid.LogListTable,
		"LockingInfoTable": uid.LockingInfoTable,
		"LockingTable":     uid.LockingTable,
		"MBRControlTable":  uid.MBRControlTable,
		"MBRTable":         uid.MBRTable,

		// Session Manager methods.
		"MethodProperties":          uid.MethodProperties,
		"MethodStartSession":        uid.MethodStartSession,
		"MethodSyncSession":         uid.MethodSyncSession,
		"MethodStartTrustedSession": uid.MethodStartTrustedSession,
		"MethodSyncTrustedSession":  uid.MethodSyncTrustedSession,
		"MethodCloseSession":        uid.MethodCloseSession,

		// MethodID UIDs.
		"MethodDeleteSP":     uid.MethodDeleteSP,
		"MethodCreateTable":  uid.MethodCreateTable,
		"MethodDelete":       uid.MethodDelete,
		"MethodCreateRow":    uid.MethodCreateRow,
		"MethodDeleteRow":    uid.MethodDeleteRow,
		"MethodNext":         uid.MethodNext,
		"MethodGetFreeSpace": uid.MethodGetFreeSpace,
		"MethodGetFreeRows":  uid.MethodGetFreeRows,
		"MethodDeleteMethod": uid.MethodDeleteMethod,
		"MethodGetACL":       uid.MethodGetACL,
		"MethodAddACE":       uid.MethodAddACE,
		"MethodRemoveACE":    uid.MethodRemoveACE,
		"MethodGenKey":       uid.MethodGenKey,
		"MethodGetPackage":   uid.MethodGetPackage,
		"MethodSetPackage":   uid.MethodSetPackage,
		"MethodGet":          uid.MethodGet,
		"MethodSet":          uid.MethodSet,
		"MethodAuthenticate": uid.MethodAuthenticate,
		"MethodIssueSP":      uid.MethodIssueSP,
		"MethodRandom":       uid.MethodRandom,
		"MethodSalt":         uid.MethodSalt,

		// Authorities.
		"AuthAnybody":   uid.AuthAnybody,
		"AuthAdmins":    uid.AuthAdmins,
		"AuthMakers":    uid.AuthMakers,
		"AuthMakerSymK": uid.AuthMakerSymK,
		"AuthMakerPuK":  uid.AuthMakerPuK,
		"AuthSID":       uid.AuthSID,
		"AuthTPerSign":  uid.AuthTPerSign,
		"AuthTPerExch":  uid.AuthTPerExch,
		"AuthAdminExch": uid.AuthAdminExch,
		"AuthIssuers":   uid.AuthIssuers,
		"AuthEditors":   uid.AuthEditors,
		"AuthDeleters":  uid.AuthDeleters,
		"AuthServers":   uid.AuthServers,
		"AuthReserve0":  uid.AuthReserve0,
		"AuthReserve1":  uid.AuthReserve1,
		"AuthReserve2":  uid.AuthReserve2,
		"AuthReserve3":  uid.AuthReserve3,

		// Single-row table rows and default rows.
		"RowSPInfo":             uid.RowSPInfo,
		"RowTPerInfo":           uid.RowTPerInfo,
		"RowLockingInfo":        uid.RowLockingInfo,
		"RowMBRControl":         uid.RowMBRControl,
		"RowCPINSID":            uid.RowCPINSID,
		"RowSPAdmin":            uid.RowSPAdmin,
		"RowClockTimeClock":     uid.RowClockTimeClock,
		"RowLogListLog":         uid.RowLogListLog,
		"RowLockingGlobalRange": uid.RowLockingGlobalRange,

		// Template UIDs.
		"TemplateBase":      uid.TemplateBase,
		"TemplateAdmin":     uid.TemplateAdmin,
		"TemplateClock":     uid.TemplateClock,
		"TemplateCrypto":    uid.TemplateCrypto,
		"TemplateLog":       uid.TemplateLog,
		"TemplateLocking":   uid.TemplateLocking,
		"SPTemplateBase":    uid.SPTemplateBase,
		"SPTemplateAdmin":   uid.SPTemplateAdmin,
		"SPTemplateClock":   uid.SPTemplateClock,
		"SPTemplateCrypto":  uid.SPTemplateCrypto,
		"SPTemplateLog":     uid.SPTemplateLog,
		"SPTemplateLocking": uid.SPTemplateLocking,
	}
	seen := make(map[uid.UID]string, len(all))
	for name, u := range all {
		if other, ok := seen[u]; ok {
			t.Errorf("duplicate UID %s: %s vs %s", u, name, other)
		}
		seen[u] = name
	}
}

// TestCatalog_SpecAnchors verifies a sample of catalogue entries
// against byte literals copied from Core Spec Tables 239–247. If these
// drift, something in catalog.go was edited incorrectly.
func TestCatalog_SpecAnchors(t *testing.T) {
	cases := []struct {
		name string
		got  uid.UID
		want []byte
	}{
		{"Null", uid.Null, []byte{0, 0, 0, 0, 0, 0, 0, 0}},
		{"ThisSP", uid.ThisSP, []byte{0, 0, 0, 0, 0, 0, 0, 1}},
		{"SMUID", uid.SMUID, []byte{0, 0, 0, 0, 0, 0, 0, 0xFF}},
		{"TableTable", uid.TableTable, []byte{0, 0, 0, 1, 0, 0, 0, 0}},
		{"SPTable", uid.SPTable, []byte{0, 0, 2, 5, 0, 0, 0, 0}},
		{"MethodProperties", uid.MethodProperties, []byte{0, 0, 0, 0, 0, 0, 0xFF, 1}},
		{"MethodGet", uid.MethodGet, []byte{0, 0, 0, 6, 0, 0, 0, 0x16}},
		{"MethodSet", uid.MethodSet, []byte{0, 0, 0, 6, 0, 0, 0, 0x17}},
		{"MethodRandom", uid.MethodRandom, []byte{0, 0, 0, 6, 0, 0, 6, 1}},
		{"AuthSID", uid.AuthSID, []byte{0, 0, 0, 9, 0, 0, 0, 6}},
		{"RowCPINSID", uid.RowCPINSID, []byte{0, 0, 0, 0x0B, 0, 0, 0, 1}},
		{"RowLockingGlobalRange", uid.RowLockingGlobalRange, []byte{0, 0, 8, 2, 0, 0, 0, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !bytes.Equal(c.got.Bytes(), c.want) {
				t.Fatalf("%s = %X, want %X", c.name, c.got.Bytes(), c.want)
			}
		})
	}
}
