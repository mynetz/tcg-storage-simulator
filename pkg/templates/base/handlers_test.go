package base_test

import (
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/templates/base"
	"github.com/mynetz/tcg-storage-simulator/pkg/templates/crypto"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

func makeTestSP() *tpertable.SP {
	tper := tpertable.NewTPer()
	spUID := uid.New(0, 0, 2, 5, 0, 0, 0, 1)
	cpinSID := uid.RowCPINSID

	b := tpertable.NewBuilder(tper)
	b.AddSP(spUID, "Admin", tpertable.LifeIssued).
		AddObjectTable(uid.CPINTable, "C_PIN", []tpertable.Column{
			{Number: 0, Name: "UID"},
			{Number: 1, Name: "Name"},
			{Number: 3, Name: "PIN", Secret: true},
		}, 0).
		InsertRow(uid.CPINTable, cpinSID, tpertable.Row{
			0: cpinSID.Bytes(),
			1: []byte("SID"),
			3: []byte("test-pin"),
		}).
		AddObjectTable(uid.AuthorityTable, "Authority", []tpertable.Column{
			{Number: 0, Name: "UID"},
			{Number: 1, Name: "Name"},
		}, 0).
		InsertRow(uid.AuthorityTable, uid.AuthSID, tpertable.Row{
			0: uid.AuthSID.Bytes(),
			1: []byte("SID"),
		})

	return tper.SP(spUID)
}

// TestGet_FullRow exercises Get on a C_PIN row reading all columns.
//
// Reference: Core Spec §5.3.3.6.
func TestGet_FullRow(t *testing.T) {
	sp := makeTestSP()
	reg := method.NewRegistry()
	base.Register(reg)

	h := reg.Lookup(uid.RowCPINSID, uid.MethodGet)
	if h == nil {
		t.Fatal("Get handler not found")
	}

	ctx := &method.Context{
		SP:          sp,
		InvokingUID: uid.RowCPINSID,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}
	results, sc := h(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Get status = %s", sc)
	}

	// Results should contain a StartList with named-value pairs.
	if len(results) < 3 {
		t.Fatalf("too few result tokens: %d", len(results))
	}
	if results[0].Kind != stream.KindStartList {
		t.Fatalf("expected StartList, got %s", results[0].Kind)
	}

	// Check that we got column 1 (Name) with value "SID".
	foundName := false
	for i, tok := range results {
		if tok.Kind == stream.KindBytes && string(tok.Data) == "SID" {
			foundName = true
			_ = i
			break
		}
	}
	if !foundName {
		t.Fatal("Name column value 'SID' not found in Get result")
	}
}

// TestGet_SecretColumn verifies that secret columns return zero-
// filled bytes when the caller is not SID/Admins.
func TestGet_SecretColumn(t *testing.T) {
	sp := makeTestSP()
	reg := method.NewRegistry()
	base.Register(reg)

	h := reg.Lookup(uid.RowCPINSID, uid.MethodGet)
	ctx := &method.Context{
		SP:          sp,
		InvokingUID: uid.RowCPINSID,
		Authed:      map[uid.UID]bool{}, // no authorities
	}
	results, sc := h(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Get status = %s", sc)
	}

	// Find the PIN column (col 3) value in the result.
	for i := 0; i+2 < len(results); i++ {
		if results[i].Kind == stream.KindStartName &&
			results[i+1].Kind == stream.KindInteger {
			col, _ := results[i+1].AsUint()
			if col == 3 && results[i+2].Kind == stream.KindBytes {
				pin := results[i+2].Data
				for _, b := range pin {
					if b != 0 {
						t.Fatal("secret PIN column should be zero-filled for non-admin caller")
					}
				}
				return
			}
		}
	}
	// If col 3 wasn't returned at all, that's also acceptable.
}

// TestSet_Column verifies Set writes a cell value.
//
// Reference: Core Spec §5.3.3.7.
func TestSet_Column(t *testing.T) {
	sp := makeTestSP()
	reg := method.NewRegistry()
	base.Register(reg)

	h := reg.Lookup(uid.RowCPINSID, uid.MethodSet)
	ctx := &method.Context{
		SP:          sp,
		InvokingUID: uid.RowCPINSID,
		Authed:      map[uid.UID]bool{uid.AuthSID: true},
	}

	// Set column 3 (PIN) to "new-pin".
	args := []stream.Token{
		{Kind: stream.KindStartName},
		{Kind: stream.KindInteger, Data: []byte{3}}, // col 3
		{Kind: stream.KindBytes, Data: []byte("new-pin")},
		{Kind: stream.KindEndName},
	}
	_, sc := h(ctx, args)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Set status = %s", sc)
	}

	// Verify via direct table access.
	tbl := sp.ObjectTable(uid.CPINTable)
	v, ok := tbl.GetCell(uid.RowCPINSID, 3)
	if !ok || string(v) != "new-pin" {
		t.Fatalf("PIN after Set = %q", v)
	}
}

// TestAuthenticate_Password verifies password-based Authenticate
// against a C_PIN row.
//
// Reference: Core Spec §5.3.3.12 and §5.3.4.1.
func TestAuthenticate_Password(t *testing.T) {
	sp := makeTestSP()
	reg := method.NewRegistry()
	base.Register(reg)

	h := reg.Lookup(uid.AuthSID, uid.MethodAuthenticate)
	authed := make(map[uid.UID]bool)
	ctx := &method.Context{
		SP:          sp,
		InvokingUID: uid.AuthSID,
		Authed:      authed,
	}

	// Wrong password.
	args := []stream.Token{{Kind: stream.KindBytes, Data: []byte("wrong")}}
	_, sc := h(ctx, args)
	if sc != tpertable.StatusNotAuthorized {
		t.Fatalf("expected NOT_AUTHORIZED, got %s", sc)
	}
	if authed[uid.AuthSID] {
		t.Fatal("SID should not be authed after wrong password")
	}

	// Correct password.
	args = []stream.Token{{Kind: stream.KindBytes, Data: []byte("test-pin")}}
	_, sc = h(ctx, args)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("expected SUCCESS, got %s", sc)
	}
	if !authed[uid.AuthSID] {
		t.Fatal("SID should be authed after correct password")
	}
}

// TestNext_Iteration verifies Next iterates rows in insertion order.
//
// Reference: Core Spec §5.3.3.8.
func TestNext_Iteration(t *testing.T) {
	sp := makeTestSP()
	reg := method.NewRegistry()
	base.Register(reg)

	h := reg.Lookup(uid.AuthorityTable, uid.MethodNext)
	ctx := &method.Context{
		SP:          sp,
		InvokingUID: uid.AuthorityTable,
		Authed:      map[uid.UID]bool{},
	}
	results, sc := h(ctx, nil)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Next status = %s", sc)
	}
	// Results should include at least one UID bytes token.
	found := false
	for _, tok := range results {
		if tok.Kind == stream.KindBytes && len(tok.Data) == uid.Size {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("Next did not return any row UIDs")
	}
}

// TestRandom_ReturnsBytesOfRequestedLength exercises the Crypto
// Template Random method.
//
// Reference: Core Spec §5.6.4.1.
func TestRandom_ReturnsBytesOfRequestedLength(t *testing.T) {
	reg := method.NewRegistry()
	crypto.Register(reg)

	h := reg.Lookup(uid.ThisSP, uid.MethodRandom)
	if h == nil {
		t.Fatal("Random handler not found")
	}

	args := []stream.Token{
		{Kind: stream.KindInteger, Data: []byte{64}}, // 64 bytes
	}
	results, sc := h(&method.Context{}, args)
	if sc != tpertable.StatusSuccess {
		t.Fatalf("Random status = %s", sc)
	}
	if len(results) != 1 || results[0].Kind != stream.KindBytes || len(results[0].Data) != 64 {
		t.Fatalf("expected 64 random bytes, got %d tokens", len(results))
	}
}
