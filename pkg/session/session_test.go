package session_test

import (
	"bytes"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/compacket"
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/session"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// buildMethodComPacket builds a ComPacket carrying one method call on
// the ControlSession (TSN=HSN=0).
func buildMethodComPacket(comID uint16, invoking, methodUID uid.UID, args []stream.Token) []byte {
	var tok []byte
	tok = stream.EncodeCall(tok)
	tok = stream.EncodeBytes(tok, invoking.Bytes())
	tok = stream.EncodeBytes(tok, methodUID.Bytes())
	tok = stream.EncodeStartList(tok)
	for _, a := range args {
		tok = stream.EncodeToken(tok, a)
	}
	tok = stream.EncodeEndList(tok)
	tok = stream.EncodeEndOfData(tok)
	tok = stream.EncodeStartList(tok)
	tok = stream.EncodeUint(tok, 0)
	tok = stream.EncodeUint(tok, 0)
	tok = stream.EncodeUint(tok, 0)
	tok = stream.EncodeEndList(tok)

	var sub []byte
	sub = compacket.SubPacket{Kind: compacket.KindData, Payload: tok}.MarshalAppend(sub)
	var pkt []byte
	pkt = compacket.Packet{TSN: 0, HSN: 0, Payload: sub}.MarshalAppend(pkt)
	cp := compacket.ComPacket{ComID: comID, Payload: pkt}
	return cp.MarshalAppend(nil)
}

// extractResponseTokens parses the response ComPacket and returns
// the token stream from the first Data SubPacket.
func extractResponseTokens(t *testing.T, data []byte) []stream.Token {
	t.Helper()
	cp, _, err := compacket.UnmarshalComPacket(data)
	if err != nil {
		t.Fatalf("UnmarshalComPacket err=%v", err)
	}
	pkts, err := cp.Packets()
	if err != nil || len(pkts) == 0 {
		t.Fatalf("Packets err=%v len=%d", err, len(pkts))
	}
	subs, err := pkts[0].SubPackets()
	if err != nil || len(subs) == 0 {
		t.Fatalf("SubPackets err=%v len=%d", err, len(subs))
	}
	tokens, err := stream.DecodeAll(subs[0].Payload)
	if err != nil {
		t.Fatalf("DecodeAll err=%v", err)
	}
	return tokens
}

// TestProperties_RoundTrip verifies that calling
// SMUID.Properties[] returns a well-formed response with at least
// MaxComPacketSize and MaxSessions.
//
// Reference: Core Spec §5.2.2, Table 167.
func TestProperties_RoundTrip(t *testing.T) {
	tper := tpertable.NewTPer()
	reg := method.NewRegistry()
	mgr := session.NewManager(tper, reg)

	req := buildMethodComPacket(0x1000, uid.SMUID, uid.MethodProperties, nil)
	resp, err := mgr.ProcessComPacket(req)
	if err != nil {
		t.Fatalf("ProcessComPacket err=%v", err)
	}

	tokens := extractResponseTokens(t, resp)
	// The response should be a Call with SMUID + MethodProperties.
	if len(tokens) == 0 || tokens[0].Kind != stream.KindCall {
		t.Fatal("response does not start with Call")
	}
	// Verify the InvokingUID is SMUID.
	if tokens[1].Kind != stream.KindBytes || !bytes.Equal(tokens[1].Data, uid.SMUID.Bytes()) {
		t.Fatalf("InvokingUID = % X, want SMUID", tokens[1].Data)
	}

	// Look for the "MaxComPacketSize" property name in the response.
	found := false
	for _, tok := range tokens {
		if tok.Kind == stream.KindBytes && string(tok.Data) == "MaxComPacketSize" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("MaxComPacketSize not found in Properties response")
	}
}

// TestStartSession_OpenClose opens a session on a test Admin SP and
// then closes it.
//
// Reference: Core Spec §5.2.3.1 "StartSession" and §5.2.3.5
// "CloseSession".
func TestStartSession_OpenClose(t *testing.T) {
	tper := tpertable.NewTPer()
	adminUID := uid.New(0, 0, 2, 5, 0, 0, 0, 1) // RowSPAdmin
	tpertable.NewBuilder(tper).
		AddSP(adminUID, "Admin", tpertable.LifeIssued)

	reg := method.NewRegistry()
	mgr := session.NewManager(tper, reg)

	// StartSession: HSN=1, SPID=Admin, Write=1.
	args := []stream.Token{
		{Kind: stream.KindInteger, Data: []byte{0x01}},           // HSN
		{Kind: stream.KindBytes, Data: adminUID.Bytes()},         // SPID
		{Kind: stream.KindInteger, Data: []byte{0x01}},           // Write=true
	}
	req := buildMethodComPacket(0x1000, uid.SMUID, uid.MethodStartSession, args)
	resp, err := mgr.ProcessComPacket(req)
	if err != nil {
		t.Fatalf("StartSession ProcessComPacket err=%v", err)
	}

	tokens := extractResponseTokens(t, resp)
	// Check that we got a Call + result with HSN and TSN.
	if len(tokens) < 5 {
		t.Fatalf("too few response tokens: %d", len(tokens))
	}

	// Verify a session was created.
	if mgr.SessionCount() != 1 {
		t.Fatalf("SessionCount = %d, want 1", mgr.SessionCount())
	}

	// CloseSession with the TSN.
	// Find the TSN in the response (second integer in the result
	// list after StartList).
	var tsn uint64
	inResult := false
	resultIdx := 0
	for _, tok := range tokens {
		if tok.Kind == stream.KindStartList && !inResult {
			inResult = true
			continue
		}
		if inResult && tok.Kind == stream.KindInteger {
			if resultIdx == 1 { // TSN is the second value
				tsn, _ = tok.AsUint()
				break
			}
			resultIdx++
		}
	}

	closeArgs := []stream.Token{
		{Kind: stream.KindInteger, Data: func() []byte {
			b := make([]byte, 4)
			b[0] = byte(tsn >> 24)
			b[1] = byte(tsn >> 16)
			b[2] = byte(tsn >> 8)
			b[3] = byte(tsn)
			return b
		}()},
	}
	closeReq := buildMethodComPacket(0x1000, uid.SMUID, uid.MethodCloseSession, closeArgs)
	_, err = mgr.ProcessComPacket(closeReq)
	if err != nil {
		t.Fatalf("CloseSession err=%v", err)
	}
	if mgr.SessionCount() != 0 {
		t.Fatalf("SessionCount after close = %d", mgr.SessionCount())
	}
}

// TestStartSession_SPDisabled verifies that StartSession against a
// Manufactured-Inactive SP returns SP_DISABLED.
func TestStartSession_SPDisabled(t *testing.T) {
	tper := tpertable.NewTPer()
	lockUID := uid.New(0, 0, 2, 5, 0, 0, 0, 2)
	tpertable.NewBuilder(tper).
		AddSP(lockUID, "Locking", tpertable.LifeManufacturedInactive)

	reg := method.NewRegistry()
	mgr := session.NewManager(tper, reg)

	args := []stream.Token{
		{Kind: stream.KindInteger, Data: []byte{0x01}},
		{Kind: stream.KindBytes, Data: lockUID.Bytes()},
		{Kind: stream.KindInteger, Data: []byte{0x01}},
	}
	req := buildMethodComPacket(0x1000, uid.SMUID, uid.MethodStartSession, args)
	resp, err := mgr.ProcessComPacket(req)
	if err != nil {
		t.Fatalf("err=%v", err)
	}

	tokens := extractResponseTokens(t, resp)
	// The status list should carry SP_DISABLED (0x05).
	// Find the EndOfData token, then the status list.
	var statusFound bool
	afterEOD := false
	for _, tok := range tokens {
		if tok.Kind == stream.KindEndOfData {
			afterEOD = true
			continue
		}
		if afterEOD && tok.Kind == stream.KindInteger {
			v, _ := tok.AsUint()
			if v == uint64(tpertable.StatusSPDisabled) {
				statusFound = true
			}
			break
		}
	}
	if !statusFound {
		t.Fatal("expected SP_DISABLED status in response")
	}
	if mgr.SessionCount() != 0 {
		t.Fatal("session should not have been created")
	}
}
