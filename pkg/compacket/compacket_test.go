package compacket_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/compacket"
)

// TestComPacket_RoundTrip round-trips a ComPacket carrying two
// Packets, each carrying one Data SubPacket.
//
// Reference: Core Spec §3.2.3, Tables 17–20.
func TestComPacket_RoundTrip(t *testing.T) {
	payload1 := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE}       // 6 bytes → 2 pad
	payload2 := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77} // 7 bytes → 1 pad

	var sub1 []byte
	sub1 = compacket.SubPacket{Kind: compacket.KindData, Payload: payload1}.MarshalAppend(sub1)
	var sub2 []byte
	sub2 = compacket.SubPacket{Kind: compacket.KindData, Payload: payload2}.MarshalAppend(sub2)

	var pkt1 []byte
	pkt1 = compacket.Packet{TSN: 0x11223344, HSN: 0xAABBCCDD, SeqNumber: 1, Payload: sub1}.MarshalAppend(pkt1)
	var pkt2 []byte
	pkt2 = compacket.Packet{TSN: 0x11223344, HSN: 0xAABBCCDD, SeqNumber: 2, Payload: sub2}.MarshalAppend(pkt2)

	pkts := append([]byte{}, pkt1...)
	pkts = append(pkts, pkt2...)

	cp := compacket.ComPacket{
		ComID:          0x0800,
		ComIDExtension: 0x0000,
		Payload:        pkts,
	}
	enc := cp.MarshalAppend(nil)

	cp2, n, err := compacket.UnmarshalComPacket(enc)
	if err != nil {
		t.Fatalf("UnmarshalComPacket err=%v", err)
	}
	if n != len(enc) {
		t.Fatalf("consumed %d, want %d", n, len(enc))
	}
	if cp2.ComID != 0x0800 {
		t.Fatalf("ComID=%#x", cp2.ComID)
	}

	got, err := cp2.Packets()
	if err != nil {
		t.Fatalf("Packets err=%v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d packets, want 2", len(got))
	}

	for i, p := range got {
		if p.TSN != 0x11223344 || p.HSN != 0xAABBCCDD {
			t.Fatalf("packet %d TSN/HSN mismatch: %#x/%#x", i, p.TSN, p.HSN)
		}
		subs, err := p.SubPackets()
		if err != nil {
			t.Fatalf("packet %d SubPackets err=%v", i, err)
		}
		if len(subs) != 1 {
			t.Fatalf("packet %d got %d subpackets", i, len(subs))
		}
		if subs[0].Kind != compacket.KindData {
			t.Fatalf("packet %d kind=%s", i, subs[0].Kind)
		}
	}
	if !bytes.Equal(got[0].Payload, sub1) || !bytes.Equal(got[1].Payload, sub2) {
		t.Fatal("packet payload mismatch")
	}

	// Re-encode the whole chain and assert byte-exact round-trip.
	re := cp2.MarshalAppend(nil)
	if !bytes.Equal(re, enc) {
		t.Fatalf("round-trip differs:\n in=% X\nout=% X", enc, re)
	}
}

// TestDataSubPacket_Padding validates the 4-byte-alignment padding
// rule (Core Spec §3.2.3.4.1.2.2).
func TestDataSubPacket_Padding(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 4096} {
		payload := bytes.Repeat([]byte{0x5A}, n)
		enc := compacket.SubPacket{Kind: compacket.KindData, Payload: payload}.MarshalAppend(nil)
		wantTotal := compacket.SubPacketHeaderSize + n + (4-(n&3))&3
		if len(enc) != wantTotal {
			t.Fatalf("n=%d encoded %d bytes, want %d (header+payload+pad)", n, len(enc), wantTotal)
		}
		sp, consumed, err := compacket.UnmarshalSubPacket(enc)
		if err != nil {
			t.Fatalf("n=%d err=%v", n, err)
		}
		if consumed != wantTotal {
			t.Fatalf("n=%d consumed %d, want %d", n, consumed, wantTotal)
		}
		if !bytes.Equal(sp.Payload, payload) {
			t.Fatalf("n=%d payload mismatch", n)
		}
		// All pad bytes in the encoded stream MUST be zero
		// (§3.2.3.4.1.2.2).
		padStart := compacket.SubPacketHeaderSize + n
		for i := padStart; i < wantTotal; i++ {
			if enc[i] != 0 {
				t.Fatalf("n=%d pad byte %d = 0x%02X", n, i, enc[i])
			}
		}
	}
}

// TestCreditControlSubPacket round-trips a Credit Control SubPacket
// with a representative credit value.
//
// Reference: Core Spec §3.2.3.4.2, Table 21.
func TestCreditControlSubPacket(t *testing.T) {
	in := compacket.SubPacket{Kind: compacket.KindCreditControl, Credit: 0x01020304}
	enc := in.MarshalAppend(nil)
	if len(enc) != compacket.SubPacketHeaderSize+compacket.CreditSubPacketLength {
		t.Fatalf("encoded %d bytes, want 16", len(enc))
	}
	got, n, err := compacket.UnmarshalSubPacket(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("Unmarshal err=%v n=%d", err, n)
	}
	if got.Kind != compacket.KindCreditControl || got.Credit != 0x01020304 {
		t.Fatalf("got %+v", got)
	}
}

// TestEmptyComPacket round-trips a ComPacket with no packets.
//
// Reference: Core Spec §3.3.3.3, Table 31 ("No Response Available" is
// encoded as a ComPacket whose payload length is zero).
func TestEmptyComPacket(t *testing.T) {
	cp := compacket.ComPacket{ComID: 0x0800}
	enc := cp.MarshalAppend(nil)
	if len(enc) != compacket.ComPacketHeaderSize {
		t.Fatalf("empty ComPacket = %d bytes, want %d", len(enc), compacket.ComPacketHeaderSize)
	}
	back, n, err := compacket.UnmarshalComPacket(enc)
	if err != nil || n != len(enc) {
		t.Fatalf("Unmarshal err=%v n=%d", err, n)
	}
	pkts, err := back.Packets()
	if err != nil {
		t.Fatalf("Packets err=%v", err)
	}
	if len(pkts) != 0 {
		t.Fatalf("got %d packets, want 0", len(pkts))
	}
}

// TestUnmarshal_Truncated ensures each decoder rejects truncated
// inputs with a typed *HeaderError, not a panic.
func TestUnmarshal_Truncated(t *testing.T) {
	if _, _, err := compacket.UnmarshalComPacket(nil); err == nil {
		t.Fatal("nil ComPacket accepted")
	}
	if _, _, err := compacket.UnmarshalPacket([]byte{0, 0, 0}); err == nil {
		t.Fatal("truncated Packet accepted")
	}
	if _, _, err := compacket.UnmarshalSubPacket([]byte{0, 0, 0}); err == nil {
		t.Fatal("truncated SubPacket accepted")
	}
}

// TestUnmarshal_ErrorType checks that all framing errors are typed as
// *HeaderError so upstream layers can pattern-match.
func TestUnmarshal_ErrorType(t *testing.T) {
	_, _, err := compacket.UnmarshalComPacket(nil)
	var he *compacket.HeaderError
	if !errors.As(err, &he) || he.Layer != compacket.LayerComPacket {
		t.Fatalf("expected *HeaderError at ComPacket layer, got %v", err)
	}
}

// TestCreditControl_LengthMismatch asserts that a Credit Control
// SubPacket whose Length header is not 4 is rejected.
func TestCreditControl_LengthMismatch(t *testing.T) {
	bad := []byte{
		0, 0, 0, 0, 0, 0, // Reserved
		0x80, 0x01, // Kind = 0x8001
		0, 0, 0, 8, // Length = 8 (illegal)
		0, 0, 0, 0, 0, 0, 0, 0,
	}
	_, _, err := compacket.UnmarshalSubPacket(bad)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}
