package stream_test

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
)

// ---- Atom round-trip ---------------------------------------------------

func TestEncodeUint_Tiny(t *testing.T) {
	// Tiny atom unsigned values fit in 0..63 with header bit 7 = 0
	// and sign bit (bit 6) = 0 (Core Spec Tables 05–06).
	for v := uint64(0); v <= 63; v++ {
		got := stream.EncodeUint(nil, v)
		if len(got) != 1 {
			t.Fatalf("EncodeUint(%d) produced %d bytes, want 1", v, len(got))
		}
		if got[0] != byte(v) {
			t.Fatalf("EncodeUint(%d) = 0x%02X, want 0x%02X", v, got[0], byte(v))
		}
	}
}

func TestEncodeInt_Tiny(t *testing.T) {
	// Signed tiny atoms (Tables 05–06) cover -32..31 with header bit
	// 7 = 0 and sign bit (bit 6) = 1.
	cases := []struct {
		v    int64
		want byte
	}{
		{0, 0x40},
		{1, 0x41},
		{31, 0x5F},
		{-1, 0x7F},
		{-32, 0x60},
	}
	for _, c := range cases {
		got := stream.EncodeInt(nil, c.v)
		if len(got) != 1 || got[0] != c.want {
			t.Fatalf("EncodeInt(%d) = % X, want 0x%02X", c.v, got, c.want)
		}
	}
}

func TestEncodeBytes_ZeroLength(t *testing.T) {
	// Core Spec Table 09: zero-length byte atom is exactly 0xA0.
	got := stream.EncodeBytes(nil, nil)
	if !bytes.Equal(got, []byte{0xA0}) {
		t.Fatalf("EncodeBytes(nil) = % X, want A0", got)
	}
}

func TestDecode_TinyUnsigned(t *testing.T) {
	for v := byte(0); v <= 63; v++ {
		tok, n, err := stream.Decode([]byte{v})
		if err != nil {
			t.Fatalf("Decode(0x%02X) err=%v", v, err)
		}
		if n != 1 {
			t.Fatalf("Decode consumed %d bytes, want 1", n)
		}
		if tok.Kind != stream.KindInteger || tok.Signed {
			t.Fatalf("Decode(0x%02X) kind=%s signed=%v, want Integer unsigned", v, tok.Kind, tok.Signed)
		}
		u, err := tok.AsUint()
		if err != nil {
			t.Fatalf("AsUint err=%v", err)
		}
		if u != uint64(v) {
			t.Fatalf("AsUint = %d, want %d", u, v)
		}
	}
}

func TestDecode_TinySigned(t *testing.T) {
	cases := []struct {
		in   byte
		want int64
	}{
		{0x40, 0},
		{0x41, 1},
		{0x5F, 31},
		{0x60, -32},
		{0x7F, -1},
	}
	for _, c := range cases {
		tok, n, err := stream.Decode([]byte{c.in})
		if err != nil || n != 1 {
			t.Fatalf("Decode(0x%02X) err=%v n=%d", c.in, err, n)
		}
		v, err := tok.AsInt()
		if err != nil {
			t.Fatalf("AsInt err=%v", err)
		}
		if v != c.want {
			t.Fatalf("Decode(0x%02X).AsInt = %d, want %d", c.in, v, c.want)
		}
	}
}

func TestRoundTrip_Uint(t *testing.T) {
	values := []uint64{
		0, 1, 63, 64, 127, 128, 255, 256, 65535, 65536,
		1 << 16, 1 << 24, 1 << 32, 1 << 40, 1 << 48, 1 << 56,
		math.MaxUint32, math.MaxUint64 - 1, math.MaxUint64,
	}
	for _, v := range values {
		enc := stream.EncodeUint(nil, v)
		tok, n, err := stream.Decode(enc)
		if err != nil {
			t.Fatalf("v=%d decode err=%v (enc=% X)", v, err, enc)
		}
		if n != len(enc) {
			t.Fatalf("v=%d consumed %d, encoded len %d", v, n, len(enc))
		}
		got, err := tok.AsUint()
		if err != nil {
			t.Fatalf("v=%d AsUint err=%v", v, err)
		}
		if got != v {
			t.Fatalf("v=%d round-tripped to %d (enc=% X)", v, got, enc)
		}
	}
}

func TestRoundTrip_Int(t *testing.T) {
	values := []int64{
		0, 1, -1, 31, -32, 32, -33, 127, -128, 128, -129,
		32767, -32768, 32768, -32769,
		math.MinInt32, math.MaxInt32,
		math.MinInt64, math.MaxInt64,
	}
	for _, v := range values {
		enc := stream.EncodeInt(nil, v)
		tok, n, err := stream.Decode(enc)
		if err != nil {
			t.Fatalf("v=%d decode err=%v (enc=% X)", v, err, enc)
		}
		if n != len(enc) {
			t.Fatalf("v=%d consumed %d, encoded len %d", v, n, len(enc))
		}
		got, err := tok.AsInt()
		if err != nil {
			t.Fatalf("v=%d AsInt err=%v", v, err)
		}
		if got != v {
			t.Fatalf("v=%d round-tripped to %d (enc=% X)", v, got, enc)
		}
	}
}

func TestRoundTrip_Bytes(t *testing.T) {
	lengths := []int{0, 1, 15, 16, 2047, 2048, 65535, 65536}
	for _, n := range lengths {
		in := make([]byte, n)
		for i := range in {
			in[i] = byte(i)
		}
		enc := stream.EncodeBytes(nil, in)
		tok, consumed, err := stream.Decode(enc)
		if err != nil {
			t.Fatalf("len=%d decode err=%v", n, err)
		}
		if consumed != len(enc) {
			t.Fatalf("len=%d consumed=%d encLen=%d", n, consumed, len(enc))
		}
		if tok.Kind != stream.KindBytes || tok.Continued {
			t.Fatalf("len=%d kind=%s cont=%v", n, tok.Kind, tok.Continued)
		}
		if !bytes.Equal(tok.Data, in) {
			t.Fatalf("len=%d data mismatch", n)
		}
	}
}

// ---- Shortest-encoding invariants --------------------------------------

func TestEncodeUint_PrefersTiny(t *testing.T) {
	for v := uint64(0); v <= 63; v++ {
		enc := stream.EncodeUint(nil, v)
		if len(enc) != 1 {
			t.Fatalf("v=%d tiny expected, got %d bytes", v, len(enc))
		}
	}
	// 64 must spill out of tiny: short atom with 1 byte of value.
	enc := stream.EncodeUint(nil, 64)
	// 0x81 0x40 = short atom, B=0, S=0, len=1, data 0x40.
	if !bytes.Equal(enc, []byte{0x81, 0x40}) {
		t.Fatalf("EncodeUint(64) = % X, want 81 40", enc)
	}
}

func TestEncodeInt_PrefersTiny(t *testing.T) {
	for v := int64(-32); v <= 31; v++ {
		enc := stream.EncodeInt(nil, v)
		if len(enc) != 1 {
			t.Fatalf("v=%d tiny expected, got %d bytes", v, len(enc))
		}
	}
	// -33 spills: signed short atom with 1 byte of two's complement.
	enc := stream.EncodeInt(nil, -33)
	// 0x91 = short atom, B=0, S=1, len=1; data 0xDF.
	if !bytes.Equal(enc, []byte{0x91, 0xDF}) {
		t.Fatalf("EncodeInt(-33) = % X, want 91 DF", enc)
	}
}

// ---- Control and structural tokens -------------------------------------

func TestControlTokens(t *testing.T) {
	cases := []struct {
		kind  stream.TokenKind
		enc   byte
		build func([]byte) []byte
	}{
		{stream.KindStartList, 0xF0, stream.EncodeStartList},
		{stream.KindEndList, 0xF1, stream.EncodeEndList},
		{stream.KindStartName, 0xF2, stream.EncodeStartName},
		{stream.KindEndName, 0xF3, stream.EncodeEndName},
		{stream.KindCall, 0xF8, stream.EncodeCall},
		{stream.KindEndOfData, 0xF9, stream.EncodeEndOfData},
		{stream.KindEndOfSession, 0xFA, stream.EncodeEndOfSession},
		{stream.KindStartTransaction, 0xFB, stream.EncodeStartTransaction},
		{stream.KindEndTransaction, 0xFC, stream.EncodeEndTransaction},
		{stream.KindEmpty, 0xFF, stream.EncodeEmpty},
	}
	for _, c := range cases {
		enc := c.build(nil)
		if len(enc) != 1 || enc[0] != c.enc {
			t.Fatalf("%s encode = % X, want %02X", c.kind, enc, c.enc)
		}
		tok, n, err := stream.Decode([]byte{c.enc})
		if err != nil || n != 1 || tok.Kind != c.kind {
			t.Fatalf("Decode %02X: err=%v n=%d kind=%s", c.enc, err, n, tok.Kind)
		}
	}
}

// ---- DecodeAll + EncodeToken round-trip --------------------------------

func TestDecodeAll_MethodCallShape(t *testing.T) {
	// Simulated "SMUID.Properties[]" call per Core Spec §3.2.4.1:
	//   Call (0xF8)
	//   Bytes "SMUID"           (8-byte UID)
	//   Bytes "MethodID_Props"  (8-byte method UID)
	//   StartList (0xF0)
	//   EndList (0xF1)
	//   EndOfData (0xF9)
	//   StartList - StatusList - EndList
	//   Three uinteger_0 values
	var buf []byte
	buf = stream.EncodeCall(buf)
	buf = stream.EncodeBytes(buf, []byte{0, 0, 0, 0, 0, 0, 0, 0xFF})      // SMUID
	buf = stream.EncodeBytes(buf, []byte{0, 0, 0, 0, 0, 0, 0x00, 0x00}) // MethodID (placeholder)
	buf = stream.EncodeStartList(buf)
	buf = stream.EncodeEndList(buf)
	buf = stream.EncodeEndOfData(buf)
	buf = stream.EncodeStartList(buf)
	buf = stream.EncodeUint(buf, 0) // status SUCCESS
	buf = stream.EncodeUint(buf, 0)
	buf = stream.EncodeUint(buf, 0)
	buf = stream.EncodeEndList(buf)

	toks, err := stream.DecodeAll(buf)
	if err != nil {
		t.Fatalf("DecodeAll err=%v", err)
	}

	wantKinds := []stream.TokenKind{
		stream.KindCall,
		stream.KindBytes, stream.KindBytes,
		stream.KindStartList, stream.KindEndList,
		stream.KindEndOfData,
		stream.KindStartList,
		stream.KindInteger, stream.KindInteger, stream.KindInteger,
		stream.KindEndList,
	}
	if len(toks) != len(wantKinds) {
		t.Fatalf("got %d tokens, want %d", len(toks), len(wantKinds))
	}
	for i, k := range wantKinds {
		if toks[i].Kind != k {
			t.Fatalf("token %d kind=%s, want %s", i, toks[i].Kind, k)
		}
	}

	// Re-encode via EncodeToken and assert byte-exact round-trip (all
	// tokens above are canonical-shortest).
	var re []byte
	for _, tok := range toks {
		re = stream.EncodeToken(re, tok)
	}
	if !bytes.Equal(re, buf) {
		t.Fatalf("re-encode differs:\n in=% X\nout=% X", buf, re)
	}
}

// ---- Invalid inputs ----------------------------------------------------

func TestDecode_Reserved(t *testing.T) {
	bad := []byte{0xE4, 0xEF, 0xF4, 0xF7, 0xFD, 0xFE}
	for _, b := range bad {
		_, _, err := stream.Decode([]byte{b})
		var de *stream.DecodeError
		if !errors.As(err, &de) || de.Kind != stream.ErrReservedToken {
			t.Fatalf("Decode(0x%02X) err=%v, want ErrReservedToken", b, err)
		}
	}
}

func TestDecode_Truncated(t *testing.T) {
	// Short atom declaring length 3 but only 1 byte of payload
	// available.
	bad := []byte{0x83, 0x01}
	_, _, err := stream.Decode(bad)
	var de *stream.DecodeError
	if !errors.As(err, &de) || de.Kind != stream.ErrTruncated {
		t.Fatalf("Decode truncated err=%v", err)
	}
}

func TestDecode_ZeroLengthIntegerAtom(t *testing.T) {
	// Short atom, B=0, S=0, len=0. Per Core Spec Table 09 only
	// non-continued byte atoms may carry length 0.
	bad := []byte{0x80}
	_, _, err := stream.Decode(bad)
	var de *stream.DecodeError
	if !errors.As(err, &de) || de.Kind != stream.ErrZeroLengthIntegerAtom {
		t.Fatalf("Decode zero-length integer err=%v", err)
	}
}

func TestDecode_ZeroLengthMedium(t *testing.T) {
	// Medium atom with length field = 0 is forbidden (Table 11).
	bad := []byte{0xC0, 0x00}
	_, _, err := stream.Decode(bad)
	var de *stream.DecodeError
	if !errors.As(err, &de) || de.Kind != stream.ErrZeroLengthMediumOrLong {
		t.Fatalf("Decode zero-length medium err=%v", err)
	}
}

func TestDecode_LongReservedBit(t *testing.T) {
	// Reserved bit (bit 2 of the first long-atom byte) must be 0
	// (Core Spec §3.2.2.3.1.4, Table 13).
	bad := []byte{0xE4, 0x00, 0x00, 0x01, 0x00}
	_, _, err := stream.Decode(bad)
	var de *stream.DecodeError
	if !errors.As(err, &de) || de.Kind != stream.ErrReservedToken {
		t.Fatalf("Decode long-reserved err=%v", err)
	}
}

// ---- Canonical spec-cited vectors --------------------------------------

func TestCanonicalVectors(t *testing.T) {
	// Each case reproduces an encoding example taken directly from the
	// Core Spec. The Hex comment names the Table that justifies it.
	cases := []struct {
		name string
		tok  stream.Token
		enc  []byte
	}{
		{
			// Core Spec §3.2.2.3.1.1 Tables 05–06: unsigned tiny atom
			// with value 0 is 0x00.
			name: "tiny_uint_0",
			tok:  stream.Token{Kind: stream.KindInteger, Data: []byte{0x00}},
			enc:  []byte{0x00},
		},
		{
			// Tables 05–06: unsigned tiny atom with value 63 is 0x3F.
			name: "tiny_uint_63",
			tok:  stream.Token{Kind: stream.KindInteger, Data: []byte{0x3F}},
			enc:  []byte{0x3F},
		},
		{
			// Tables 05–06: signed tiny atom with value -1 is 0x7F.
			name: "tiny_sint_neg1",
			tok:  stream.Token{Kind: stream.KindInteger, Signed: true, Data: []byte{0xFF}},
			enc:  []byte{0x7F},
		},
		{
			// §3.2.2.3.1.2 Table 09: zero-length byte atom is 0xA0.
			name: "bytes_empty",
			tok:  stream.Token{Kind: stream.KindBytes, Data: []byte{}},
			enc:  []byte{0xA0},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := stream.EncodeToken(nil, c.tok)
			if !bytes.Equal(got, c.enc) {
				t.Fatalf("encode = % X, want % X", got, c.enc)
			}
			back, _, err := stream.Decode(c.enc)
			if err != nil {
				t.Fatalf("decode err=%v", err)
			}
			if !reflect.DeepEqual(back, c.tok) {
				t.Fatalf("decode mismatch\n got %+v\nwant %+v", back, c.tok)
			}
		})
	}
}

// ---- Example to exercise fmt formatters --------------------------------

func ExampleToken() {
	tok, _, _ := stream.Decode([]byte{0x01})
	fmt.Println(tok.Kind)
	// Output: Integer
}
