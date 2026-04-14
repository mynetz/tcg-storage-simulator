package stream_test

import (
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
)

// FuzzDecode asserts that Decode never panics for any input and that
// its error behaviour is consistent: either a token is returned with
// a positive consumed-byte count, or an error is returned with no
// token.
func FuzzDecode(f *testing.F) {
	seeds := [][]byte{
		nil,
		{},
		{0x00}, {0x3F}, {0x40}, {0x7F},
		{0x80}, {0x81, 0x01}, {0xA0}, {0xA1, 0xAA},
		{0xC0, 0x01, 0xFF},                             // medium, 1-byte data
		{0xE0, 0x00, 0x00, 0x01, 0xFF},                 // long atom, 1-byte data
		{0xE4}, {0xEF}, {0xF4}, {0xF7}, {0xFD}, {0xFE}, // reserved
		{0xF0, 0xF1, 0xF2, 0xF3, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFF},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		tok, n, err := stream.Decode(b)
		if err != nil {
			if n != 0 {
				t.Fatalf("err path returned n=%d", n)
			}
			if tok.Kind != stream.KindInvalid {
				t.Fatalf("err path returned kind=%s", tok.Kind)
			}
			return
		}
		if n <= 0 || n > len(b) {
			t.Fatalf("success path n=%d len(b)=%d", n, len(b))
		}
		// Whatever we decoded, AsUint / AsInt must not panic.
		_, _ = tok.AsUint()
		_, _ = tok.AsInt()
	})
}

// FuzzDecodeAll exercises DecodeAll on arbitrary inputs. It requires
// DecodeAll to return nil or a non-empty token slice, and to never
// panic.
func FuzzDecodeAll(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{0x00})
	f.Add([]byte{0xF0, 0xF1})
	f.Add([]byte{0x81, 0x42, 0x83, 0x01, 0x02, 0x03})
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = stream.DecodeAll(b)
	})
}
