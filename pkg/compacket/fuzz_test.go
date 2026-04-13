package compacket_test

import (
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/compacket"
)

// FuzzUnmarshalComPacket ensures UnmarshalComPacket never panics.
func FuzzUnmarshalComPacket(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 20))
	f.Add(make([]byte, 40))
	f.Fuzz(func(t *testing.T, b []byte) {
		cp, n, err := compacket.UnmarshalComPacket(b)
		if err == nil {
			if n <= 0 || n > len(b) {
				t.Fatalf("n=%d len=%d", n, len(b))
			}
			_, _ = cp.Packets()
		}
	})
}

// FuzzUnmarshalPacket ensures UnmarshalPacket never panics.
func FuzzUnmarshalPacket(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 24))
	f.Add(make([]byte, 48))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, n, err := compacket.UnmarshalPacket(b)
		if err == nil {
			if n <= 0 || n > len(b) {
				t.Fatalf("n=%d len=%d", n, len(b))
			}
			_, _ = p.SubPackets()
		}
	})
}

// FuzzUnmarshalSubPacket ensures UnmarshalSubPacket never panics.
func FuzzUnmarshalSubPacket(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0x80, 0x01, 0, 0, 0, 4, 0, 0, 0, 0})
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _, _ = compacket.UnmarshalSubPacket(b)
	})
}
