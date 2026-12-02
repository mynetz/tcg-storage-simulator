package tper

import (
	"bytes"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/comid"
)

// FuzzCommands sends an arbitrary IF-SEND and IF-RECV to the core. The
// core must not panic and must keep its response within the allocation
// length. Afterwards it must still answer Level 0 Discovery, and
// GET_COMID_RESPONSE on the base ComID must return a response that
// decodes.
func FuzzCommands(f *testing.F) {
	f.Add(uint8(0x01), uint16(0x0001), []byte{}, uint32(2048))
	f.Add(uint8(0x01), uint16(0x1000), []byte{0x00, 0x00, 0x10, 0x00}, uint32(0))
	f.Add(uint8(0x02), uint16(0x0000), []byte{0x01, 0x02, 0x03, 0x04}, uint32(512))
	f.Add(uint8(0x02), uint16(0x1000), request(0x1000, 0x0000, 1)[:8], uint32(512))
	f.Add(uint8(0x02), uint16(0x1000), request(0x1000, 0x0000, 2)[:8], uint32(12))
	f.Fuzz(func(t *testing.T, proto uint8, comID uint16, data []byte, allocLen uint32) {
		tp := newTPer(t)
		_ = tp.IFSend(proto, comID, data)
		resp, err := tp.IFRecv(proto, comID, allocLen)
		if err == nil && uint64(len(resp)) > uint64(allocLen) {
			t.Errorf("IFRecv returned %d bytes for an allocation of %d", len(resp), allocLen)
		}

		got, err := tp.IFRecv(ProtocolTCG, comIDLevel0Discovery, 2048)
		if err != nil || !bytes.Equal(got, level0Pyrite) {
			t.Errorf("Level 0 Discovery after the command: % x, %v", got, err)
		}
		got, err = tp.IFRecv(ProtocolTPer, tp.profile.BaseComID, 512)
		if err != nil {
			t.Fatalf("GET_COMID_RESPONSE after the command: %v", err)
		}
		var r comid.Response
		if err := r.UnmarshalBinary(got); err != nil {
			t.Errorf("GET_COMID_RESPONSE after the command: % x: %v", got, err)
		}
	})
}
