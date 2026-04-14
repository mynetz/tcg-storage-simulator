package comid_test

import (
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/comid"
)

func TestRanges(t *testing.T) {
	cases := []struct {
		c                         uint16
		reserved, vendor, dyn     bool
		name                      string
		reservedStr, vendorStr    string
		dynamicStr                string
		actualR, actualV, actualD bool
	}{
		{c: 0x0000, reserved: true},
		{c: 0x0001, reserved: true},
		{c: 0x0005, reserved: true},
		{c: 0x07FF, reserved: true},
		{c: 0x0800, vendor: true},
		{c: 0x0FFF, vendor: true},
		{c: 0x1000, dyn: true},
		{c: 0xFFFF, dyn: true},
	}
	for _, c := range cases {
		c.actualR = comid.IsReserved(c.c)
		c.actualV = comid.IsVendorUnique(c.c)
		c.actualD = comid.IsDynamic(c.c)
		if c.actualR != c.reserved || c.actualV != c.vendor || c.actualD != c.dyn {
			t.Errorf("0x%04X: R/V/D = %v/%v/%v, want %v/%v/%v",
				c.c, c.actualR, c.actualV, c.actualD, c.reserved, c.vendor, c.dyn)
		}
	}
}

func TestReservedNames(t *testing.T) {
	if comid.L0Discovery != 0x0001 {
		t.Fatalf("L0Discovery = %#x", comid.L0Discovery)
	}
	if comid.BlockSID != 0x0005 {
		t.Fatalf("BlockSID = %#x", comid.BlockSID)
	}
}
