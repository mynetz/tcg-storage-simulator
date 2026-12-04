package tper

import (
	"errors"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// TestProfileValidate checks profiles against the rules of Pyrite SSC
// 2.01.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §3.1.1.5.2; §3.3.3, Table 12;
// §4.1.1.1, Table 15.
func TestProfileValidate(t *testing.T) {
	// with returns the default profile changed by edit.
	with := func(edit func(*Profile)) Profile {
		p := Pyrite()
		edit(&p)
		return p
	}
	tests := []struct {
		name  string
		p     Profile
		valid bool
	}{
		{name: "default", p: Pyrite(), valid: true},
		{
			// A base ComID in the TCG-reserved range, as a Sabrent
			// Rocket 4.0 reports it.
			name:  "base ComID 0x07FE",
			p:     with(func(p *Profile) { p.BaseComID = 0x07FE }),
			valid: true,
		},
		{
			name: "block erase and unmap",
			p: with(func(p *Profile) {
				p.DataRemovalMechanisms = feature.DataRemovalBlockErase | feature.DataRemovalUnmap
			}),
			valid: true,
		},
		{name: "no ComIDs", p: with(func(p *Profile) { p.NumComIDs = 0 })},
		{name: "base ComID 0x0006", p: with(func(p *Profile) { p.BaseComID = 0x0006 }), valid: true},
		{name: "base ComID 0x0000", p: with(func(p *Profile) { p.BaseComID = 0x0000 })},
		{name: "base ComID 0x0001", p: with(func(p *Profile) { p.BaseComID = 0x0001 })},
		{name: "base ComID 0x0004", p: with(func(p *Profile) { p.BaseComID = 0x0004 })},
		{name: "base ComID 0x0005", p: with(func(p *Profile) { p.BaseComID = 0x0005 })},
		{
			name: "ComIDs beyond 0xFFFF",
			p:    with(func(p *Profile) { p.BaseComID, p.NumComIDs = 0xFFFF, 2 }),
		},
		{
			name: "neither overwrite nor block erase",
			p:    with(func(p *Profile) { p.DataRemovalMechanisms = feature.DataRemovalUnmap }),
		},
		{name: "buffer of 64 KiB", p: with(func(p *Profile) { p.MaxComPacketSize = 64 << 10 }), valid: true},
		{name: "buffer below 2048 bytes", p: with(func(p *Profile) { p.MaxComPacketSize = 2047 })},
		{name: "responses up to 2048 bytes", p: with(func(p *Profile) { p.MaxResponseComPacketSize = 2048 }), valid: true},
		{name: "responses below 2048 bytes", p: with(func(p *Profile) { p.MaxResponseComPacketSize = 2047 })},
		{
			name: "crypto erase",
			p: with(func(p *Profile) {
				p.DataRemovalMechanisms |= feature.DataRemovalCryptoErase
			}),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.p.validate()
			switch {
			case tc.valid && err != nil:
				t.Errorf("validate = %v, want nil", err)
			case !tc.valid && !errors.Is(err, ErrInvalidProfile):
				t.Errorf("validate = %v, want %v", err, ErrInvalidProfile)
			}
		})
	}
}

// TestNewInvalidProfile checks that New refuses a profile that violates
// the SSC.
func TestNewInvalidProfile(t *testing.T) {
	if _, err := New(Profile{}); !errors.Is(err, ErrInvalidProfile) {
		t.Errorf("New(Profile{}) error = %v, want %v", err, ErrInvalidProfile)
	}
}
