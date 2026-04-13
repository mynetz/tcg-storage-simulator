package uid

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Size is the length of a TCG UID in bytes.
//
// Reference: TCG Storage Architecture Core Specification v2.01
// §3.2.5.3 "Unique Identifiers (UIDs)".
const Size = 8

// UID is an opaque 8-byte TCG identifier. UIDs address tables, rows,
// methods, Security Providers and authorities. Zero-value is the null
// UID (Core Spec §6.3 Table 239 "Special Purpose UIDs").
type UID [Size]byte

// Bytes returns u as a byte slice. The returned slice aliases u's
// backing array; callers that mutate it mutate u.
func (u UID) Bytes() []byte { return u[:] }

// IsNull reports whether u is the all-zero null UID.
func (u UID) IsNull() bool { return u == UID{} }

// String renders a UID as a hyphen-separated hex string,
// e.g. "00-00-00-00-00-00-00-FF".
func (u UID) String() string {
	var sb strings.Builder
	sb.Grow(Size*3 - 1)
	const hexdigits = "0123456789ABCDEF"
	for i, b := range u {
		if i > 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(hexdigits[b>>4])
		sb.WriteByte(hexdigits[b&0x0F])
	}
	return sb.String()
}

// FromBytes returns the UID whose raw bytes are b. It returns false
// when len(b) != Size.
func FromBytes(b []byte) (UID, bool) {
	if len(b) != Size {
		return UID{}, false
	}
	var u UID
	copy(u[:], b)
	return u, true
}

// MustFromBytes is a convenience wrapper around FromBytes that panics
// on wrong-length input. It is intended for constant table
// initialisation where the input is a compile-time byte literal.
func MustFromBytes(b []byte) UID {
	u, ok := FromBytes(b)
	if !ok {
		panic(fmt.Sprintf("uid: want %d bytes, got %d", Size, len(b)))
	}
	return u
}

// FromHex parses a UID from an optionally hyphen- or colon-separated
// hex string. Case is ignored; the input must yield exactly 8 bytes
// after separators are removed.
func FromHex(s string) (UID, error) {
	clean := strings.NewReplacer("-", "", ":", "", " ", "").Replace(s)
	if len(clean) != Size*2 {
		return UID{}, fmt.Errorf("uid: invalid length %d for %q", len(s), s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return UID{}, fmt.Errorf("uid: parse %q: %w", s, err)
	}
	var u UID
	copy(u[:], b)
	return u, nil
}

// New constructs a UID from eight byte arguments. It is a compact
// constructor for the catalogue tables below.
func New(b0, b1, b2, b3, b4, b5, b6, b7 byte) UID {
	return UID{b0, b1, b2, b3, b4, b5, b6, b7}
}
