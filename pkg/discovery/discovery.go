// Package discovery assembles Level 0 Discovery responses. See
// doc.go for the spec anchor.
package discovery

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// HeaderSize is the fixed 48-byte Level 0 Discovery header.
//
// Reference: Core Spec §3.3.6.2 Table 39.
const HeaderSize = 48

// DescriptorHeaderSize is the fixed 4-byte feature-descriptor header.
//
// Reference: Core Spec §3.3.6.3 Table 41.
const DescriptorHeaderSize = 4

// Feature codes defined by the Core Spec (Table 40).
const (
	// FeatureTPer is the TPer feature descriptor code.
	FeatureTPer uint16 = 0x0001
	// FeatureLocking is the Locking feature descriptor code.
	FeatureLocking uint16 = 0x0002
)

// FeatureDescriptor is one descriptor in the Level 0 Discovery
// response. Data length must be a multiple of four (§3.3.6.3.1.3).
//
// Reference: Core Spec §3.3.6.3 Table 41.
type FeatureDescriptor struct {
	Code    uint16 // feature code
	Version uint8  // stored in the upper nibble of byte 2 (0..15)
	Data    []byte // feature-dependent body, length % 4 == 0, <= 255
}

// MarshalAppend serialises the descriptor into dst.
func (f FeatureDescriptor) MarshalAppend(dst []byte) []byte {
	if len(f.Data) > 255 {
		panic(fmt.Sprintf("discovery: feature 0x%04X body of %d bytes exceeds the single-byte Length field", f.Code, len(f.Data)))
	}
	if len(f.Data)%4 != 0 {
		panic(fmt.Sprintf("discovery: feature 0x%04X body of %d bytes is not a multiple of 4", f.Code, len(f.Data)))
	}
	if f.Version > 0x0F {
		panic(fmt.Sprintf("discovery: feature 0x%04X version %d does not fit in 4 bits", f.Code, f.Version))
	}
	var hdr [DescriptorHeaderSize]byte
	binary.BigEndian.PutUint16(hdr[0:2], f.Code)
	hdr[2] = f.Version << 4 // bits 7..4 Version; bits 3..0 Reserved.
	hdr[3] = uint8(len(f.Data))
	dst = append(dst, hdr[:]...)
	return append(dst, f.Data...)
}

// TPerFeature holds the one-bit flags of the TPer feature descriptor
// (Core Spec §3.3.6.4 Table 42).
type TPerFeature struct {
	SyncSupported       bool // bit 0
	AsyncSupported      bool // bit 1
	ACKNAKSupported     bool // bit 2
	BufferMgmtSupported bool // bit 3
	StreamingSupported  bool // bit 4
	ComIDMgmtSupported  bool // bit 6
}

// TPerFeatureDescriptor builds the canonical 16-byte TPer feature
// descriptor for f.
//
// Reference: Core Spec §3.3.6.4 Table 42 (Version=0x01, Length=0x0C).
func TPerFeatureDescriptor(f TPerFeature) FeatureDescriptor {
	body := make([]byte, 12)
	if f.ComIDMgmtSupported {
		body[0] |= 1 << 6
	}
	if f.StreamingSupported {
		body[0] |= 1 << 4
	}
	if f.BufferMgmtSupported {
		body[0] |= 1 << 3
	}
	if f.ACKNAKSupported {
		body[0] |= 1 << 2
	}
	if f.AsyncSupported {
		body[0] |= 1 << 1
	}
	if f.SyncSupported {
		body[0] |= 1 << 0
	}
	// body[1..11] Reserved (zero).
	return FeatureDescriptor{Code: FeatureTPer, Version: 0x01, Data: body}
}

// LockingFeature holds the one-bit flags of the Locking feature
// descriptor (Core Spec §3.3.6.5 Table 43).
type LockingFeature struct {
	LockingSupported bool // bit 0
	LockingEnabled   bool // bit 1
	Locked           bool // bit 2
	MediaEncryption  bool // bit 3
	MBREnabled       bool // bit 4
	MBRDone          bool // bit 5
}

// LockingFeatureDescriptor builds the canonical 16-byte Locking
// feature descriptor for f.
//
// Reference: Core Spec §3.3.6.5 Table 43 (Version=0x01, Length=0x0C).
func LockingFeatureDescriptor(f LockingFeature) FeatureDescriptor {
	body := make([]byte, 12)
	if f.MBRDone {
		body[0] |= 1 << 5
	}
	if f.MBREnabled {
		body[0] |= 1 << 4
	}
	if f.MediaEncryption {
		body[0] |= 1 << 3
	}
	if f.Locked {
		body[0] |= 1 << 2
	}
	if f.LockingEnabled {
		body[0] |= 1 << 1
	}
	if f.LockingSupported {
		body[0] |= 1 << 0
	}
	return FeatureDescriptor{Code: FeatureLocking, Version: 0x01, Data: body}
}

// Response is the full Level 0 Discovery response. Features are
// emitted in ascending Code order (§3.3.6.3): Marshal sorts them
// itself, so callers can append in any order.
type Response struct {
	// MajorVersion is the Data Structure Major Version. Core Spec
	// §3.3.6.2.2 mandates 0x0000.
	MajorVersion uint16
	// MinorVersion is the Data Structure Minor Version. Core Spec
	// §3.3.6.2.3 mandates 0x0001.
	MinorVersion uint16
	// VendorUnique is the 32-byte vendor-unique region of the header
	// (§3.3.6.2.4).
	VendorUnique [32]byte
	// Features are the feature descriptors to emit.
	Features []FeatureDescriptor
}

// Marshal encodes r per Core Spec Tables 38–41. The returned slice is
// a fresh allocation; feature slices are not retained.
func (r Response) Marshal() []byte {
	features := append([]FeatureDescriptor(nil), r.Features...)
	sort.SliceStable(features, func(i, j int) bool {
		return features[i].Code < features[j].Code
	})

	var body []byte
	for _, f := range features {
		body = f.MarshalAppend(body)
	}

	total := HeaderSize + len(body)
	out := make([]byte, total)
	// Length of Parameter Data excludes the field itself
	// (§3.3.6.2.1).
	binary.BigEndian.PutUint32(out[0:4], uint32(total-4))
	binary.BigEndian.PutUint16(out[4:6], r.MajorVersion)
	binary.BigEndian.PutUint16(out[6:8], r.MinorVersion)
	// bytes 8..15 Reserved (zero).
	copy(out[16:48], r.VendorUnique[:])
	copy(out[HeaderSize:], body)
	return out
}

// ParseError is the error type returned by Parse.
type ParseError struct {
	Offset int
	Reason string
}

// Error implements the error interface.
func (e *ParseError) Error() string {
	return fmt.Sprintf("discovery: %s at offset %d", e.Reason, e.Offset)
}

// Parse decodes a Level 0 Discovery response from src. It validates
// the outer length field and every descriptor's inner length.
func Parse(src []byte) (Response, error) {
	if len(src) < HeaderSize {
		return Response{}, &ParseError{Offset: 0, Reason: "response shorter than header"}
	}
	lenField := binary.BigEndian.Uint32(src[0:4])
	if int(lenField)+4 > len(src) {
		return Response{}, &ParseError{Offset: 0, Reason: "Length field exceeds slice"}
	}
	r := Response{
		MajorVersion: binary.BigEndian.Uint16(src[4:6]),
		MinorVersion: binary.BigEndian.Uint16(src[6:8]),
	}
	copy(r.VendorUnique[:], src[16:48])

	off := HeaderSize
	end := int(lenField) + 4 // inclusive end index is end-1
	for off < end {
		if off+DescriptorHeaderSize > end {
			return r, &ParseError{Offset: off, Reason: "descriptor header truncated"}
		}
		code := binary.BigEndian.Uint16(src[off : off+2])
		version := src[off+2] >> 4
		bodyLen := int(src[off+3])
		if off+DescriptorHeaderSize+bodyLen > end {
			return r, &ParseError{Offset: off, Reason: "descriptor body truncated"}
		}
		data := append([]byte(nil), src[off+DescriptorHeaderSize:off+DescriptorHeaderSize+bodyLen]...)
		r.Features = append(r.Features, FeatureDescriptor{
			Code:    code,
			Version: version,
			Data:    data,
		})
		off += DescriptorHeaderSize + bodyLen
	}
	return r, nil
}
