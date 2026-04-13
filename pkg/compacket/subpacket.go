package compacket

import (
	"encoding/binary"
)

// SubPacketHeaderSize is the number of bytes before the subpacket
// payload (Reserved[6] | Kind[2] | Length[4]).
//
// Reference: Core Spec §3.2.3.4, Table 20 and Table 21.
const SubPacketHeaderSize = 12

// SubPacketKind classifies the subpacket.
//
// Reference: Core Spec §3.2.3.4, Table 19.
type SubPacketKind uint16

// SubPacket kinds.
const (
	// KindData is a Data SubPacket carrying tokenised payload.
	KindData SubPacketKind = 0x0000
	// KindCreditControl is a Credit Control SubPacket carrying the
	// four-byte Credit field.
	KindCreditControl SubPacketKind = 0x8001
)

// String renders a SubPacketKind.
func (k SubPacketKind) String() string {
	switch k {
	case KindData:
		return "Data"
	case KindCreditControl:
		return "CreditControl"
	default:
		return "Unknown"
	}
}

// CreditSubPacketLength is the fixed Length field value for a Credit
// Control SubPacket (Core Spec §3.2.3.4.2.1.3).
const CreditSubPacketLength = 4

// SubPacket is either a Data or Credit Control SubPacket. For Data
// packets, Payload carries the tokenised bytes and Credit is unused.
// For Credit Control packets, Payload is nil and Credit carries the
// four-byte credit value from Table 21.
//
// Reference: Core Spec §3.2.3.4.
type SubPacket struct {
	Kind    SubPacketKind
	Payload []byte // valid when Kind == KindData
	Credit  uint32 // valid when Kind == KindCreditControl
}

// MarshalAppend serialises s into dst and returns the extended slice.
// For Data subpackets the payload is emitted followed by the 4-byte
// alignment padding defined in §3.2.3.4.1.2.2. The Length field in
// the header does not include the padding.
func (s SubPacket) MarshalAppend(dst []byte) []byte {
	var hdr [SubPacketHeaderSize]byte
	// bytes 0..5 Reserved.
	binary.BigEndian.PutUint16(hdr[6:8], uint16(s.Kind))

	switch s.Kind {
	case KindCreditControl:
		binary.BigEndian.PutUint32(hdr[8:12], CreditSubPacketLength)
		var body [CreditSubPacketLength]byte
		binary.BigEndian.PutUint32(body[:], s.Credit)
		dst = append(dst, hdr[:]...)
		return append(dst, body[:]...)
	default:
		// Data subpacket (Kind==KindData). Unknown kinds are emitted
		// with a zero-byte body so round-tripping an unexpected kind
		// does not silently corrupt.
		binary.BigEndian.PutUint32(hdr[8:12], uint32(len(s.Payload)))
		dst = append(dst, hdr[:]...)
		dst = append(dst, s.Payload...)
		pad := padFor(len(s.Payload))
		if pad > 0 {
			var zeros [3]byte
			dst = append(dst, zeros[:pad]...)
		}
		return dst
	}
}

// UnmarshalSubPacket parses one SubPacket starting at src[0]. Returns
// the number of bytes consumed including the trailing 4-byte
// alignment padding.
func UnmarshalSubPacket(src []byte) (SubPacket, int, error) {
	if len(src) < SubPacketHeaderSize {
		return SubPacket{}, 0, &HeaderError{Layer: LayerSubPacket, Reason: "header truncated", Need: SubPacketHeaderSize, Got: len(src)}
	}
	kind := SubPacketKind(binary.BigEndian.Uint16(src[6:8]))
	length := int(binary.BigEndian.Uint32(src[8:12]))
	pad := padFor(length)
	total := SubPacketHeaderSize + length + pad
	if len(src) < total {
		return SubPacket{}, 0, &HeaderError{Layer: LayerSubPacket, Reason: "payload or pad truncated", Need: total, Got: len(src)}
	}

	sp := SubPacket{Kind: kind}
	switch kind {
	case KindCreditControl:
		if length != CreditSubPacketLength {
			return SubPacket{}, 0, &HeaderError{
				Layer:  LayerSubPacket,
				Reason: "credit-control subpacket length must be 4 bytes",
				Need:   CreditSubPacketLength,
				Got:    length,
			}
		}
		sp.Credit = binary.BigEndian.Uint32(src[SubPacketHeaderSize : SubPacketHeaderSize+length])
	default:
		// Data subpacket or unknown kind: expose the payload bytes
		// without interpretation.
		sp.Payload = src[SubPacketHeaderSize : SubPacketHeaderSize+length]
	}
	return sp, total, nil
}

// padFor returns the number of zero bytes that must follow a data
// subpacket of n bytes so that the next subpacket starts on a 4-byte
// boundary. Core Spec §3.2.3.4.1.2.2: "The number of pad bytes SHALL
// be (-Subpacket.Length modulo 4)".
func padFor(n int) int {
	return (4 - (n & 3)) & 3
}
