// Package compacket implements the outer framing layer of the TCG
// Storage protocol: ComPackets, Packets and SubPackets. See the
// package doc.go for the spec anchor.
package compacket

import (
	"encoding/binary"
	"fmt"
)

// ComPacketHeaderSize is the fixed number of bytes that precede the
// payload of a ComPacket.
//
// Reference: Core Spec §3.2.3.2 "ComPacket Format", Table 17.
const ComPacketHeaderSize = 20

// ComPacket is the primary unit of communication transmitted as the
// payload of an interface command.
//
// Reference: Core Spec §3.2.3.1 and §3.2.3.2, Table 17.
type ComPacket struct {
	// ComID of this ComPacket.
	// Reference: §3.2.3.2.1.2 and §3.3.2.
	ComID uint16

	// ComIDExtension of this ComPacket.
	// Reference: §3.2.3.2.1.3 and §3.3.3.1.
	ComIDExtension uint16

	// OutstandingData is set by the TPer to report bytes still
	// queued for this ComID on future IF-RECVs. Host-sent ComPackets
	// set it to zero. Sentinels (0x0000_0000, 0xFFFF_FFFF, 0x0000_0001)
	// are defined in §3.2.3.2.1.4.
	OutstandingData uint32

	// MinTransfer is set by the TPer to report the minimum number of
	// bytes the host SHOULD request on the next IF-RECV for this
	// ComID. Host-sent ComPackets set it to zero.
	// Reference: §3.2.3.2.1.5.
	MinTransfer uint32

	// Payload is the sequence of encoded Packets carried by this
	// ComPacket. Length is derived from len(Payload) on encode and
	// checked against the Length header on decode.
	Payload []byte
}

// MarshalAppend serialises c into dst in network byte order and
// returns the extended slice.
func (c ComPacket) MarshalAppend(dst []byte) []byte {
	var hdr [ComPacketHeaderSize]byte
	// bytes 0..3 Reserved (§3.2.3.2.1.1): SHOULD be zero on send.
	binary.BigEndian.PutUint16(hdr[4:6], c.ComID)
	binary.BigEndian.PutUint16(hdr[6:8], c.ComIDExtension)
	binary.BigEndian.PutUint32(hdr[8:12], c.OutstandingData)
	binary.BigEndian.PutUint32(hdr[12:16], c.MinTransfer)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(c.Payload)))
	dst = append(dst, hdr[:]...)
	return append(dst, c.Payload...)
}

// UnmarshalComPacket parses the header of a ComPacket and returns it
// with Payload aliasing into src. Returns the total number of bytes
// consumed (header + payload).
//
// The Reserved field is not returned; per §3.2.3.2.1.1 it SHALL be
// ignored on receive.
func UnmarshalComPacket(src []byte) (ComPacket, int, error) {
	if len(src) < ComPacketHeaderSize {
		return ComPacket{}, 0, &HeaderError{Layer: LayerComPacket, Reason: "header truncated", Need: ComPacketHeaderSize, Got: len(src)}
	}
	payloadLen := int(binary.BigEndian.Uint32(src[16:20]))
	if len(src) < ComPacketHeaderSize+payloadLen {
		return ComPacket{}, 0, &HeaderError{Layer: LayerComPacket, Reason: "payload truncated", Need: ComPacketHeaderSize + payloadLen, Got: len(src)}
	}
	c := ComPacket{
		ComID:           binary.BigEndian.Uint16(src[4:6]),
		ComIDExtension:  binary.BigEndian.Uint16(src[6:8]),
		OutstandingData: binary.BigEndian.Uint32(src[8:12]),
		MinTransfer:     binary.BigEndian.Uint32(src[12:16]),
		Payload:         src[ComPacketHeaderSize : ComPacketHeaderSize+payloadLen],
	}
	return c, ComPacketHeaderSize + payloadLen, nil
}

// Packets decodes every Packet in c.Payload and returns them in
// order.
func (c ComPacket) Packets() ([]Packet, error) {
	var out []Packet
	off := 0
	for off < len(c.Payload) {
		p, n, err := UnmarshalPacket(c.Payload[off:])
		if err != nil {
			return out, fmt.Errorf("packet at comPacket offset %d: %w", off, err)
		}
		out = append(out, p)
		off += n
	}
	return out, nil
}
