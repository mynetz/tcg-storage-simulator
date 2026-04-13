package compacket

import (
	"encoding/binary"
	"fmt"
)

// PacketHeaderSize is the fixed number of bytes that precede the
// payload of a Packet.
//
// Reference: Core Spec §3.2.3.3 "Packet Format", Table 18.
const PacketHeaderSize = 24

// AckType values for Packet.AckType.
//
// Reference: Core Spec §3.2.3.3.1.4.
const (
	// AckTypeNone means no acknowledgement (Acknowledgement field is
	// zero).
	AckTypeNone uint16 = 0x0000
	// AckTypeACK identifies a packet acknowledgement.
	AckTypeACK uint16 = 0x0001
	// AckTypeNAK identifies a negative acknowledgement.
	AckTypeNAK uint16 = 0x0002
)

// Packet is a session-bearing framing unit that holds zero or more
// SubPackets.
//
// Reference: Core Spec §3.2.3.3 "Packet Format", Table 18.
type Packet struct {
	// TSN is the TPer Session Number; bytes 0..3 of the Session field.
	// Reference: §3.2.3.3.1.1.
	TSN uint32

	// HSN is the Host Session Number; bytes 4..7 of the Session field.
	HSN uint32

	// SeqNumber is the incrementing per-session sequence counter.
	// Reference: §3.2.3.3.1.2.
	SeqNumber uint32

	// AckType identifies the usage of Acknowledgement.
	// Reference: §3.2.3.3.1.4.
	AckType uint16

	// Acknowledgement carries the SeqNumber being acknowledged or
	// requested for retransmission, depending on AckType.
	// Reference: §3.2.3.3.1.5.
	Acknowledgement uint32

	// Payload is the sequence of encoded SubPackets.
	Payload []byte
}

// MarshalAppend serialises p into dst and returns the extended slice.
// The Reserved bytes (§3.2.3.3.1.3) are emitted as zeroes.
func (p Packet) MarshalAppend(dst []byte) []byte {
	var hdr [PacketHeaderSize]byte
	binary.BigEndian.PutUint32(hdr[0:4], p.TSN)
	binary.BigEndian.PutUint32(hdr[4:8], p.HSN)
	binary.BigEndian.PutUint32(hdr[8:12], p.SeqNumber)
	// bytes 12..13 Reserved.
	binary.BigEndian.PutUint16(hdr[14:16], p.AckType)
	binary.BigEndian.PutUint32(hdr[16:20], p.Acknowledgement)
	binary.BigEndian.PutUint32(hdr[20:24], uint32(len(p.Payload)))
	dst = append(dst, hdr[:]...)
	return append(dst, p.Payload...)
}

// UnmarshalPacket parses one Packet starting at src[0]. Returns the
// total number of bytes consumed (header + payload). Payload aliases
// src.
func UnmarshalPacket(src []byte) (Packet, int, error) {
	if len(src) < PacketHeaderSize {
		return Packet{}, 0, &HeaderError{Layer: LayerPacket, Reason: "header truncated", Need: PacketHeaderSize, Got: len(src)}
	}
	payloadLen := int(binary.BigEndian.Uint32(src[20:24]))
	if len(src) < PacketHeaderSize+payloadLen {
		return Packet{}, 0, &HeaderError{Layer: LayerPacket, Reason: "payload truncated", Need: PacketHeaderSize + payloadLen, Got: len(src)}
	}
	p := Packet{
		TSN:             binary.BigEndian.Uint32(src[0:4]),
		HSN:             binary.BigEndian.Uint32(src[4:8]),
		SeqNumber:       binary.BigEndian.Uint32(src[8:12]),
		AckType:         binary.BigEndian.Uint16(src[14:16]),
		Acknowledgement: binary.BigEndian.Uint32(src[16:20]),
		Payload:         src[PacketHeaderSize : PacketHeaderSize+payloadLen],
	}
	return p, PacketHeaderSize + payloadLen, nil
}

// SubPackets decodes every SubPacket in p.Payload and returns them in
// order.
func (p Packet) SubPackets() ([]SubPacket, error) {
	var out []SubPacket
	off := 0
	for off < len(p.Payload) {
		sp, n, err := UnmarshalSubPacket(p.Payload[off:])
		if err != nil {
			return out, fmt.Errorf("subpacket at packet offset %d: %w", off, err)
		}
		out = append(out, sp)
		off += n
	}
	return out, nil
}
