// Package compacket implements the outer framing layer: ComPackets,
// Packets and SubPackets. All fields are encoded big-endian; Data
// SubPacket payloads are padded to a multiple of four bytes on the
// wire, with the padding excluded from the length field.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §3.2.3
// "ComPackets, Packets & Subpackets" (Tables 17–21).
package compacket
