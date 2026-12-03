package tper

import (
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
)

// minComPacketSize is the smallest buffer that Pyrite allows, both for
// the TPer's MaxComPacketSize and MaxResponseComPacketSize and for the
// MaxComPacketSize of the host.
const minComPacketSize = 2048 // Ref: Pyrite SSC v2.01 §4.1.1.1, Table 15

// comPacketSend processes an IF-SEND on security protocol 0x01 to a
// statically allocated ComID.
//
// Parameters:
//   - comID: the ComID.
//   - data: the payload; its length is the transfer length.
//
// Returns nil once the payload is processed, or an error wrapping
// ErrInvalidTransferLength if the payload is larger than the TPer's
// MaxComPacketSize.
//
// The TPer recognizes no method yet, so it discards every payload, and
// the ComID keeps awaiting an IF-SEND.
//
// Ref: Core Spec §3.3.10.6, §3.3.10.7 c; Pyrite SSC v2.01 §3.3.1.
func (t *TPer) comPacketSend(comID uint16, data []byte) error {
	if uint64(len(data)) > uint64(t.profile.MaxComPacketSize) {
		return fmt.Errorf("%w: IF-SEND of %d bytes to ComID 0x%04x exceeds MaxComPacketSize %d",
			ErrInvalidTransferLength, len(data), comID, t.profile.MaxComPacketSize)
	}
	return nil
}

// comPacketRecv answers an IF-RECV on security protocol 0x01 from a
// statically allocated ComID.
//
// Parameters:
//   - comID: the ComID.
//
// Returns a ComPacket without payload whose OutstandingData and
// MinTransfer are zero, because the ComID awaits an IF-SEND and has no
// response; or an error of go-tcg-storage's encoder, which would be a
// bug.
//
// Ref: Core Spec §3.3.10.2.1, Table 45 "All Response(s) returned – no
// further data"; §3.3.10.5 "Awaiting IF-SEND (S1)".
func (t *TPer) comPacketRecv(comID uint16) ([]byte, error) {
	return emptyComPacket(comID, 0, 0)
}

// emptyComPacket encodes a ComPacket without payload for a statically
// allocated ComID.
//
// Parameters:
//   - comID: the ComID. Its extension is 0x0000, as for every statically
//     allocated ComID (Pyrite SSC v2.01 §3.3.3).
//   - outstanding: the OutstandingData field.
//   - minTransfer: the MinTransfer field.
//
// Returns the 20 bytes of the ComPacket, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Ref: Core Spec §3.2.3.2, Table 17; §3.3.10.2.1, Table 45.
func emptyComPacket(comID uint16, outstanding, minTransfer uint32) ([]byte, error) {
	b, err := packet.ComPacket{ComID: comID, OutstandingData: outstanding, MinTransfer: minTransfer}.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("tper: encode an empty ComPacket: %w", err)
	}
	return b, nil
}
