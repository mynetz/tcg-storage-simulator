package simulator

import (
	"encoding/binary"
	"fmt"
)

// EnvelopeHeaderSize is the fixed seven-byte header
// (ProtocolID | ComID | TransferLength) prepended to every Write and
// Read payload. See .claude/agents/transport-framing.md for the full
// framing contract.
const EnvelopeHeaderSize = 7

// FramingKind classifies an envelope-framing error.
type FramingKind uint8

// Envelope framing error kinds.
const (
	// FramingShortHeader means the slice passed to Write is smaller
	// than EnvelopeHeaderSize.
	FramingShortHeader FramingKind = iota + 1
	// FramingLengthMismatch means the outer envelope's TransferLength
	// does not match the actual number of body bytes present.
	FramingLengthMismatch
)

// String renders a FramingKind for diagnostics.
func (k FramingKind) String() string {
	switch k {
	case FramingShortHeader:
		return "short header"
	case FramingLengthMismatch:
		return "length mismatch"
	default:
		return "unknown"
	}
}

// FramingError is returned by Write when the envelope is malformed.
type FramingError struct {
	Kind FramingKind
	Got  int
	Need int
}

// Error implements the error interface.
func (e *FramingError) Error() string {
	return fmt.Sprintf("simulator: %s (got %d bytes, need %d)", e.Kind, e.Got, e.Need)
}

// encodeEnvelope fills dst[0:7] with the envelope header for a body
// of length n bytes. The caller copies the body into dst[7:7+n].
func encodeEnvelope(dst []byte, proto uint8, comID uint16, n int) {
	dst[0] = proto
	binary.BigEndian.PutUint16(dst[1:3], comID)
	binary.BigEndian.PutUint32(dst[3:7], uint32(n))
}

// decodeEnvelope extracts (proto, comID, transferLength) from src.
// Returns a *FramingError if src is too short or the length header
// disagrees with the available body bytes.
func decodeEnvelope(src []byte) (proto uint8, comID uint16, body []byte, err error) {
	if len(src) < EnvelopeHeaderSize {
		return 0, 0, nil, &FramingError{Kind: FramingShortHeader, Got: len(src), Need: EnvelopeHeaderSize}
	}
	proto = src[0]
	comID = binary.BigEndian.Uint16(src[1:3])
	n := binary.BigEndian.Uint32(src[3:7])
	if uint32(len(src))-uint32(EnvelopeHeaderSize) != n {
		return 0, 0, nil, &FramingError{
			Kind: FramingLengthMismatch,
			Got:  len(src),
			Need: int(n) + EnvelopeHeaderSize,
		}
	}
	body = src[EnvelopeHeaderSize:]
	return proto, comID, body, nil
}
