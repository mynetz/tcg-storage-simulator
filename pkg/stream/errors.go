package stream

import "fmt"

// ErrorKind classifies a stream decode error. Callers can switch on
// *DecodeError.Kind to decide whether to abort the session (Core Spec
// §3.2.2.4.1 "Invalid Tokens") or to skip the rest of a packet.
type ErrorKind uint8

// Decode error kinds.
const (
	// ErrTruncated indicates that the input ended before the current
	// atom could be fully consumed.
	ErrTruncated ErrorKind = iota + 1

	// ErrReservedToken indicates a byte value that is reserved for
	// future use by TCG (0xE4..0xEF, 0xF4..0xF7, 0xFD..0xFE, or a
	// long-atom header with the reserved bit set).
	//
	// Reference: Core Spec §3.2.2.3, Table 04 and §3.2.2.4.1 item 6.
	ErrReservedToken

	// ErrZeroLengthIntegerAtom indicates a short integer atom declared
	// with length 0 (only non-continued byte atoms may be zero-length).
	//
	// Reference: Core Spec §3.2.2.3.1.2, Table 09.
	ErrZeroLengthIntegerAtom

	// ErrZeroLengthMediumOrLong indicates a medium or long atom
	// declared with length 0, which the spec forbids for both integer
	// and byte atoms at these widths.
	//
	// Reference: Core Spec §3.2.2.3.1.3, Table 11 and §3.2.2.3.1.4,
	// Table 13.
	ErrZeroLengthMediumOrLong
)

// String returns a short human-readable description of the error kind.
func (k ErrorKind) String() string {
	switch k {
	case ErrTruncated:
		return "truncated"
	case ErrReservedToken:
		return "reserved token"
	case ErrZeroLengthIntegerAtom:
		return "zero-length integer atom"
	case ErrZeroLengthMediumOrLong:
		return "zero-length medium or long atom"
	default:
		return "unknown"
	}
}

// DecodeError is the typed error returned by Decode. Offset is the
// byte index (into the slice passed to Decode) at which the error was
// detected.
type DecodeError struct {
	Kind   ErrorKind
	Offset int
	Detail string
}

func (e *DecodeError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("stream: %s at offset %d", e.Kind, e.Offset)
	}
	return fmt.Sprintf("stream: %s at offset %d: %s", e.Kind, e.Offset, e.Detail)
}

func newErr(kind ErrorKind, offset int, detail string) *DecodeError {
	return &DecodeError{Kind: kind, Offset: offset, Detail: detail}
}
