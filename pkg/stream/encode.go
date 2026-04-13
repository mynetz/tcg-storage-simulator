package stream

import (
	"fmt"
	"math/bits"
)

// EncodeUint appends the shortest unsigned integer atom that encodes v
// to dst and returns the extended slice.
//
// Reference: Core Spec §3.2.2.3 "Integer and uinteger values SHOULD be
// encoded using the shortest possible atom."
func EncodeUint(dst []byte, v uint64) []byte {
	if v <= 0x3F {
		return append(dst, 0x00|byte(v&0x3F))
	}
	// Shortest big-endian representation, at least one byte.
	n := (bits.Len64(v) + 7) / 8
	return appendIntegerAtom(dst, uintToBytes(v, n), false /*signed*/)
}

// EncodeInt appends the shortest signed integer atom that encodes v
// to dst and returns the extended slice.
func EncodeInt(dst []byte, v int64) []byte {
	if v >= -32 && v <= 31 {
		return append(dst, 0x40|byte(uint8(v)&0x3F))
	}
	// Minimum bytes to represent v in two's complement with the sign
	// bit preserved.
	var u uint64
	if v >= 0 {
		u = uint64(v)
	} else {
		u = uint64(^v) // bits needed for magnitude of -v-1
	}
	n := (bits.Len64(u)+1+7)/8 - 0
	if n < 1 {
		n = 1
	}
	return appendIntegerAtom(dst, intToBytes(v, n), true /*signed*/)
}

// EncodeBytes appends a complete byte atom (B=1, S=0) with the given
// payload to dst. A zero-length payload is encoded as the canonical
// 0xA0 short atom (Core Spec Table 09).
func EncodeBytes(dst []byte, p []byte) []byte {
	return appendByteAtom(dst, p, false /*continued*/)
}

// EncodeBytesContinued appends a non-final segment of a continued byte
// value (B=1, S=1). A continued segment must be non-empty.
func EncodeBytesContinued(dst, p []byte) []byte {
	if len(p) == 0 {
		panic("stream: continued byte segment must be non-empty")
	}
	return appendByteAtom(dst, p, true /*continued*/)
}

// EncodeEmpty appends the single-byte empty atom 0xFF to dst.
func EncodeEmpty(dst []byte) []byte { return append(dst, tokEmpty) }

// EncodeStartList appends the Start List sequence token 0xF0 to dst.
func EncodeStartList(dst []byte) []byte { return append(dst, tokStartList) }

// EncodeEndList appends the End List sequence token 0xF1 to dst.
func EncodeEndList(dst []byte) []byte { return append(dst, tokEndList) }

// EncodeStartName appends the Start Name sequence token 0xF2 to dst.
func EncodeStartName(dst []byte) []byte { return append(dst, tokStartName) }

// EncodeEndName appends the End Name sequence token 0xF3 to dst.
func EncodeEndName(dst []byte) []byte { return append(dst, tokEndName) }

// EncodeCall appends the Call control token 0xF8 to dst.
func EncodeCall(dst []byte) []byte { return append(dst, tokCall) }

// EncodeEndOfData appends the End of Data control token 0xF9 to dst.
func EncodeEndOfData(dst []byte) []byte { return append(dst, tokEndOfData) }

// EncodeEndOfSession appends the End of Session control token 0xFA to dst.
func EncodeEndOfSession(dst []byte) []byte { return append(dst, tokEndOfSession) }

// EncodeStartTransaction appends the Start Transaction control token 0xFB to dst.
func EncodeStartTransaction(dst []byte) []byte { return append(dst, tokStartTransaction) }

// EncodeEndTransaction appends the End Transaction control token 0xFC to dst.
func EncodeEndTransaction(dst []byte) []byte { return append(dst, tokEndTransaction) }

// EncodeToken appends a token according to its kind. This is the
// inverse of Decode for canonical values; non-canonical encodings
// (e.g. a tiny-range value stored as a short atom) are re-encoded in
// their canonical short form.
//
// EncodeToken panics on malformed tokens (e.g. an integer atom whose
// Data cannot be interpreted). Decode never produces such tokens, so
// callers that round-trip through Decode are safe.
func EncodeToken(dst []byte, t Token) []byte {
	switch t.Kind {
	case KindInteger:
		if t.Signed {
			v, err := t.AsInt()
			if err != nil {
				panic(fmt.Sprintf("stream: EncodeToken: %v", err))
			}
			return EncodeInt(dst, v)
		}
		v, err := t.AsUint()
		if err != nil {
			panic(fmt.Sprintf("stream: EncodeToken: %v", err))
		}
		return EncodeUint(dst, v)
	case KindBytes:
		if t.Continued {
			return EncodeBytesContinued(dst, t.Data)
		}
		return EncodeBytes(dst, t.Data)
	case KindEmpty:
		return EncodeEmpty(dst)
	case KindStartList:
		return EncodeStartList(dst)
	case KindEndList:
		return EncodeEndList(dst)
	case KindStartName:
		return EncodeStartName(dst)
	case KindEndName:
		return EncodeEndName(dst)
	case KindCall:
		return EncodeCall(dst)
	case KindEndOfData:
		return EncodeEndOfData(dst)
	case KindEndOfSession:
		return EncodeEndOfSession(dst)
	case KindStartTransaction:
		return EncodeStartTransaction(dst)
	case KindEndTransaction:
		return EncodeEndTransaction(dst)
	default:
		panic(fmt.Sprintf("stream: EncodeToken: invalid kind %d", t.Kind))
	}
}

// appendIntegerAtom emits B=0 short/medium/long. Tiny encoding is
// handled by the callers above since it is not representable as
// "header + payload".
func appendIntegerAtom(dst, payload []byte, signed bool) []byte {
	return appendHeaderedAtom(dst, payload, false /*isByte*/, signed)
}

// appendByteAtom emits B=1 short/medium/long. A zero-length payload
// is permitted (Core Spec Table 09) for non-continued byte atoms.
func appendByteAtom(dst, payload []byte, continued bool) []byte {
	return appendHeaderedAtom(dst, payload, true /*isByte*/, continued)
}

func appendHeaderedAtom(dst, payload []byte, isByte, bit2 bool) []byte {
	n := len(payload)
	switch {
	case n <= 15:
		var b byte = valShort
		if isByte {
			b |= 0b0010_0000
		}
		if bit2 {
			b |= 0b0001_0000
		}
		b |= byte(n) & 0x0F
		dst = append(dst, b)
	case n <= 2047:
		var b0 byte = valMedium
		if isByte {
			b0 |= 0b0001_0000
		}
		if bit2 {
			b0 |= 0b0000_1000
		}
		b0 |= byte(n>>8) & 0x07
		dst = append(dst, b0, byte(n))
	case n <= 0xFF_FFFF:
		var b0 byte = valLong
		if isByte {
			b0 |= 0b0000_0010
		}
		if bit2 {
			b0 |= 0b0000_0001
		}
		dst = append(dst,
			b0,
			byte(n>>16),
			byte(n>>8),
			byte(n),
		)
	default:
		panic(fmt.Sprintf("stream: atom payload of %d bytes exceeds the long-atom limit of %d", n, 0xFF_FFFF))
	}
	return append(dst, payload...)
}

// uintToBytes returns v encoded big-endian in exactly n bytes.
// The caller guarantees n is sufficient to hold v.
func uintToBytes(v uint64, n int) []byte {
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte(v)
		v >>= 8
	}
	return out
}

// intToBytes returns v encoded big-endian in exactly n bytes as two's
// complement. The caller guarantees n is sufficient to hold v.
func intToBytes(v int64, n int) []byte {
	u := uint64(v)
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		out[i] = byte(u)
		u >>= 8
	}
	return out
}
