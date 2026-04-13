package stream

// Decode reads the single token that begins at src[0] and returns the
// token, the number of bytes consumed and any error. Decode does not
// allocate: Token.Data aliases into src, so callers that retain the
// token across mutations of src must copy Data themselves.
//
// Decode never panics; all failure modes return a *DecodeError with an
// offset relative to the start of src.
//
// Reference: TCG Storage Architecture Core Specification v2.01
// §3.2.2.3 "Tokens".
func Decode(src []byte) (Token, int, error) {
	if len(src) == 0 {
		return Token{}, 0, newErr(ErrTruncated, 0, "empty input")
	}

	b := src[0]

	// Control / sequence / empty: single-byte tokens first. Table 04.
	switch b {
	case tokStartList:
		return Token{Kind: KindStartList}, 1, nil
	case tokEndList:
		return Token{Kind: KindEndList}, 1, nil
	case tokStartName:
		return Token{Kind: KindStartName}, 1, nil
	case tokEndName:
		return Token{Kind: KindEndName}, 1, nil
	case tokCall:
		return Token{Kind: KindCall}, 1, nil
	case tokEndOfData:
		return Token{Kind: KindEndOfData}, 1, nil
	case tokEndOfSession:
		return Token{Kind: KindEndOfSession}, 1, nil
	case tokStartTransaction:
		return Token{Kind: KindStartTransaction}, 1, nil
	case tokEndTransaction:
		return Token{Kind: KindEndTransaction}, 1, nil
	case tokEmpty:
		return Token{Kind: KindEmpty}, 1, nil
	}

	// Reserved token ranges (Table 04).
	if (b >= 0xE4 && b <= 0xEF) || (b >= 0xF4 && b <= 0xF7) || b == 0xFD || b == 0xFE {
		return Token{}, 0, newErr(ErrReservedToken, 0, "reserved token byte")
	}

	switch {
	case b&maskTiny == valTiny:
		return decodeTiny(b), 1, nil
	case b&maskShort == valShort:
		return decodeShort(src)
	case b&maskMedium == valMedium:
		return decodeMedium(src)
	case b&maskLong == valLong:
		return decodeLong(src)
	}
	// A long-atom header with the reserved bit set falls through to
	// the reserved range (0xE4..0xEF) handled above, so anything that
	// reaches here is unreachable by construction. Return a reserved
	// error as a safety net.
	return Token{}, 0, newErr(ErrReservedToken, 0, "unclassified first byte")
}

// decodeTiny decodes the single-byte tiny atom (Core Spec §3.2.2.3.1.1,
// Tables 05–06). It never fails for a byte already confirmed to be in
// the tiny range.
func decodeTiny(b byte) Token {
	signed := b&0b0100_0000 != 0
	value := b & 0b0011_1111 // 6-bit payload
	var data [1]byte
	if signed && value&0b0010_0000 != 0 {
		// Sign-extend the 6-bit negative value into 8 bits.
		data[0] = value | 0b1100_0000
	} else {
		data[0] = value
	}
	return Token{
		Kind:   KindInteger,
		Signed: signed,
		Data:   []byte{data[0]},
	}
}

// decodeShort decodes a short atom (Core Spec §3.2.2.3.1.2,
// Tables 07–09).
func decodeShort(src []byte) (Token, int, error) {
	b := src[0]
	isByte := b&0b0010_0000 != 0
	signedOrCont := b&0b0001_0000 != 0
	length := int(b & 0b0000_1111)

	if !isByte && length == 0 {
		return Token{}, 0, newErr(ErrZeroLengthIntegerAtom, 0, "short integer atom with length 0")
	}
	if len(src) < 1+length {
		return Token{}, 0, newErr(ErrTruncated, 0, "short atom payload truncated")
	}
	return buildAtom(src[1:1+length], isByte, signedOrCont), 1 + length, nil
}

// decodeMedium decodes a medium atom (Core Spec §3.2.2.3.1.3,
// Tables 10–11).
func decodeMedium(src []byte) (Token, int, error) {
	if len(src) < 2 {
		return Token{}, 0, newErr(ErrTruncated, 0, "medium atom header truncated")
	}
	b0, b1 := src[0], src[1]
	isByte := b0&0b0001_0000 != 0
	signedOrCont := b0&0b0000_1000 != 0
	length := (int(b0&0b0000_0111) << 8) | int(b1)

	if length == 0 {
		return Token{}, 0, newErr(ErrZeroLengthMediumOrLong, 0, "medium atom with length 0")
	}
	if len(src) < 2+length {
		return Token{}, 0, newErr(ErrTruncated, 0, "medium atom payload truncated")
	}
	return buildAtom(src[2:2+length], isByte, signedOrCont), 2 + length, nil
}

// decodeLong decodes a long atom (Core Spec §3.2.2.3.1.4,
// Tables 12–13).
func decodeLong(src []byte) (Token, int, error) {
	if len(src) < 4 {
		return Token{}, 0, newErr(ErrTruncated, 0, "long atom header truncated")
	}
	b0 := src[0]
	if b0&longResBits != 0 {
		return Token{}, 0, newErr(ErrReservedToken, 0, "long atom reserved bit set")
	}
	isByte := b0&0b0000_0010 != 0
	signedOrCont := b0&0b0000_0001 != 0
	length := (int(src[1]) << 16) | (int(src[2]) << 8) | int(src[3])

	if length == 0 {
		return Token{}, 0, newErr(ErrZeroLengthMediumOrLong, 0, "long atom with length 0")
	}
	if len(src) < 4+length {
		return Token{}, 0, newErr(ErrTruncated, 0, "long atom payload truncated")
	}
	return buildAtom(src[4:4+length], isByte, signedOrCont), 4 + length, nil
}

// buildAtom turns decoded header fields into a typed Token. The B/S
// bit pair is interpreted per Tables 08, 11 and 13:
//
//	B=0, S=0: unsigned integer
//	B=0, S=1: signed integer
//	B=1, S=0: byte value (complete, or final segment of continued)
//	B=1, S=1: byte value (non-final segment of continued)
func buildAtom(payload []byte, isByte, signedOrCont bool) Token {
	if isByte {
		return Token{
			Kind:      KindBytes,
			Continued: signedOrCont,
			Data:      payload,
		}
	}
	return Token{
		Kind:   KindInteger,
		Signed: signedOrCont,
		Data:   payload,
	}
}

// DecodeAll decodes every token in src and returns them in order. It
// stops at the first error and returns the tokens decoded before it.
func DecodeAll(src []byte) ([]Token, error) {
	var out []Token
	off := 0
	for off < len(src) {
		tok, n, err := Decode(src[off:])
		if err != nil {
			if de, ok := err.(*DecodeError); ok {
				de.Offset += off
				err = de
			}
			return out, err
		}
		out = append(out, tok)
		off += n
	}
	return out, nil
}
