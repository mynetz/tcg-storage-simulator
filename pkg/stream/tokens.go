package stream

// TokenKind classifies a token in the TCG stream.
//
// Reference: TCG Storage Architecture Core Specification v2.01
// §3.2.2.3 "Tokens", Table 04 "Token Types".
type TokenKind uint8

// Token kinds. KindInvalid is the zero value and indicates an
// uninitialised Token.
const (
	KindInvalid TokenKind = iota

	// KindInteger is a signed or unsigned integer atom (tiny, short,
	// medium or long).
	//
	// Reference: Core Spec §3.2.2.3.1.1 "Tiny atoms" through
	// §3.2.2.3.1.4 "Long atoms".
	KindInteger

	// KindBytes is a byte atom (short, medium or long; tiny atoms do
	// not carry byte data).
	//
	// Reference: Core Spec §3.2.2.3.1.2 through §3.2.2.3.1.4.
	KindBytes

	// KindEmpty is the single-byte empty atom 0xFF. It encodes no
	// value and is always safe to skip.
	//
	// Reference: Core Spec §3.2.2.3.1.5 "Empty Atom", Table 14.
	KindEmpty

	// KindStartList is the Start List sequence token 0xF0.
	//
	// Reference: Core Spec §3.2.2.3.2.2 "List", Table 04.
	KindStartList

	// KindEndList is the End List sequence token 0xF1.
	//
	// Reference: Core Spec §3.2.2.3.2.2 "List", Table 04.
	KindEndList

	// KindStartName is the Start Name sequence token 0xF2.
	//
	// Reference: Core Spec §3.2.2.3.2.1 "Named", Table 04.
	KindStartName

	// KindEndName is the End Name sequence token 0xF3.
	//
	// Reference: Core Spec §3.2.2.3.2.1 "Named", Table 04.
	KindEndName

	// KindCall is the Call control token 0xF8. It marks the start of a
	// method invocation.
	//
	// Reference: Core Spec §3.2.2.3.3.1 "Call (CALL)", Table 04.
	KindCall

	// KindEndOfData is the End of Data control token 0xF9. It signals
	// the end of the parameter or result list of a method invocation.
	//
	// Reference: Core Spec §3.2.2.3.3.2 "End of Data (EOD)", Table 04.
	KindEndOfData

	// KindEndOfSession is the End of Session control token 0xFA.
	//
	// Reference: Core Spec §3.2.2.3.3.3 "End of Session (EOS)",
	// Table 04.
	KindEndOfSession

	// KindStartTransaction is the Start Transaction control token 0xFB.
	//
	// Reference: Core Spec §3.2.2.3.3.4 "Start Transaction (ST)",
	// Table 04.
	KindStartTransaction

	// KindEndTransaction is the End Transaction control token 0xFC.
	//
	// Reference: Core Spec §3.2.2.3.3.5 "End Transaction (ET)",
	// Table 04.
	KindEndTransaction
)

// String renders a TokenKind for diagnostics.
func (k TokenKind) String() string {
	switch k {
	case KindInvalid:
		return "Invalid"
	case KindInteger:
		return "Integer"
	case KindBytes:
		return "Bytes"
	case KindEmpty:
		return "Empty"
	case KindStartList:
		return "StartList"
	case KindEndList:
		return "EndList"
	case KindStartName:
		return "StartName"
	case KindEndName:
		return "EndName"
	case KindCall:
		return "Call"
	case KindEndOfData:
		return "EndOfData"
	case KindEndOfSession:
		return "EndOfSession"
	case KindStartTransaction:
		return "StartTransaction"
	case KindEndTransaction:
		return "EndTransaction"
	default:
		return "Unknown"
	}
}

// Token is a single decoded unit from the TCG token stream. A Token
// carries either a typed atom (KindInteger / KindBytes / KindEmpty)
// or a structural token (sequence or control).
//
// Reference: TCG Storage Architecture Core Specification v2.01
// §3.2.2.3 "Tokens".
type Token struct {
	// Kind classifies the token.
	Kind TokenKind

	// Signed indicates that an integer atom is to be interpreted as
	// two's-complement signed. Meaningful only when Kind == KindInteger.
	Signed bool

	// Continued indicates a non-final segment of a multi-atom
	// continued byte value. Meaningful only when Kind == KindBytes.
	//
	// Reference: Core Spec §3.2.2.3 "A continued value is used to
	// represent a long byte sequence when the total length is not
	// known in advance."
	Continued bool

	// Data is the raw atom payload stored in a canonical form:
	//
	//   Kind == KindInteger: 1..16,777,215 big-endian value bytes. For
	//       a tiny atom the 6-bit wire value is sign-extended to one
	//       byte so that AsInt / AsUint can treat every integer atom
	//       uniformly.
	//   Kind == KindBytes:   0..16,777,215 payload bytes.
	//   All other kinds:     nil.
	Data []byte
}

// Control-token wire values (Core Spec §3.2.2.3, Table 04).
const (
	tokStartList        = 0xF0
	tokEndList          = 0xF1
	tokStartName        = 0xF2
	tokEndName          = 0xF3
	tokCall             = 0xF8
	tokEndOfData        = 0xF9
	tokEndOfSession     = 0xFA
	tokStartTransaction = 0xFB
	tokEndTransaction   = 0xFC
	tokEmpty            = 0xFF
)

// Atom header bit layouts (Core Spec Tables 05–13).
//
// Tiny atom:    0b0_S_dddddd                       (1 byte, 6-bit value)
// Short atom:   0b10_B_S_nnnn  + data              (1-byte header)
// Medium atom:  0b110_B_S_nnnnnnnnnnn + data       (2-byte header, 11-bit length)
// Long atom:    0b1110_0_B_S + nnnnnnnn ×3 + data  (4-byte header, 24-bit length)
const (
	maskTiny    = 0b1000_0000
	valTiny     = 0b0000_0000
	maskShort   = 0b1100_0000
	valShort    = 0b1000_0000
	maskMedium  = 0b1110_0000
	valMedium   = 0b1100_0000
	maskLong    = 0b1111_1100
	valLong     = 0b1110_0000 // the 5-bit prefix 11100_xx with reserved cleared
	longResBits = 0b0000_0100 // reserved bit in long-atom first byte
)
