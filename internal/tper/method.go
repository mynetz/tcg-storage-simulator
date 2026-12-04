package tper

import (
	"errors"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
)

// list is a list in the parameters of a method call. Its elements are
// uint64 for unsigned integers, []byte for byte sequences, list for lists
// and named for named values.
//
// Ref: Core Spec §3.2.2.1 "Data Types"; §3.2.2.3.2.2 "List".
type list []any

// named is a named value in the parameters of a method call: a name,
// which is a uint64 or a []byte, and a value of any type a list holds.
//
// Ref: Core Spec §3.2.2.3.2.1 "Named".
type named struct {
	name  any
	value any
}

// call is a method call from the host.
//
// Ref: Core Spec §3.2.4.1 "Method Syntax"; §3.2.4.2 "Method Encoding".
type call struct {
	// invokingID is the UID of what the method is invoked on; the SMUID
	// for Session Manager methods.
	invokingID [8]byte
	// methodID is the UID of the method.
	methodID [8]byte
	// params holds the parameters: the required ones, then the optional
	// ones as named values.
	params list
	// status is the first value of the status list: 0x00 if the host
	// expects the method to complete, any other value if it aborts the
	// method.
	status uint64
	// end is the index of the first token after the status list.
	end int
}

// Errors of parseCall.
var (
	// errNoCall reports a payload without a complete method call: one
	// that does not start with a method call, whose status list holds an
	// unexpected token, or that ends before the method does.
	errNoCall = errors.New("tper: no method call")
	// errHeader reports a method call whose header holds an unexpected
	// token between the Call token and the Start List token of the
	// parameters.
	errHeader = errors.New("tper: unexpected token in the method header")
	// errParams reports a method call whose parameter list holds an
	// unexpected token, which fails the method with INVALID_PARAMETER.
	errParams = errors.New("tper: unexpected token in the parameter list")
)

// payloadTokens decodes the data of a Data SubPacket into the tokens that
// the TPer parses.
//
// Parameters:
//   - data: the data.
//
// Returns the tokens without the Empty atoms, which the TPer ignores, or
// false if the data holds a token that the TPer cannot decode or does not
// support. Pyrite requires the atoms only with the S bit clear, so signed
// integers and the parts of continued byte sequences are unsupported.
// Transaction control tokens are invalid, because the TPer does not
// support transactions and omits MaxTransactionLimit from its properties
// (Core Spec §3.2.2.4.1 item 4; see tperProperties). Each is a streaming
// protocol violation, upon which the TPer discards the payload (Pyrite SSC
// §3.3.4.1.3).
//
// A token cannot exceed the TPer's MaxIndTokenSize, because the payload of
// a SubPacket in a ComPacket no larger than the TPer's buffer cannot.
//
// Ref: Core Spec §3.2.2.3.1.5 "Empty Atom"; §3.2.2.4.1 "Invalid Tokens";
// Pyrite SSC v2.01 §3.3.4.1.1, Table 13.
func payloadTokens(data []byte) ([]stream.RawToken, bool) {
	toks, err := stream.DecodeTokens(data)
	if err != nil {
		return nil, false
	}
	return supportedTokens(toks)
}

// sessionTokens decodes the data of a Data SubPacket in a regular session
// into the tokens that the TPer parses.
//
// Parameters:
//   - data: the data.
//
// Returns the tokens up to and including the first End of Session token,
// without the Empty atoms, or false if one of them is a token that the
// TPer cannot decode or does not support (see payloadTokens).
//
// The TPer ignores the tokens after End of Session, whatever they are, so
// an End of Session within a method cuts the method short.
//
// Ref: Core Spec §3.2.2.3.4 "Out of Order Control Tokens"; §3.3.7.1.5.
func sessionTokens(data []byte) ([]stream.RawToken, bool) {
	toks, err := stream.DecodeTokens(data)
	switch i := slices.IndexFunc(toks, isEndOfSession); {
	case i >= 0:
		toks = toks[:i+1]
	case err != nil:
		return nil, false
	}
	return supportedTokens(toks)
}

// supportedTokens checks decoded tokens against the tokens that the TPer
// supports.
//
// Parameters:
//   - toks: the tokens.
//
// Returns the tokens without the Empty atoms, or false if one of them is
// unsupported or invalid (see payloadTokens). The tokens may share toks's
// array.
//
// Ref: Core Spec §3.2.2.4.1 "Invalid Tokens"; Pyrite SSC v2.01
// §3.3.4.1.1, Table 13.
func supportedTokens(toks []stream.RawToken) ([]stream.RawToken, bool) {
	out := toks[:0]
	for _, tok := range toks {
		switch v := tok.Value.(type) {
		case int64:
			return nil, false
		case []byte:
			if tok.Continued {
				return nil, false
			}
		case stream.TokenType:
			switch v {
			case stream.EmptyAtom:
				continue
			case stream.StartTransaction, stream.EndTransaction:
				return nil, false
			}
		}
		out = append(out, tok)
	}
	return out, true
}

// parseCall parses the method call at the start of a payload.
//
// Parameters:
//   - toks: the tokens of the payload, without Empty atoms; signed
//     integers and continued byte sequences are not expected.
//
// Returns the call. Returns errNoCall if the tokens do not start with a
// complete method call: an unexpected token before the call or in its
// status list, or a call that ends early, because methods do not span
// ComPackets. Returns errHeader if the method header holds an unexpected
// token. On a control session, the TPer ignores either call; in a
// regular session, a call with errHeader fails with NOT_AUTHORIZED and
// any other aborts the session. Returns errParams, together with the
// method header, the status and the end of the call, if the parameter
// list holds an unexpected token. Tokens after the status list are not
// read.
//
// Ref: Core Spec §3.2.2.4.2 "Unexpected Tokens"; §3.2.4.2 "Method
// Encoding"; §3.3.10.3 a.
func parseCall(toks []stream.RawToken) (call, error) {
	p := newParser(toks)
	// The method header: Call, InvokingID, MethodID and the Start List
	// token of the parameters.
	if len(toks) < 4 || !isToken(toks[0], stream.Call) {
		return call{}, errNoCall
	}
	var c call
	if !uid8(toks[1], &c.invokingID) || !uid8(toks[2], &c.methodID) || !isToken(toks[3], stream.StartList) {
		return call{}, errHeader
	}
	end := p.match[3]
	if end < 0 {
		return call{}, errNoCall
	}
	params, perr := p.values(4, end)

	// End of Data and the status list, whose values are uintegers: the
	// status and two reserved values.
	i := end + 1
	if i+1 >= len(toks) || !isToken(toks[i], stream.EndOfData) || !isToken(toks[i+1], stream.StartList) {
		return call{}, errNoCall
	}
	statusEnd := p.match[i+1]
	if statusEnd < 0 || statusEnd == i+2 {
		return call{}, errNoCall
	}
	for j := i + 2; j < statusEnd; j++ {
		if _, ok := toks[j].Value.(uint64); !ok {
			return call{}, errNoCall
		}
	}
	c.status = toks[i+2].Value.(uint64)
	c.end = statusEnd + 1
	if perr != nil {
		return c, perr
	}
	c.params = params
	return c, nil
}

// parser parses values from the tokens of a payload.
type parser struct {
	toks []stream.RawToken
	// match holds, for the index of each Start List token, the index of
	// the End List token that closes its list, or -1 if none does.
	match []int
}

// newParser returns a parser for tokens.
//
// Parameters:
//   - toks: the tokens.
//
// Returns the parser, with the lists matched in one pass, so that a
// payload of deeply nested lists takes linear time.
func newParser(toks []stream.RawToken) *parser {
	p := &parser{toks: toks, match: make([]int, len(toks))}
	var open []int
	for i, tok := range toks {
		p.match[i] = -1
		switch {
		case isToken(tok, stream.StartList):
			open = append(open, i)
		case isToken(tok, stream.EndList) && len(open) > 0:
			p.match[open[len(open)-1]] = i
			open = open[:len(open)-1]
		}
	}
	return p
}

// values parses the values in a range of tokens.
//
// Parameters:
//   - from, to: the range, from inclusive and to exclusive. Every Start
//     List token in it is closed within it.
//
// Returns the values, or errParams if a token in the range is not where
// a value can be.
func (p *parser) values(from, to int) (list, error) {
	vs := list{}
	for i := from; i < to; {
		v, next, err := p.value(i, to)
		if err != nil {
			return nil, err
		}
		vs = append(vs, v)
		i = next
	}
	return vs, nil
}

// value parses the value that starts at a token.
//
// Parameters:
//   - i: the index of the value's first token.
//   - to: the end of the range that holds the value, exclusive.
//
// Returns the value and the index after it, or errParams if the value is
// malformed: a token that starts no value, such as a control token, or a
// named value without a name or End Name token.
//
// A name is a uinteger or a byte sequence; the TPer does not accept the
// signed names that the Core Spec also allows, as Pyrite requires no
// signed atoms.
//
// Ref: Core Spec §3.2.2.3.2 "Sequence Tokens"; Pyrite SSC v2.01
// §3.3.4.1.1, Table 13.
func (p *parser) value(i, to int) (any, int, error) {
	switch v := p.toks[i].Value.(type) {
	case uint64, []byte:
		return v, i + 1, nil
	case stream.TokenType:
		switch v {
		case stream.StartList:
			end := p.match[i]
			elems, err := p.values(i+1, end)
			if err != nil {
				return nil, 0, err
			}
			return elems, end + 1, nil
		case stream.StartName:
			if i+2 >= to {
				return nil, 0, errParams
			}
			name := p.toks[i+1].Value
			switch name.(type) {
			case uint64, []byte:
			default:
				return nil, 0, errParams
			}
			val, next, err := p.value(i+2, to)
			if err != nil {
				return nil, 0, err
			}
			if next >= to || !isToken(p.toks[next], stream.EndName) {
				return nil, 0, errParams
			}
			return named{name: name, value: val}, next + 1, nil
		}
	}
	return nil, 0, errParams
}

// isEndOfSession tells whether a token is End of Session.
//
// Parameters:
//   - tok: the token.
//
// Returns true if tok is End of Session.
func isEndOfSession(tok stream.RawToken) bool {
	return isToken(tok, stream.EndOfSession)
}

// isToken tells whether a token is a given sequence or control token.
//
// Parameters:
//   - tok: the token.
//   - t: the token type.
//
// Returns true if tok is t.
func isToken(tok stream.RawToken, t stream.TokenType) bool {
	v, ok := tok.Value.(stream.TokenType)
	return ok && v == t
}

// uid8 reads a UID from a token.
//
// Parameters:
//   - tok: the token.
//   - u: receives the UID.
//
// Returns true if tok is a byte sequence of 8 bytes, the length of a
// UID, and false otherwise.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding"; §3.2.5.1.
func uid8(tok stream.RawToken, u *[8]byte) bool {
	b, ok := tok.Value.([]byte)
	if !ok || len(b) != len(u) {
		return false
	}
	copy(u[:], b)
	return true
}
