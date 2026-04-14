package method

import (
	"fmt"

	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// Call is a parsed method invocation extracted from a token stream.
//
// Reference: Core Spec §3.2.4.1 "Method Syntax" and §3.2.4.2
// "Method Encoding".
type Call struct {
	InvokingUID uid.UID
	MethodUID   uid.UID
	Args        []stream.Token // tokens between the parameter StartList/EndList
}

// ParseCall extracts the first method call from tokens. It expects
// the sequence: Call, <InvokingUID>, <MethodUID>, StartList, …args…,
// EndList, EndOfData, <status list>.
//
// Returns the Call, the index of the token after EndOfData, and any
// parse error. A parse error produces INVALID_PARAMETER.
func ParseCall(tokens []stream.Token) (Call, int, error) {
	if len(tokens) == 0 {
		return Call{}, 0, fmt.Errorf("method: empty token stream")
	}
	i := 0

	// Skip empty atoms.
	for i < len(tokens) && tokens[i].Kind == stream.KindEmpty {
		i++
	}

	if i >= len(tokens) || tokens[i].Kind != stream.KindCall {
		return Call{}, 0, fmt.Errorf("method: expected Call token at %d", i)
	}
	i++

	if i >= len(tokens) || tokens[i].Kind != stream.KindBytes || len(tokens[i].Data) != uid.Size {
		return Call{}, 0, fmt.Errorf("method: expected InvokingUID bytes at %d", i)
	}
	invUID, _ := uid.FromBytes(tokens[i].Data)
	i++

	if i >= len(tokens) || tokens[i].Kind != stream.KindBytes || len(tokens[i].Data) != uid.Size {
		return Call{}, 0, fmt.Errorf("method: expected MethodUID bytes at %d", i)
	}
	methUID, _ := uid.FromBytes(tokens[i].Data)
	i++

	if i >= len(tokens) || tokens[i].Kind != stream.KindStartList {
		return Call{}, 0, fmt.Errorf("method: expected StartList at %d", i)
	}
	i++

	// Collect args until EndList.
	depth := 1
	argStart := i
	for i < len(tokens) && depth > 0 {
		switch tokens[i].Kind {
		case stream.KindStartList:
			depth++
		case stream.KindEndList:
			depth--
		}
		if depth > 0 {
			i++
		}
	}
	if depth != 0 {
		return Call{}, 0, fmt.Errorf("method: unbalanced list")
	}
	args := tokens[argStart:i]
	i++ // consume the final EndList

	// Expect EndOfData.
	if i >= len(tokens) || tokens[i].Kind != stream.KindEndOfData {
		return Call{}, 0, fmt.Errorf("method: expected EndOfData at %d", i)
	}
	i++

	// Skip the status list: StartList, 3 uints, EndList.
	if i < len(tokens) && tokens[i].Kind == stream.KindStartList {
		for i < len(tokens) && tokens[i].Kind != stream.KindEndList {
			i++
		}
		if i < len(tokens) {
			i++ // consume EndList
		}
	}

	return Call{InvokingUID: invUID, MethodUID: methUID, Args: args}, i, nil
}

// BuildResponse wraps result tokens and a status code into the full
// method-response token sequence per §3.2.4.1:
//
//	Call <InvokingUID> <MethodUID>
//	StartList <results…> EndList
//	EndOfData
//	StartList <status> 0 0 EndList
//
// Reference: Core Spec §3.2.4.1 "Method Syntax".
func BuildResponse(invoking, method uid.UID, results []stream.Token, status StatusCode) []byte {
	var buf []byte
	buf = stream.EncodeCall(buf)
	buf = stream.EncodeBytes(buf, invoking.Bytes())
	buf = stream.EncodeBytes(buf, method.Bytes())
	buf = stream.EncodeStartList(buf)
	for _, tok := range results {
		buf = stream.EncodeToken(buf, tok)
	}
	buf = stream.EncodeEndList(buf)
	buf = stream.EncodeEndOfData(buf)
	buf = stream.EncodeStartList(buf)
	buf = stream.EncodeUint(buf, uint64(status))
	buf = stream.EncodeUint(buf, 0)
	buf = stream.EncodeUint(buf, 0)
	buf = stream.EncodeEndList(buf)
	return buf
}

// BuildErrorResponse is a shorthand for BuildResponse with no result
// tokens and the given status.
func BuildErrorResponse(invoking, method uid.UID, status tpertable.StatusCode) []byte {
	return BuildResponse(invoking, method, nil, status)
}
