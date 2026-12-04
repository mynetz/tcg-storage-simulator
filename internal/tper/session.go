package tper

import (
	"errors"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// sessionManager runs the Session Manager method in the data of a Data
// SubPacket on the control session of a ComID.
//
// Parameters:
//   - st: the state of the ComID.
//   - data: the data of the SubPacket.
//
// Returns the tokens of the response, nil if the TPer sends none, or an
// error of go-tcg-storage's encoder, which would be a bug.
//
// The TPer discards data with a token that it cannot decode or does not
// support (Pyrite SSC §3.3.4.1.3), and ignores the payloads in which
// parseCall finds no method call. It also ignores the methods it does not
// recognize, because outside regular sessions they get no response (Core
// Spec §3.2.4.2): the calls that do not invoke the Session Manager, and
// every Session Manager method but Properties until sessions exist. A
// Properties call that the host aborts gets the host's status back
// (§3.2.4.2), and one with an unexpected token in its parameters fails
// with INVALID_PARAMETER (§3.2.2.4.2).
//
// Ref: Core Spec §3.2.4.2 "Method Encoding"; §5.2.1; Pyrite SSC v2.01
// §3.3.4.1.3; §4.1.1.
func (t *TPer) sessionManager(st *comIDState, data []byte) ([]byte, error) {
	toks, ok := payloadTokens(data)
	if !ok {
		return nil, nil
	}
	c, err := parseCall(toks)
	if errors.Is(err, errNoCall) || c.invokingID != [8]byte(uid.InvokeIDSMU) {
		return nil, nil
	}
	switch uid.MethodID(c.methodID) {
	case uid.MethodIDSMProperties:
		switch {
		case c.status != uint64(method.StatusSuccess):
			return propertiesFailure(method.Status(c.status))
		case err != nil:
			return propertiesFailure(method.StatusInvalidParameter)
		}
		return t.properties(st, c.params)
	default:
		return nil, nil
	}
}
