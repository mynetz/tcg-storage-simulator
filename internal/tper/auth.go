package tper

import (
	"bytes"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// maxAuthentications is the number of authorities that a session can have
// authenticated at a time, Anybody included: the minimum that Pyrite
// allows, which Properties reports as MaxAuthentications.
const maxAuthentications = 2 // Ref: Core Spec §5.2.2.2, Table 167; Pyrite SSC v2.01 §4.1.1.1, Table 15

// authResult is the outcome of an attempt to authenticate an authority.
type authResult int

const (
	// authSucceeded: the authority is authenticated.
	authSucceeded authResult = iota
	// authFailed: the authority exists but is not authenticated, for
	// example because the password is wrong or the authority disabled.
	authFailed
	// authLockedOut: the credential has as many failed attempts as its
	// TryLimit allows.
	authLockedOut
	// authInvalid: the authority does not exist, is a class, or does not
	// take the proof that the host gave.
	authInvalid
)

// authenticate attempts to authenticate an authority of an SP.
//
// Parameters:
//   - sp: the SP.
//   - a: the authority.
//   - proof: the password, or nil if the host gave none, which counts as
//     an empty password.
//   - room: whether the session can authenticate one more authority.
//
// Returns the outcome. In this order:
//   - An authority that the SP's Authority table does not have, a class,
//     and a proof for an authority that takes no password, are invalid.
//   - Anybody is always authenticated.
//   - A credential whose Tries have reached a TryLimit other than 0 is
//     locked out, and Tries stays as it is.
//   - Without room in the session, a disabled authority, and an authority
//     whose credential is no C_PIN object or whose operation the TPer
//     does not support, the attempt fails.
//   - A wrong password fails, and Tries counts it unless TryLimit is 0.
//     The right one succeeds and resets Tries to 0.
//
// Authorities whose operation is None need no password. Only Password
// and None are supported, as Pyrite requires only password authorities
// (Pyrite SSC §2.4).
//
// Ref: Core Spec §3.4.2.2; §5.3.4.1.1.2; §5.3.4.1.2.1; §5.3.4.1.3;
// §5.3.4.1.4; §5.3.4.1.14.1; Pyrite SSC v2.01 §2.4.
func (sp *securityProvider) authenticate(a uid.AuthorityObjectUID, proof []byte, room bool) authResult {
	r := sp.table(uid.AuthorityTable).row(a)
	if r == nil || r.cells[schema.AuthorityIsClass] == boolean(true) {
		return authInvalid
	}
	op := schema.AuthMethod(r.cells[schema.AuthorityOperation].(uint64))
	switch {
	case a == uid.AuthorityAnybody:
		return authSucceeded
	case op != schema.AuthMethodPassword && proof != nil:
		return authInvalid
	}
	var cred *row
	if op == schema.AuthMethodPassword {
		cred = sp.table(uid.Admin_C_PINTable).row([8]byte(r.cells[schema.AuthorityCredential].([]byte)))
	}
	if cred != nil {
		tryLimit, tries := cred.cells[schema.CPINTryLimit].(uint64), cred.cells[schema.CPINTries].(uint64)
		if tryLimit != 0 && tries >= tryLimit {
			return authLockedOut
		}
	}
	switch {
	case !room, r.cells[schema.AuthorityEnabled] != boolean(true):
		return authFailed
	case op == schema.AuthMethodNone:
		return authSucceeded
	case cred == nil:
		return authFailed
	case !bytes.Equal(proof, cred.cells[schema.CPINPIN].([]byte)):
		if tryLimit := cred.cells[schema.CPINTryLimit].(uint64); tryLimit != 0 {
			cred.cells[schema.CPINTries] = cred.cells[schema.CPINTries].(uint64) + 1
		}
		return authFailed
	}
	cred.cells[schema.CPINTries] = uint64(0)
	return authSucceeded
}

// authenticateMethod runs Authenticate on the SP, which authenticates an
// authority within a session.
//
// Parameters:
//   - s: the session.
//   - c: the call, which the session may invoke.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Authenticate takes the authority and, optionally, its password as the
// Proof. It returns True once the authority is authenticated in the
// session, as it is from then on, and False if the attempt failed. It
// fails with INVALID_PARAMETER for malformed parameters and for an
// authority that is invalid, and with AUTHORITY_LOCKED_OUT for a locked
// credential, as the TCG test cases expect of StartSession. Anybody
// counts against MaxAuthentications, so a session can authenticate one
// more authority. Authenticating an authority again needs no room and
// leaves the session as it is if the attempt fails.
//
// The caller holds t.mu.
//
// Ref: Core Spec §5.1.5.15; §5.3.3.12 "Authenticate"; §5.3.4.1.2.1;
// §5.3.4.1.14; Pyrite SSC v2.01 §4.2.1.4. TCG Storage Opal Family Test
// Cases v1.02, SPF-03, SPF-13.
func (t *TPer) authenticateMethod(s *session, c call) ([]byte, error) {
	if len(c.params) < 1 || len(c.params) > 2 {
		return methodResponse(method.StatusInvalidParameter)
	}
	a, isBytes := c.params[0].([]byte)
	if !isBytes || len(a) != len(uid.AuthorityObjectUID{}) {
		return methodResponse(method.StatusInvalidParameter)
	}
	var proof []byte
	if len(c.params) == 2 {
		nv, isNamed := c.params[1].(named)
		p, isBytes := nv.value.([]byte)
		if !isNamed || nv.name != uint64(method.AuthenticateProof) || !isBytes {
			return methodResponse(method.StatusInvalidParameter)
		}
		proof = p
	}
	authority := uid.AuthorityObjectUID(a)
	known := slices.Contains(s.authorities, authority)
	room := known || 1+len(s.authorities) < maxAuthentications
	var success bool
	switch s.sp.authenticate(authority, proof, room) {
	case authInvalid:
		return methodResponse(method.StatusInvalidParameter)
	case authLockedOut:
		return methodResponse(method.StatusAuthorityLockedOut)
	case authSucceeded:
		success = true
		if !known && authority != uid.AuthorityAnybody {
			s.authorities = append(s.authorities, authority)
		}
	}
	r := method.NewMethodResponse()
	r.UInt(uint(boolean(success)))
	return methodResult(r)
}
