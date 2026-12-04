package tper

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// firstTSN is the first TPer session number that the TPer assigns to a
// regular session. Smaller numbers are reserved for special sessions,
// such as the control session with TSN 0.
const firstTSN uint32 = 4096 // Ref: Core Spec §3.3.7.1.1

// maxSessions is the number of sessions that the TPer supports at a time,
// across all ComIDs: the minimum that Pyrite allows, which Properties
// reports as MaxSessions.
const maxSessions = 1 // Ref: Core Spec §5.2.2.2, Table 167; Pyrite SSC v2.01 §4.1.1.1, Table 15

// session is an open regular session.
//
// Ref: Core Spec §3.3.7.1 "Sessions".
type session struct {
	// comID is the ComID that the session was started on. The Packets of
	// the session travel on that ComID only.
	comID uint16
	// tsn and hsn are the TPer and host session numbers, which the
	// Packets of the session carry.
	tsn, hsn uint32
	// sp is the SP that the session is open to.
	sp *securityProvider
	// authorities holds the individual authorities that the session has
	// authenticated, besides Anybody, which every session has.
	authorities []uid.AuthorityObjectUID
}

// sessionManager runs the Session Manager method in the data of a Data
// SubPacket on the control session of a ComID.
//
// Parameters:
//   - comID: the ComID.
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
// the Session Manager methods other than Properties and StartSession,
// which only the TPer sends or which Pyrite does not require. A
// Properties call that the host aborts gets the host's status back
// (§3.2.4.2), and one with an unexpected token in its parameters fails
// with INVALID_PARAMETER (§3.2.2.4.2).
//
// Ref: Core Spec §3.2.4.2 "Method Encoding"; §5.2.1; Pyrite SSC v2.01
// §3.3.4.1.3; §4.1.1.
func (t *TPer) sessionManager(comID uint16, st *comIDState, data []byte) ([]byte, error) {
	toks, ok := payloadTokens(data)
	if !ok {
		return nil, nil
	}
	c, err := parseCall(toks)
	if errors.Is(err, errNoCall) || errors.Is(err, errHeader) || c.invokingID != [8]byte(uid.InvokeIDSMU) {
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
	case uid.MethodIDSMStartSession:
		if err != nil {
			// The parameters, the HostSessionID among them, do not
			// parse, so the TPer cannot answer the call (§3.2.4.2).
			return nil, nil
		}
		return t.startSession(comID, c)
	default:
		return nil, nil
	}
}

// startSessionArgs are the parameters of a StartSession call.
//
// Ref: Core Spec §5.2.3.1 "StartSession".
type startSessionArgs struct {
	// spid names the SP to open the session to.
	spid uid.SPID
	// write is true for a read-write session and false for a read-only
	// one.
	write bool
	// authority is the HostSigningAuthority, or nil if the call names
	// none.
	authority *uid.AuthorityObjectUID
	// challenge is the HostChallenge, or nil if the call has none.
	challenge []byte
}

// startSession runs StartSession, which opens a regular session.
//
// Parameters:
//   - comID: the ComID that the session is started on.
//   - c: the call.
//
// Returns the tokens of the SyncSession that answers the call, nil if the
// TPer ignores the call, or an error of go-tcg-storage's encoder, which
// would be a bug.
//
// The TPer ignores a call without a HostSessionID of type uinteger, as it
// may (Core Spec §3.2.4.2), because it cannot name the host's session in
// an answer. It answers any other call with SyncSession: with the
// HostSessionID and the TSN of the new session, or with a TSN of 0 and
// the status of the failure (§5.3.4.1.5). A call that the host aborts
// fails with the host's status (§3.2.4.2).
//
// Ref: Core Spec §5.2.3.1, §5.2.3.2; §5.3.4.1.5; Pyrite SSC v2.01
// §4.1.1.2, §4.1.1.3.
func (t *TPer) startSession(comID uint16, c call) ([]byte, error) {
	if len(c.params) == 0 {
		return nil, nil
	}
	hsn, ok := c.params[0].(uint64)
	if !ok {
		return nil, nil
	}
	if c.status != uint64(method.StatusSuccess) {
		return syncSession(hsn, 0, method.Status(c.status))
	}
	args, status := parseStartSession(c.params)
	if status == method.StatusSuccess {
		status = t.admitSession(args)
	}
	if status != method.StatusSuccess {
		return syncSession(hsn, 0, status)
	}
	s := &session{comID: comID, tsn: t.newTSN(comID), hsn: uint32(hsn), sp: t.findSP(args.spid)}
	if args.authority != nil && *args.authority != uid.AuthorityAnybody {
		s.authorities = []uid.AuthorityObjectUID{*args.authority}
	}
	t.sessions = append(t.sessions, s)
	return syncSession(hsn, s.tsn, method.StatusSuccess)
}

// parseStartSession reads the parameters of a StartSession call.
//
// Parameters:
//   - params: the parameters, whose first is a HostSessionID of type
//     uinteger.
//
// Returns the parameters and SUCCESS, or INVALID_PARAMETER if a parameter
// is missing, is of the wrong type or appears twice, or is one that the
// TPer does not support.
//
// The TPer supports the parameters that Pyrite requires: the required
// HostSessionID, SPID and Write, and the optional HostChallenge and
// HostSigningAuthority. The other optional parameters fail. A TPer
// without session and transmission timeouts cannot honour a
// SessionTimeout or TransTimeout, the call fails if it cannot (Core Spec
// §5.2.3.1), and the parameters for secure messaging, signing certificates
// and credit belong to capabilities that the TPer lacks. A HostSessionID
// must fit the 4 bytes of the HSN in the Packet header.
//
// Ref: Core Spec §3.2.4.1; §5.2.3.1; §3.2.3.3, Table 18; Pyrite SSC v2.01
// §4.1.1.2.
func parseStartSession(params list) (startSessionArgs, method.Status) {
	var args startSessionArgs
	if len(params) < 3 {
		return args, method.StatusInvalidParameter
	}
	hsn, hsnIsUint := params[0].(uint64)
	spid, isBytes := params[1].([]byte)
	write, isUint := params[2].(uint64)
	if !hsnIsUint || hsn > math.MaxUint32 || !isBytes || len(spid) != len(args.spid) || !isUint || write > 1 {
		return args, method.StatusInvalidParameter
	}
	args.spid = uid.SPID(spid)
	args.write = write == 1

	for _, p := range params[3:] {
		n, ok := p.(named)
		name, isUint := n.name.(uint64)
		if !ok || !isUint {
			return args, method.StatusInvalidParameter
		}
		switch name {
		case method.StartSessionHostChallenge:
			challenge, isBytes := n.value.([]byte)
			if !isBytes || args.challenge != nil {
				return args, method.StatusInvalidParameter
			}
			args.challenge = challenge
		case method.StartSessionHostSigningAuthority:
			authority, isBytes := n.value.([]byte)
			if !isBytes || len(authority) != len(uid.AuthorityObjectUID{}) || args.authority != nil {
				return args, method.StatusInvalidParameter
			}
			a := uid.AuthorityObjectUID(authority)
			args.authority = &a
		default:
			return args, method.StatusInvalidParameter
		}
	}
	return args, method.StatusSuccess
}

// admitSession decides whether a session can be opened.
//
// Parameters:
//   - args: the parameters of the StartSession call.
//
// Returns SUCCESS if the session can be opened, or the status with which
// StartSession fails.
//
// The TPer checks, in this order:
//   - A read-only session fails with INVALID_PARAMETER: the TPer does not
//     support them, as Pyrite permits (Write = False is (N)), and omits
//     MaxReadSessions from its properties.
//   - A SPID that names no SP, or an SP in the Manufactured-Inactive
//     state, fails with INVALID_PARAMETER. Sessions cannot be opened to
//     such an SP; Pyrite names no status, and the TCG test cases expect
//     INVALID_PARAMETER (Opal Family Test Cases v1.02, ETC-20).
//   - A session while maxSessions are open fails with
//     NO_SESSIONS_AVAILABLE.
//   - The HostSigningAuthority is authenticated with the HostChallenge as
//     its password. An authority that the SP does not have, or a class,
//     fails with INVALID_PARAMETER; a locked-out credential with
//     AUTHORITY_LOCKED_OUT, which the TCG test case SPF-03 expects; and a
//     wrong password or a disabled authority with NOT_AUTHORIZED. Anybody
//     needs no password, and the TPer ignores a HostChallenge for it, or
//     without a HostSigningAuthority (Core Spec §5.3.4.1.2.1).
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.3.7.1; §5.1.5.2, §5.1.5.7, §5.1.5.11, §5.1.5.15;
// §5.2.3.1; §5.3.4.1.4; §5.3.4.1.5; §5.3.4.1.10; Pyrite SSC v2.01
// §4.1.1.2; §5.2.2.1.
func (t *TPer) admitSession(args startSessionArgs) method.Status {
	sp := t.findSP(args.spid)
	switch {
	case !args.write:
		return method.StatusInvalidParameter
	case sp == nil || t.lifeCycle(sp) != schema.LifeCycleStateManufactured:
		return method.StatusInvalidParameter
	case len(t.sessions) >= maxSessions:
		return method.StatusNoSessionsAvailable
	case args.authority == nil:
		return method.StatusSuccess
	}
	switch sp.authenticate(*args.authority, args.challenge, true) {
	case authInvalid:
		return method.StatusInvalidParameter
	case authLockedOut:
		return method.StatusAuthorityLockedOut
	case authFailed:
		return method.StatusNotAuthorized
	}
	return method.StatusSuccess
}

// syncSession encodes the SyncSession that answers StartSession.
//
// Parameters:
//   - hsn: the HostSessionID of the StartSession call.
//   - tsn: the TPer session number of the new session, or 0 if
//     StartSession fails.
//   - status: the status of StartSession.
//
// Returns the tokens of the SyncSession call, or an error of
// go-tcg-storage's encoder, which would be a bug.
//
// SyncSession carries only the HostSessionID and the SPSessionID: Pyrite
// requires no other parameter, and a SyncSession that reports a failure
// carries no other (Core Spec §5.3.4.1.5). The specifications give no
// SPSessionID for a failure; it is 0, which names no regular session.
//
// Ref: Core Spec §5.2.3.2 "SyncSession"; §5.3.4.1.5; Pyrite SSC v2.01
// §4.1.1.3.
func syncSession(hsn uint64, tsn uint32, status method.Status) ([]byte, error) {
	mc := method.NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMSyncSession, 0)
	mc.UInt(uint(hsn))
	mc.UInt(uint(tsn))
	return marshalResponse(mc, status)
}

// sessionData runs the data of a Data SubPacket in a regular session.
//
// Parameters:
//   - s: the session.
//   - data: the data of the SubPacket.
//
// Returns the tokens of the reply, nil if the TPer sends none; whether the
// TPer aborts the session; and an error of go-tcg-storage's encoder, which
// would be a bug.
//
// The data holds a method, End of Session, or a method followed by End of
// Session. The TPer answers every method within a session (Core Spec
// §3.2.4.2): a method whose header holds an unexpected token fails with
// NOT_AUTHORIZED and an empty result list (§3.2.2.4.2 item 3), a method
// whose parameters hold one fails with INVALID_PARAMETER (item 4), and a
// method that the host aborts fails with the host's status. As the TPer
// cannot tell where a method with a broken header ends, it ignores the
// rest of the data then. End of Session ends the session successfully:
// the TPer answers with an End of Session token of its own, after the
// response to the method if there is one, and releases the session
// (§3.3.7.1.5). It ignores the tokens after End of Session
// (§3.2.2.3.4).
//
// The TPer aborts the session over any other data: a token that it does
// not support or that is invalid (§3.2.2.4.1; Pyrite SSC §3.3.4.1), an
// unexpected token outside a method or in its status list (§3.2.2.4.2
// items 2 and 5), a method that ends early, as methods do not span
// ComPackets (§3.3.10.3 a) and End of Session within a method is a fatal
// error (§3.3.7.1.5), and tokens after a method other than End of
// Session, which include a second method beyond the TPer's MaxMethods of
// 1 (§5.2.2.4.1.7). In the last case, the reply is the method's response,
// which the TPer sends as it must (§3.2.2.4).
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.2.3.3.3 "End of Session"; §3.2.2.4; §3.2.4.2;
// §3.3.7.1.5 "Ending Sessions"; Pyrite SSC v2.01 §3.3.4.1.3.
func (t *TPer) sessionData(s *session, data []byte) ([]byte, bool, error) {
	toks, ok := sessionTokens(data)
	switch {
	case !ok:
		return nil, true, nil
	case len(toks) == 0:
		return nil, false, nil
	case isEndOfSession(toks[0]):
		t.closeSession(s)
		return stream.Token(stream.EndOfSession), false, nil
	}
	c, err := parseCall(toks)
	var resp []byte
	switch {
	case errors.Is(err, errHeader):
		resp, err = methodResponse(method.StatusNotAuthorized)
		return resp, false, err
	case errors.Is(err, errNoCall):
		return nil, true, nil
	case c.status != uint64(method.StatusSuccess):
		resp, err = methodResponse(method.Status(c.status))
	case err != nil:
		resp, err = methodResponse(method.StatusInvalidParameter)
	default:
		resp, err = t.sessionMethod(s, c)
	}
	switch {
	case err != nil:
		return nil, false, err
	case c.end == len(toks):
		return resp, false, nil
	case isEndOfSession(toks[c.end]):
		t.closeSession(s)
		return append(resp, stream.Token(stream.EndOfSession)...), false, nil
	default:
		return resp, true, nil
	}
}

// sessionMethod runs a method that the host invokes within a session.
//
// Parameters:
//   - s: the session.
//   - c: the call.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// A method fails with NOT_AUTHORIZED and an empty result list unless the
// SP's AccessControl table permits it to the session, whatever its
// parameters: the AccessControl table has no association for methods
// that the SP does not have, nor for objects that do not exist (TCG
// Storage Opal Family Test Cases v1.02, ETC-10, ETC-11). GetACL, which
// has no association, checks the access control of the association that
// it reads. A method that the SP permits but the TPer does not implement
// yet fails with NOT_AUTHORIZED as well.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.4.2; §5.1.5.2 "NOT_AUTHORIZED"; §5.3.4.3.
func (t *TPer) sessionMethod(s *session, c call) ([]byte, error) {
	methodID := uid.MethodID(c.methodID)
	if methodID == uid.OpalGetACL {
		return t.getACL(s, c)
	}
	g, ok := t.authorize(s, c.invokingID, methodID)
	if !ok {
		return methodResponse(method.StatusNotAuthorized)
	}
	switch methodID {
	case uid.OpalGet:
		return t.get(s, c, g)
	case uid.OpalSet:
		return t.set(s, c, g)
	case uid.OpalNext:
		return t.next(s, c)
	case uid.OpalAuthenticate:
		return t.authenticateMethod(s, c)
	case uid.OpalRandom:
		return t.randomMethod(c)
	default:
		return methodResponse(method.StatusNotAuthorized)
	}
}

// methodResponse encodes the response to a method invoked within a
// session that returns no results.
//
// Parameters:
//   - status: the status of the method.
//
// Returns the tokens of the response: an empty result list, End of Data
// and the status list; or an error of go-tcg-storage's encoder, which
// would be a bug.
//
// Ref: Core Spec §3.2.4.2 "Method Encoding".
func methodResponse(status method.Status) ([]byte, error) {
	b, err := method.NewMethodResponse().MarshalBinaryWithStatus(status)
	if err != nil {
		return nil, fmt.Errorf("tper: encode a method response: %w", err)
	}
	return b, nil
}

// closeSession releases an open session, so that its TSN and the
// resources of the TPer are free for other sessions.
//
// Parameters:
//   - s: the session.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.3.7.1.5 "Ending Sessions".
func (t *TPer) closeSession(s *session) {
	t.sessions = slices.DeleteFunc(t.sessions, func(o *session) bool { return o == s })
}

// newTSN assigns a TPer session number to a new session.
//
// Parameters:
//   - comID: the ComID of the session.
//
// Returns the next number from firstTSN on that no open session on the
// ComID has. After the largest number, the numbering starts again at
// firstTSN.
//
// TSNs must differ between the sessions of a ComID only, but the TPer
// counts across all ComIDs.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.3.7.1.1 "Regular Sessions".
func (t *TPer) newTSN(comID uint16) uint32 {
	for {
		tsn := t.nextTSN
		t.nextTSN++
		if t.nextTSN == 0 {
			t.nextTSN = firstTSN
		}
		if t.findSession(comID, tsn) == nil {
			return tsn
		}
	}
}

// findSession returns the open session on a ComID that has a TPer
// session number.
//
// Parameters:
//   - comID: the ComID.
//   - tsn: the TPer session number.
//
// Returns the session, or nil if no open session on the ComID has the
// number.
//
// The caller holds t.mu.
func (t *TPer) findSession(comID uint16, tsn uint32) *session {
	for _, s := range t.sessions {
		if s.comID == comID && s.tsn == tsn {
			return s
		}
	}
	return nil
}
