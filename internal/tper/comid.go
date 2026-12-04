package tper

import (
	"fmt"
	"slices"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/comid"
)

// comIDState is the state that the TPer keeps for a statically allocated
// ComID.
//
// Ref: Core Spec §3.3.4.7 "Communication Layer Commands"; §3.3.10.4
// "State Transition Diagram"; §5.2.2.4.1.
type comIDState struct {
	// response is the encoded response to the latest HANDLE_COMID_REQUEST
	// on the ComID, which GET_COMID_RESPONSE returns, or nil if there is
	// none.
	response []byte
	// clearOnRead marks a response that is cleared once the host has
	// retrieved it entirely, as the response to STACK_RESET is.
	clearOnRead bool
	// pending is the response ComPacket on security protocol 0x01 that
	// the host has not retrieved yet, or nil. The synchronous protocol of
	// the ComID awaits an IF-RECV while there is one, and an IF-SEND
	// otherwise.
	pending []byte
	// host holds the host's communication properties on the ComID.
	host hostProperties
}

// newComIDState returns the state of a statically allocated ComID after
// a power cycle.
//
// Returns a state without responses, whose synchronous protocol awaits
// an IF-SEND and which assumes the initial host properties.
//
// Ref: Core Spec §3.3.10.6 S0:S1; §5.2.2.4.4.
func newComIDState() comIDState {
	return comIDState{host: initialHostProperties()}
}

// resetStack resets the synchronous protocol stack of a ComID, as a
// STACK_RESET does.
//
// Parameters:
//   - comID: the ComID.
//   - st: the state of the ComID.
//
// The open sessions of the ComID are aborted without a CloseSession, the
// pending response is dropped, so that the ComID awaits an IF-SEND, and
// the host properties return to the initial assumptions. The response to
// ComID management requests stays.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.3.4.7.5 items 1, 4, 6 and 7; §3.3.10.6 S3:S1 b;
// §5.2.2.4.5.
func (t *TPer) resetStack(comID uint16, st *comIDState) {
	for _, s := range slices.Clone(t.sessions) {
		if s.comID == comID {
			t.closeSession(s)
		}
	}
	st.pending = nil
	st.host = initialHostProperties()
}

// staticComID returns the state of a statically allocated ComID.
//
// Parameters:
//   - comID: the ComID.
//
// Returns the state and true, or nil and false if comID is not one of the
// ComIDs that the profile allocates statically.
//
// The caller holds t.mu.
func (t *TPer) staticComID(comID uint16) (*comIDState, bool) {
	i := int(comID) - int(t.profile.BaseComID)
	if i < 0 || i >= len(t.comIDs) {
		return nil, false
	}
	return &t.comIDs[i], true
}

// extendedComIDState returns the state of an Extended ComID.
//
// Parameters:
//   - e: the Extended ComID.
//
// Returns Associated for a statically allocated ComID with the extension
// 0x0000 and an open session, Issued for one without, and Invalid for
// every other Extended ComID.
//
// Statically allocated ComIDs are always active and have the extension
// 0x0000 (Pyrite SSC §3.3.3). An active ComID is Associated while a
// session is open on it, and Issued otherwise. The TPer issues no other
// ComIDs, so any other Extended ComID has not been issued since the last
// reset, which makes it Invalid.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.3.3, §3.3.3.1; Pyrite SSC v2.01 §3.3.3.
func (t *TPer) extendedComIDState(e comid.ExtendedComID) comid.State {
	if _, ok := t.staticComID(e.ComID); !ok || e.Extension != 0x0000 {
		return comid.StateInvalid
	}
	if slices.ContainsFunc(t.sessions, func(s *session) bool { return s.comID == e.ComID }) {
		return comid.StateAssociated
	}
	return comid.StateIssued
}

// handleComIDRequest processes a HANDLE_COMID_REQUEST on a statically
// allocated ComID and keeps its response for GET_COMID_RESPONSE.
//
// Parameters:
//   - comID: the ComID of the IF-SEND.
//   - st: the state of that ComID.
//   - data: the payload of the IF-SEND.
//
// Returns nil once the request is processed, an error wrapping
// ErrInvalidTransferLength if data is shorter than the 8 bytes of a
// request, or an error of go-tcg-storage's encoders, which would be a bug.
//
// The request concerns the Extended ComID in its payload, which need not
// be the ComID of the IF-SEND: VERIFY_COMID_VALID reports the state of
// that Extended ComID, and STACK_RESET resets its synchronous protocol
// stack if it is active and fails otherwise. A request code the TPer does
// not know is an error in the payload, answered with "No Response
// Available".
//
// Ref: Core Spec §3.3.4.7.1; §3.3.4.7.3, Table 31; §3.3.4.7.4,
// Tables 32 and 33; §3.3.4.7.5, Tables 35 and 36.
func (t *TPer) handleComIDRequest(comID uint16, st *comIDState, data []byte) error {
	var req comid.Request
	if err := req.UnmarshalBinary(data); err != nil {
		return fmt.Errorf("%w: HANDLE_COMID_REQUEST of %d bytes", ErrInvalidTransferLength, len(data))
	}

	resp := comid.Response{ExtendedComID: req.ExtendedComID, Code: req.Code}
	clearOnRead := false
	var err error
	switch req.Code {
	case comid.RequestVerifyComIDValid:
		// The TPer has no real-time clock, so all times are zero.
		resp.Data, err = comid.VerifyComIDValid{State: t.extendedComIDState(req.ExtendedComID)}.MarshalBinary()
	case comid.RequestStackReset:
		status := comid.StackResetFailure
		if t.extendedComIDState(req.ExtendedComID) != comid.StateInvalid {
			target, _ := t.staticComID(req.ExtendedComID.ComID)
			t.resetStack(req.ExtendedComID.ComID, target)
			status = comid.StackResetSuccess
		}
		resp.Data, err = status.MarshalBinary()
		clearOnRead = true
	default:
		resp = comid.Response{ExtendedComID: comid.ExtendedComID{ComID: comID}}
	}
	if err != nil {
		return fmt.Errorf("tper: encode the %v response: %w", req.Code, err)
	}

	b, err := resp.MarshalBinary()
	if err != nil {
		return fmt.Errorf("tper: encode the %v response: %w", req.Code, err)
	}
	st.response, st.clearOnRead = b, clearOnRead
	return nil
}

// getComIDResponse answers a GET_COMID_RESPONSE on a statically allocated
// ComID.
//
// Parameters:
//   - st: the state of the ComID.
//   - allocLen: the allocation length of the IF-RECV.
//
// Returns the response to the latest HANDLE_COMID_REQUEST, or "No
// Response Available" with all fields zero if there is none, or an error
// of go-tcg-storage's encoder, which would be a bug. The caller truncates
// the response to the allocation length.
//
// The response to STACK_RESET is cleared once the host has retrieved it
// entirely; other responses stay until the next request, so that
// consecutive GET_COMID_RESPONSE commands return the same data.
//
// Ref: Core Spec §3.3.4.7, §3.3.4.7.2; §3.3.4.7.3, Table 31; §3.3.4.7.5.
func (t *TPer) getComIDResponse(st *comIDState, allocLen uint32) ([]byte, error) {
	resp := st.response
	if resp == nil {
		var err error
		if resp, err = (comid.Response{}).MarshalBinary(); err != nil {
			return nil, fmt.Errorf("tper: encode No Response Available: %w", err)
		}
	}
	if st.clearOnRead && uint64(allocLen) >= uint64(len(resp)) {
		st.response, st.clearOnRead = nil, false
	}
	return resp, nil
}
