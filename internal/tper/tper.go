package tper

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// ProtocolTCG is the security protocol that carries Level 0 Discovery and
// ComPackets.
//
// go-tcg-storage defines the security protocols as drive.SecurityProtocol,
// but its pkg/drive also holds OS-specific drivers, which the portable core
// does not import.
const ProtocolTCG uint8 = 0x01 // Ref: Core Spec §3.3, Table 25

// ProtocolTPer is the security protocol of the TPer and communication
// layers, which carries ComID management.
const ProtocolTPer uint8 = 0x02 // Ref: Core Spec §3.3, Table 25; §3.3.4.3

// comIDLevel0Discovery is the ComID that Level 0 Discovery uses.
const comIDLevel0Discovery uint16 = 0x0001 // Ref: Core Spec §3.3.3, Table 26

// TPer is the core of a simulated drive.
//
// A TPer is safe for concurrent use. One mutex guards its state, and every
// command runs to completion under it, so commands complete in the order
// they arrive, as the interface requires (SIIS v1.20 §4.7.1).
type TPer struct {
	profile Profile
	// random is the source of random bytes.
	random io.Reader

	mu sync.Mutex
	// comIDs holds the state of the statically allocated ComIDs, indexed
	// by ComID minus the base ComID.
	comIDs []comIDState
	// sps holds the SPs of the TPer.
	sps []*securityProvider
	// sessions holds the open regular sessions, at most maxSessions.
	sessions []*session
	// nextTSN is the TPer session number for the next session.
	nextTSN uint32
}

// New returns a TPer with the given profile, in its factory state.
//
// Parameters:
//   - p: the profile of the drive; see Pyrite for the default.
//   - random: the source of the random bytes that the Random method
//     returns, such as crypto/rand.Reader. The core takes it from the front
//     end, so that it stays deterministic in tests.
//
// Returns the TPer, an error wrapping ErrInvalidProfile if p violates the
// SSC, or an error if random is nil.
func New(p Profile, random io.Reader) (*TPer, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if random == nil {
		return nil, errors.New("tper: no source of randomness")
	}
	t := &TPer{
		profile: p,
		random:  random,
		comIDs:  make([]comIDState, p.NumComIDs),
		sps:     factorySPs(p),
		nextTSN: firstTSN,
	}
	for i := range t.comIDs {
		t.comIDs[i] = newComIDState()
	}
	return t, nil
}

// Protocols returns the security protocols the core implements, in
// ascending order.
//
// Returns a new slice on every call. Front ends add security protocol
// 0x00, which they answer themselves, to build the supported security
// protocol list.
func (t *TPer) Protocols() []uint8 {
	return []uint8{ProtocolTCG, ProtocolTPer}
}

// SSC returns the Level 0 Discovery feature code of the Security
// Subsystem Class that the TPer implements.
//
// Returns feature.CodePyriteV2, the code of the Pyrite SSC V2.00 feature
// descriptor, because profiles describe Pyrite SSC 2.01 drives. Front ends
// that report the SSC to their peers, such as the socket server in its
// HELLO reply, ask the core instead of parsing Level 0 Discovery.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
func (t *TPer) SSC() feature.FeatureCode {
	return feature.CodePyriteV2
}

// IFSend processes one IF-SEND command.
//
// Parameters:
//   - proto: the security protocol.
//   - comID: the ComID from the SP Specific field.
//   - data: the payload; its length is the transfer length.
//
// Returns nil once the command is processed, or an error wrapping
// ErrUnsupportedProtocol, ErrUnsupportedComID, ErrInvalidTransferLength,
// ErrInvalidCommandParameter or ErrSyncProtocolViolation for a command
// the TPer rejects at the interface level.
//
// Level 0 Discovery defines no IF-SEND: the TPer takes the payload,
// discards it and reports success (Core Spec §3.3.6.1). On security
// protocol 0x01, an IF-SEND to a statically allocated ComID carries a
// ComPacket. On security protocol 0x02, an IF-SEND to ComID 0x0004 is a
// TPER_RESET, and one to a statically allocated ComID is a
// HANDLE_COMID_REQUEST.
func (t *TPer) IFSend(proto uint8, comID uint16, data []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch proto {
	case ProtocolTCG:
		if comID == comIDLevel0Discovery {
			return nil
		}
		st, ok := t.staticComID(comID)
		if !ok {
			return unsupportedComID(comID)
		}
		return t.comPacketSend(comID, st, data)
	case ProtocolTPer:
		if comID == comIDTPerReset {
			return t.tperReset(data)
		}
		st, ok := t.staticComID(comID)
		if !ok {
			return unsupportedComID(comID)
		}
		return t.handleComIDRequest(comID, st, data)
	default:
		return fmt.Errorf("%w: 0x%02x", ErrUnsupportedProtocol, proto)
	}
}

// IFRecv processes one IF-RECV command.
//
// Parameters:
//   - proto: the security protocol.
//   - comID: the ComID from the SP Specific field.
//   - allocLen: the allocation length of the command in bytes.
//
// Returns the response, at most allocLen bytes long, or an error wrapping
// ErrUnsupportedProtocol or ErrUnsupportedComID for a command the TPer
// rejects at the interface level. The front end copies the response into
// the host buffer and pads the rest.
//
// A response longer than the allocation length is truncated, as Level 0
// Discovery (Core Spec §3.3.6.2) and GET_COMID_RESPONSE (§3.3.4.7.2)
// require. On security protocol 0x01, an IF-RECV from a statically
// allocated ComID returns a ComPacket. On security protocol 0x02, an
// IF-RECV from a statically allocated ComID is a GET_COMID_RESPONSE.
func (t *TPer) IFRecv(proto uint8, comID uint16, allocLen uint32) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var resp []byte
	var err error
	switch proto {
	case ProtocolTCG:
		if comID == comIDLevel0Discovery {
			resp, err = t.level0()
			break
		}
		st, ok := t.staticComID(comID)
		if !ok {
			return nil, unsupportedComID(comID)
		}
		resp, err = t.comPacketRecv(comID, st, allocLen)
	case ProtocolTPer:
		st, ok := t.staticComID(comID)
		if !ok {
			return nil, unsupportedComID(comID)
		}
		resp, err = t.getComIDResponse(st, allocLen)
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedProtocol, proto)
	}
	if err != nil {
		return nil, err
	}
	if uint64(len(resp)) > uint64(allocLen) {
		resp = resp[:allocLen]
	}
	return resp, nil
}

// unsupportedComID returns the error for a command on a ComID that the
// TPer does not serve.
//
// Parameters:
//   - comID: the ComID.
//
// Returns an error wrapping ErrUnsupportedComID.
//
// The TPer reports such commands as "Other Invalid Command Parameter",
// whether the ComID is reserved, inactive or unknown, as Pyrite permits.
//
// Ref: Core Spec §3.3.3.2, §3.3.3.3; Pyrite SSC v2.01 §3.3.3.
func unsupportedComID(comID uint16) error {
	return fmt.Errorf("%w: 0x%04x", ErrUnsupportedComID, comID)
}
