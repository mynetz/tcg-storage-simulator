package tper

import (
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// ProtocolTCG is the security protocol that carries Level 0 Discovery and
// ComPackets.
//
// go-tcg-storage defines the security protocols as drive.SecurityProtocol,
// but its pkg/drive also holds OS-specific drivers, which the portable core
// does not import.
const ProtocolTCG uint8 = 0x01 // Ref: Core Spec §3.3, Table 25

// comIDLevel0Discovery is the ComID that Level 0 Discovery uses.
const comIDLevel0Discovery uint16 = 0x0001 // Ref: Core Spec §3.3.3, Table 26

// TPer is the core of a simulated drive.
//
// A TPer is safe for concurrent use: it holds no state that commands
// change.
type TPer struct {
	profile Profile
}

// New returns a TPer with the given profile.
//
// Parameters:
//   - p: the profile of the drive; see Pyrite for the default.
//
// Returns the TPer, or an error wrapping ErrInvalidProfile if p violates
// the SSC.
func New(p Profile) (*TPer, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &TPer{profile: p}, nil
}

// Protocols returns the security protocols the core implements, in
// ascending order.
//
// Returns a new slice on every call. Front ends add security protocol
// 0x00, which they answer themselves, to build the supported security
// protocol list.
func (t *TPer) Protocols() []uint8 {
	return []uint8{ProtocolTCG}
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
//   - the payload, unnamed: no command the core implements reads one yet.
//
// Returns nil once the command is processed, or an error wrapping
// ErrUnsupportedProtocol or ErrUnsupportedComID.
//
// Level 0 Discovery defines no IF-SEND: the TPer takes the payload,
// discards it and reports success (Core Spec §3.3.6.1).
func (t *TPer) IFSend(proto uint8, comID uint16, _ []byte) error {
	if proto != ProtocolTCG {
		return fmt.Errorf("%w: 0x%02x", ErrUnsupportedProtocol, proto)
	}
	switch comID {
	case comIDLevel0Discovery:
		return nil
	default:
		return fmt.Errorf("%w: 0x%04x", ErrUnsupportedComID, comID)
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
// ErrUnsupportedProtocol or ErrUnsupportedComID. The front end copies the
// response into the host buffer and pads the rest.
//
// A Level 0 Discovery response longer than the allocation length is
// truncated (Core Spec §3.3.6.2).
func (t *TPer) IFRecv(proto uint8, comID uint16, allocLen uint32) ([]byte, error) {
	if proto != ProtocolTCG {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedProtocol, proto)
	}
	switch comID {
	case comIDLevel0Discovery:
		resp, err := t.level0()
		if err != nil {
			return nil, err
		}
		if uint64(len(resp)) > uint64(allocLen) {
			resp = resp[:allocLen]
		}
		return resp, nil
	default:
		return nil, fmt.Errorf("%w: 0x%04x", ErrUnsupportedComID, comID)
	}
}
