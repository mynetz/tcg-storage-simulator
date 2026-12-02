package tper

import "fmt"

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
//   - the allocation length, unnamed: no command the core implements
//     returns data yet.
//
// Returns an error wrapping ErrUnsupportedProtocol or ErrUnsupportedComID.
func (t *TPer) IFRecv(proto uint8, comID uint16, _ uint32) ([]byte, error) {
	if proto != ProtocolTCG {
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnsupportedProtocol, proto)
	}
	return nil, fmt.Errorf("%w: 0x%04x", ErrUnsupportedComID, comID)
}
