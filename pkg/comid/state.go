package comid

import "encoding/binary"

// State tracks the life cycle of a ComID per Core Spec §3.3.3
// Figure 4 "ComID State Transition Diagram".
type State uint8

// ComID states.
const (
	// StateInactive means the ComID has not been assigned.
	//
	// Ref: Core Spec §3.3.3.
	StateInactive State = iota

	// StateIssued means the ComID was returned by GET_COMID but no
	// sessions have been started on it.
	StateIssued

	// StateAssociated means one or more open sessions are associated
	// with this ComID.
	StateAssociated
)

// String renders a State for diagnostics.
func (s State) String() string {
	switch s {
	case StateInactive:
		return "Inactive"
	case StateIssued:
		return "Issued"
	case StateAssociated:
		return "Associated"
	default:
		return "Unknown"
	}
}

// IsActive reports whether the ComID is in Issued or Associated
// state (Core Spec §3.3.3: "ComIDs that are either in the Issued
// state or the Associated state are considered Active").
func (s State) IsActive() bool { return s == StateIssued || s == StateAssociated }

// SyncState is the simplified per-ComID synchronous-communications
// state per Core Spec §3.3.10.4 Figure 7. Because the simulator
// processes every IF-SEND synchronously (no dwell in S2), the state
// machine collapses to two observable states.
type SyncState uint8

// Synchronous-communications states.
const (
	// SyncAwaitingSend (S1) — ready to accept an IF-SEND.
	SyncAwaitingSend SyncState = iota
	// SyncAwaitingRecv (S3) — response ready, waiting for IF-RECV.
	SyncAwaitingRecv
)

// String renders a SyncState.
func (s SyncState) String() string {
	switch s {
	case SyncAwaitingSend:
		return "AwaitingSend(S1)"
	case SyncAwaitingRecv:
		return "AwaitingRecv(S3)"
	default:
		return "Unknown"
	}
}

// ExtendedComID packs a (ComID, ComIDExtension) pair into the 4-byte
// Extended ComID used by the ComID management protocol.
//
// Reference: Core Spec §3.3.3.1 "Extended ComID".
func ExtendedComID(c uint16, ext uint16) uint32 {
	return uint32(c)<<16 | uint32(ext)
}

// SplitExtendedComID unpacks a 4-byte Extended ComID into its ComID
// and ComID Extension components.
func SplitExtendedComID(e uint32) (comID, ext uint16) {
	return uint16(e >> 16), uint16(e)
}

// PutExtendedComID writes the 4-byte big-endian Extended ComID into
// b[0:4].
func PutExtendedComID(b []byte, e uint32) {
	binary.BigEndian.PutUint32(b[:4], e)
}

// GetExtendedComID reads the 4-byte big-endian Extended ComID from
// b[0:4].
func GetExtendedComID(b []byte) uint32 {
	return binary.BigEndian.Uint32(b[:4])
}
