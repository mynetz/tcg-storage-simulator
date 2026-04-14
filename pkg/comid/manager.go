package comid

import (
	"encoding/binary"
	"fmt"
	"sync"
)

// comIDEntry tracks one ComID's state.
type comIDEntry struct {
	ComID     uint16
	Extension uint16
	Life      State
	Sync      SyncState
	// pendingResp is the buffered response for the next
	// GET_COMID_RESPONSE IF-RECV.
	pendingResp []byte
}

// Manager allocates and tracks dynamically-issued ComIDs. It also
// implements the ProtocolID 0x02 handler for GET_COMID,
// HANDLE_COMID_REQUEST and GET_COMID_RESPONSE.
//
// Reference: Core Spec §3.3.3 "ComID Management" and §3.3.4.3.1
// "GET_COMID" through §3.3.4.7.5 "STACK_RESET".
type Manager struct {
	mu sync.Mutex

	base  uint16
	count uint16

	// nextExt is the monotonically incrementing Extension counter.
	// Wraps at 0xFFFE (the spec forbids 0xFFFF, §3.3.3.1).
	nextExt uint16

	// pool holds every ComID in base..base+count-1 keyed by ComID.
	pool map[uint16]*comIDEntry

	// onStackReset is called when STACK_RESET completes for a ComID.
	// The session layer plugs in here to abort sessions.
	onStackReset func(comID uint16)
}

// NewManager allocates a Manager governing the ComID range
// [base, base+count). Every ComID starts Inactive. onReset may be
// nil if the session layer is not yet wired.
func NewManager(base, count uint16, onReset func(comID uint16)) *Manager {
	m := &Manager{
		base:         base,
		count:        count,
		nextExt:      1, // skip 0, first issued ExtComID has ext=1
		pool:         make(map[uint16]*comIDEntry, int(count)),
		onStackReset: onReset,
	}
	for i := uint16(0); i < count; i++ {
		c := base + i
		m.pool[c] = &comIDEntry{ComID: c, Life: StateInactive}
	}
	return m
}

// HandleProtocol02 is the ProtocolHandler for ProtocolID 0x02,
// implementing the full ComID management command set.
//
// Routing:
//   - ComID 0x0000, any body → GET_COMID (Tables 27–28)
//   - ComID in range, body present → HANDLE_COMID_REQUEST (Table 29)
//   - ComID in range, body empty → GET_COMID_RESPONSE (Table 30)
func (m *Manager) HandleProtocol02(comID uint16, payload []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if comID == 0x0000 {
		return m.getComID()
	}
	e, ok := m.pool[comID]
	if !ok {
		// ComID not in our range.
		return m.noResponseAvailable(0), nil
	}
	if len(payload) > 0 {
		return m.handleComIDRequest(e, payload)
	}
	return m.getComIDResponse(e)
}

// Lookup returns the current State and Extension for a ComID. It
// is safe for concurrent callers.
func (m *Manager) Lookup(comID uint16) (State, uint16, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.pool[comID]
	if !ok {
		return StateInactive, 0, false
	}
	return e.Life, e.Extension, true
}

// MarkAssociated transitions a ComID from Issued → Associated. It
// is called by the session layer when a session is opened on this
// ComID.
func (m *Manager) MarkAssociated(comID uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.pool[comID]; ok && e.Life == StateIssued {
		e.Life = StateAssociated
	}
}

// Reset transitions a ComID back to Inactive and invokes the
// onStackReset callback. Used by STACK_RESET and TPER_RESET.
func (m *Manager) Reset(comID uint16) {
	m.mu.Lock()
	e, ok := m.pool[comID]
	cb := m.onStackReset
	if ok {
		e.Life = StateInactive
		e.Extension = 0
		e.Sync = SyncAwaitingSend
		e.pendingResp = nil
	}
	m.mu.Unlock()
	if ok && cb != nil {
		cb(comID)
	}
}

// ---- GET_COMID (Tables 27-28) ------------------------------------------

// getComID allocates the next Inactive ComID and returns the 4-byte
// Extended ComID payload. If no ComID is available, all four bytes
// are zero.
func (m *Manager) getComID() ([]byte, error) {
	out := make([]byte, 4)
	for i := uint16(0); i < m.count; i++ {
		candidate := m.base + ((m.nextExt - 1 + i) % m.count)
		e, ok := m.pool[candidate]
		if !ok || e.Life != StateInactive {
			continue
		}
		ext := m.nextExt
		m.nextExt++
		if m.nextExt == 0xFFFF { // wrap, skip 0xFFFF (§3.3.3.1)
			m.nextExt = 1
		}
		e.Extension = ext
		e.Life = StateIssued
		e.Sync = SyncAwaitingSend
		PutExtendedComID(out, ExtendedComID(e.ComID, ext))
		return out, nil
	}
	// No available ComID → all-zero response.
	return out, nil
}

// ---- HANDLE_COMID_REQUEST (Table 29) -----------------------------------

// Request codes per Core Spec §3.3.4.7.
const (
	// RequestVerifyComIDValid is the request code for
	// VERIFY_COMID_VALID (Table 32).
	RequestVerifyComIDValid uint32 = 0x0000_0001
	// RequestStackReset is the request code for STACK_RESET
	// (Table 35).
	RequestStackReset uint32 = 0x0000_0002
)

func (m *Manager) handleComIDRequest(e *comIDEntry, payload []byte) ([]byte, error) {
	if len(payload) < 8 {
		e.pendingResp = m.noResponseAvailable(ExtendedComID(e.ComID, e.Extension))
		return nil, nil // response delivered via GET_COMID_RESPONSE
	}
	_ = GetExtendedComID(payload[0:4]) // Extended ComID (not validated here)
	reqCode := binary.BigEndian.Uint32(payload[4:8])

	switch reqCode {
	case RequestVerifyComIDValid:
		e.pendingResp = m.buildVerifyComIDValidResponse(e)
	case RequestStackReset:
		e.pendingResp = m.buildStackResetResponse(e)
	default:
		e.pendingResp = m.noResponseAvailable(ExtendedComID(e.ComID, e.Extension))
	}
	return nil, nil // response delivered via GET_COMID_RESPONSE
}

// ---- GET_COMID_RESPONSE (Table 30) -------------------------------------

func (m *Manager) getComIDResponse(e *comIDEntry) ([]byte, error) {
	if e.pendingResp != nil {
		resp := e.pendingResp
		e.pendingResp = nil
		return resp, nil
	}
	return m.noResponseAvailable(ExtendedComID(e.ComID, e.Extension)), nil
}

// ---- VERIFY_COMID_VALID response (Table 33) ----------------------------

func (m *Manager) buildVerifyComIDValidResponse(e *comIDEntry) []byte {
	// Fixed-format response per Table 33.
	// We emit exactly 46 bytes to fit the minimum response; larger
	// transfer lengths are padded with zeros by the transport.
	out := make([]byte, 46)
	PutExtendedComID(out[0:4], ExtendedComID(e.ComID, e.Extension))
	binary.BigEndian.PutUint32(out[4:8], RequestVerifyComIDValid) // Request Code
	// bytes 8-9 Reserved
	binary.BigEndian.PutUint16(out[10:12], 0x0022) // Available Data Length = 34
	// bytes 12-15: State
	var stateCode uint32
	switch e.Life {
	case StateInactive:
		stateCode = 1 // Inactive
	case StateIssued:
		stateCode = 2 // Issued
	case StateAssociated:
		stateCode = 3 // Associated
	default:
		stateCode = 0 // Invalid
	}
	binary.BigEndian.PutUint32(out[12:16], stateCode)
	// bytes 16-45: three Date Values (allocation, expiry, last reset)
	// all zeros because we do not support real-time clock (§Table 33
	// note: "If the TPer does not support a real-time clock, the Time
	// values ... SHALL be all zeroes.").
	return out
}

// ---- STACK_RESET response (Table 36) -----------------------------------

func (m *Manager) buildStackResetResponse(e *comIDEntry) []byte {
	// Perform the reset.
	comID := e.ComID
	ext := e.Extension

	// Transition to Inactive, clear sync state.
	e.Life = StateInactive
	e.Extension = 0
	e.Sync = SyncAwaitingSend
	// Note: we do NOT nil out pendingResp yet because we're building
	// it right now. The response is stored, then the caller retrieves
	// it via GET_COMID_RESPONSE.

	// Invoke the reset callback outside the lock would be better, but
	// for simplicity call it here. The callback must not re-lock m.
	if m.onStackReset != nil {
		m.onStackReset(comID)
	}

	// Build response per Table 36.
	out := make([]byte, 16)
	PutExtendedComID(out[0:4], ExtendedComID(comID, ext))
	binary.BigEndian.PutUint32(out[4:8], RequestStackReset)
	// bytes 8-9 Reserved
	binary.BigEndian.PutUint16(out[10:12], 0x0004) // Available Data Length = 4
	// bytes 12-15: Success = 0x0000_0000
	binary.BigEndian.PutUint32(out[12:16], 0x0000_0000)
	return out
}

// ---- No Response Available (Table 31) ----------------------------------

func (m *Manager) noResponseAvailable(extComID uint32) []byte {
	out := make([]byte, 12)
	PutExtendedComID(out[0:4], extComID)
	// bytes 4-7: Request Code = 0
	// bytes 8-9: Reserved
	// bytes 10-11: Available Data Length = 0
	return out
}

// String implements fmt.Stringer for diagnostics.
func (m *Manager) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fmt.Sprintf("ComIDManager{base=%#x, count=%d}", m.base, m.count)
}
