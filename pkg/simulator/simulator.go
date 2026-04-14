// Package simulator is the public entry point of the TCG Storage
// device simulator. See doc.go for the envelope contract.
package simulator

import (
	"encoding/binary"
	"io"
	"sync"

	"github.com/mynetz/tcg-storage-simulator/pkg/comid"
	"github.com/mynetz/tcg-storage-simulator/pkg/discovery"
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/session"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/transport"
)

// Config tunes the Simulator produced by New. Zero-valued fields use
// the defaults documented per field.
type Config struct {
	// BaseComID is the first ComID the simulator answers on in the
	// non-reserved range. The default is comid.FirstDynamic (0x1000).
	BaseComID uint16

	// NumComIDs is the number of consecutive ComIDs the simulator
	// serves starting at BaseComID. The default is 1.
	NumComIDs uint16

	// ReportTPer / ReportLocking override the feature-descriptor
	// flags advertised by Level 0 Discovery. Zero-value produces the
	// minimum of Sync+ComIDMgmt+Streaming on TPer and
	// LockingSupported on Locking.
	ReportTPer    *discovery.TPerFeature
	ReportLocking *discovery.LockingFeature

	// ExtraFeatures are additional feature descriptors appended to
	// the Level 0 Discovery response. SSC packages populate this in
	// later milestones (Pyrite descriptors in M7).
	ExtraFeatures []discovery.FeatureDescriptor

	// TPer is a pre-populated table store. If nil a fresh empty TPer
	// is created. SSC packages set this via tpertable.Builder.
	TPer *tpertable.TPer
}

// Simulator emulates a TCG Storage TPer behind an io.Reader /
// io.Writer pair. Each Write consumes exactly one IF-SEND envelope
// and each Read produces exactly one IF-RECV envelope. See
// .claude/agents/transport-framing.md for the full contract.
type Simulator struct {
	mu        sync.Mutex
	cfg       Config
	closed    bool
	dispatch  *transport.Dispatcher
	comidMgr  *comid.Manager
	sessMgr   *session.Manager
	tper      *tpertable.TPer
	responses []pendingResponse
}

type pendingResponse struct {
	proto   uint8
	comID   uint16
	payload []byte
}

// New returns a Simulator configured with cfg. Unset fields take the
// defaults documented on Config.
func New(cfg Config) (*Simulator, error) {
	if cfg.BaseComID == 0 {
		cfg.BaseComID = comid.FirstDynamic
	}
	if cfg.NumComIDs == 0 {
		cfg.NumComIDs = 1
	}

	s := &Simulator{cfg: cfg}
	s.dispatch = transport.NewDispatcher()

	// Table store and session manager.
	if cfg.TPer != nil {
		s.tper = cfg.TPer
	} else {
		s.tper = tpertable.NewTPer()
	}
	reg := method.NewRegistry()
	s.sessMgr = session.NewManager(s.tper, reg)

	// ComID manager for the dynamic range.
	s.comidMgr = comid.NewManager(cfg.BaseComID, cfg.NumComIDs, s.onStackReset)

	// ProtocolID 0x00 — SPC-4 / NVMe security protocol list.
	s.dispatch.Register(0x00, s.handleSecurityProtocolList)
	// ProtocolID 0x01 — TCG packet protocol.
	s.dispatch.Register(0x01, s.handleTCGPacket)
	// ProtocolID 0x02 — ComID management (Core Spec §3.3.3, §3.3.4).
	s.dispatch.Register(0x02, s.comidMgr.HandleProtocol02)

	return s, nil
}

// SessionManager returns the session Manager for testing or advanced
// callers.
func (s *Simulator) SessionManager() *session.Manager {
	return s.sessMgr
}

// ComIDManager returns the ComID Manager so that callers can query
// ComID state for testing or advanced usage. The Manager is safe for
// concurrent access.
func (s *Simulator) ComIDManager() *comid.Manager {
	return s.comidMgr
}

// ComIDRange returns the inclusive (first, last) ComID range the
// simulator serves.
func (s *Simulator) ComIDRange() (uint16, uint16) {
	first := s.cfg.BaseComID
	last := first + s.cfg.NumComIDs - 1
	return first, last
}

// Close marks the simulator closed. Subsequent Read and Write return
// io.ErrClosedPipe. Close is idempotent.
func (s *Simulator) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// Write consumes exactly one IF-SEND envelope from p and queues its
// response (which may be zero bytes) for retrieval by the next Read.
// Write returns a typed *FramingError if p is not a well-formed
// envelope.
//
// Per Core Spec §3.3.6.1 an IF-SEND to ComID 0x0001 (Level 0
// Discovery) is silently discarded; we use the discard as a trigger
// to queue the Discovery response so a subsequent Read can retrieve
// it.
func (s *Simulator) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return 0, io.ErrClosedPipe
	}

	proto, comID, body, ferr := decodeEnvelope(p)
	if ferr != nil {
		return 0, ferr
	}

	resp, err := s.dispatch.Dispatch(proto, comID, body)
	if err != nil {
		return 0, err
	}
	// A nil response still produces an envelope (with zero-length
	// body) so that the Write/Read pairing is one-to-one. Handlers
	// that wish to suppress a response return an empty slice; nil is
	// treated identically at this layer.
	if resp == nil {
		resp = []byte{}
	}
	s.responses = append(s.responses, pendingResponse{
		proto:   proto,
		comID:   comID,
		payload: resp,
	})
	return len(p), nil
}

// Read fills p with the envelope of the oldest queued response, or
// with an empty envelope (all zeros except the big-endian length
// field) if nothing is queued. Read never blocks and never returns
// io.EOF: the simulator stays open until Close.
//
// A response whose envelope exceeds len(p) is requeued and
// io.ErrShortBuffer is returned; callers can retry with a larger
// buffer.
func (s *Simulator) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return 0, io.ErrClosedPipe
	}

	var next pendingResponse
	if len(s.responses) > 0 {
		next = s.responses[0]
	}

	need := EnvelopeHeaderSize + len(next.payload)
	if len(p) < need {
		// Requeue untouched if we popped, or leave alone if empty.
		return 0, io.ErrShortBuffer
	}
	if len(s.responses) > 0 {
		s.responses = s.responses[1:]
	}

	encodeEnvelope(p, next.proto, next.comID, len(next.payload))
	copy(p[EnvelopeHeaderSize:], next.payload)
	return need, nil
}

// ---------------------------------------------------------------------
// Protocol handlers.
// ---------------------------------------------------------------------

// handleSecurityProtocolList answers ProtocolID 0x00 with the
// Supported Security Protocols List (SPC-4 "Security Protocol In"
// data format). Layout:
//
//	bytes 0..5  reserved, zero
//	bytes 6..7  list length N, big-endian uint16
//	bytes 8..   N bytes of supported ProtocolID values, one per byte.
//
// Reference: SPC-4 §7.7.1 and TCG SIIS §2.1.2.
func (s *Simulator) handleSecurityProtocolList(_ uint16, _ []byte) ([]byte, error) {
	supported := []byte{0x00, 0x01, 0x02}
	out := make([]byte, 8+len(supported))
	binary.BigEndian.PutUint16(out[6:8], uint16(len(supported)))
	copy(out[8:], supported)
	return out, nil
}

// handleTCGPacket answers ProtocolID 0x01. Special-case ComIDs:
//   - 0x0001 Level 0 Discovery (§3.3.6)
//   - 0x0004 TPER_RESET  (Pyrite SSC §3.2.3, Table 11)
//
// Dynamic ComIDs: session-carrying traffic is routed from M5 onward;
// until then they are silently absorbed (§3.3.3.2).
func (s *Simulator) handleTCGPacket(c uint16, payload []byte) ([]byte, error) {
	switch c {
	case comid.L0Discovery:
		return s.buildDiscoveryResponse(), nil
	case tperResetComID:
		return s.handleTPERReset(payload)
	}
	// Dynamic ComIDs: route through the session manager which handles
	// ComPacket framing, method dispatch, and response assembly.
	if comid.IsDynamic(c) || comid.IsVendorUnique(c) {
		return s.sessMgr.ProcessComPacket(payload)
	}
	// Unknown reserved ComIDs: silently discard per §3.3.3.2.
	return nil, nil
}

// tperResetComID is the well-known ComID for the TPER_RESET command
// per Pyrite SSC §3.2.3. The actual ComID is derived from the SSC;
// Pyrite uses 0x0004 (Table 12 row "TPER_RESET ComID").
const tperResetComID uint16 = 0x0004

// handleTPERReset processes the TPER_RESET command.
//
// Reference: Pyrite SSC v2.01 §3.2.3 "TPER_RESET command (M)",
// Table 11.
//
// A TPER_RESET resets every active ComID in the simulator's range.
func (s *Simulator) handleTPERReset(_ []byte) ([]byte, error) {
	first, last := s.ComIDRange()
	for c := first; c <= last; c++ {
		s.comidMgr.Reset(c)
	}
	// TPER_RESET produces no response data per Pyrite SSC §3.2.3: the
	// host reads a "good status" at the interface level, which our
	// envelope already implies. Return empty body.
	return nil, nil
}

// onStackReset is called by the ComID Manager when STACK_RESET
// completes on a ComID. In later milestones this aborts all sessions
// associated with the ComID.
func (s *Simulator) onStackReset(_ uint16) {
	// Session abort wiring arrives in M5.
}

func (s *Simulator) buildDiscoveryResponse() []byte {
	tper := discovery.TPerFeature{
		SyncSupported:      true,
		ComIDMgmtSupported: true,
		StreamingSupported: true,
	}
	if s.cfg.ReportTPer != nil {
		tper = *s.cfg.ReportTPer
	}
	locking := discovery.LockingFeature{
		LockingSupported: true,
	}
	if s.cfg.ReportLocking != nil {
		locking = *s.cfg.ReportLocking
	}

	features := []discovery.FeatureDescriptor{
		discovery.TPerFeatureDescriptor(tper),
		discovery.LockingFeatureDescriptor(locking),
	}
	features = append(features, s.cfg.ExtraFeatures...)

	r := discovery.Response{
		MajorVersion: 0x0000,
		MinorVersion: 0x0001,
		Features:     features,
	}
	return r.Marshal()
}
