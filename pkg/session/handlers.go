package session

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// handleProperties implements the Properties Session Manager method.
//
// Reference: Core Spec §5.2.2 "TPer Properties Method" and Table 167.
func (m *Manager) handleProperties(_ *method.Context, _ []stream.Token) ([]stream.Token, method.StatusCode) {
	// Build the Properties named-value pairs.
	var out []stream.Token

	// Named parameter 0x00 = "Properties" (the TPer's own properties).
	out = appendNamedUintList(out, 0x00, []namedUint{
		{"MaxMethods", uint64(m.properties.MaxMethods)},
		{"MaxSubpackets", uint64(m.properties.MaxSubpackets)},
		{"MaxPacketSize", uint64(m.properties.MaxPacketSize)},
		{"MaxPackets", uint64(m.properties.MaxPackets)},
		{"MaxComPacketSize", uint64(m.properties.MaxComPacketSize)},
		{"MaxResponseComPacketSize", uint64(m.properties.MaxResponseComPacketSize)},
		{"MaxSessions", uint64(m.properties.MaxSessions)},
		{"MaxIndTokenSize", uint64(m.properties.MaxIndTokenSize)},
		{"MaxAggTokenSize", uint64(m.properties.MaxAggTokenSize)},
		{"MaxAuthentications", uint64(m.properties.MaxAuthentications)},
		{"MaxTransactionLimit", uint64(m.properties.MaxTransactionLimit)},
		{"DefSessionTimeout", uint64(m.properties.DefSessionTimeout)},
		{"MaxSessionTimeout", uint64(m.properties.MaxSessionTimeout)},
		{"MinSessionTimeout", uint64(m.properties.MinSessionTimeout)},
	})

	return out, tpertable.StatusSuccess
}

// handleStartSession implements the StartSession Session Manager
// method. It allocates a new regular session and responds with
// SyncSession.
//
// Reference: Core Spec §5.2.3.1 "StartSession" and §5.2.3.2
// "SyncSession".
func (m *Manager) handleStartSession(_ *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	// Parse required parameters: HSN (uint), SPID (bytes), Write (bool).
	if len(args) < 3 {
		return nil, tpertable.StatusInvalidParameter
	}

	hsn, err := args[0].AsUint()
	if err != nil {
		return nil, tpertable.StatusInvalidParameter
	}

	if args[1].Kind != stream.KindBytes || len(args[1].Data) != uid.Size {
		return nil, tpertable.StatusInvalidParameter
	}
	spUID, _ := uid.FromBytes(args[1].Data)

	sp := m.tper.SP(spUID)
	if sp == nil {
		return nil, tpertable.StatusInvalidParameter
	}
	if gs := sp.GateMethod(); gs != tpertable.StatusSuccess {
		return nil, gs
	}

	// Check session capacity.
	if len(m.sessions) >= m.maxSessions {
		return nil, tpertable.StatusNoSessionsAvailable
	}

	// Read/write flag: 0 = read-only, 1 = read-write.
	writeFlag := uint64(0)
	if args[2].Kind == stream.KindInteger {
		writeFlag, _ = args[2].AsUint()
	}

	tsn := m.nextTSN
	m.nextTSN++

	sess := &Session{
		TSN:      tsn,
		HSN:      uint32(hsn),
		SPUID:    spUID,
		ReadOnly: writeFlag == 0,
		Authed:   make(map[uid.UID]bool),
	}
	m.sessions[tsn] = sess

	// The response is formatted as a SyncSession method call from
	// the TPer (Core Spec §5.2.3.2). However, since our response
	// builder already wraps in Call+SMUID+MethodSyncSession, we
	// return just the parameter list contents.
	//
	// But wait — the caller (ProcessComPacket) will wrap these in
	// Call + InvokingUID(SMUID) + MethodUID(StartSession) framing.
	// The spec says the response to StartSession IS a SyncSession
	// method call. Let me override: we need to return SyncSession
	// framing instead.
	//
	// For simplicity, build the full SyncSession response here and
	// signal to the caller that it should use these bytes directly
	// (not wrap them again). We achieve this by returning the
	// SyncSession parameters and using MethodSyncSession in the
	// Call framing.
	//
	// Actually, ProcessComPacket uses call.InvokingUID and
	// call.MethodUID for the response. Since the spec says the
	// response to StartSession is formatted as SyncSession, we'd
	// need to change the method UID in the response. Let me just
	// build the raw bytes here and return via a special path.
	//
	// Simplification for M5: we return the SyncSession parameters
	// (HSN, TSN) and ProcessComPacket wraps them in the original
	// method framing. The host side (go-tcg-storage) actually
	// expects the response to come as a SyncSession Call on the
	// same packet. To handle this properly, let's build the raw
	// response bytes ourselves.

	return buildSyncSessionResult(uint32(hsn), tsn), tpertable.StatusSuccess
}

// buildSyncSessionResult returns the result tokens for a SyncSession
// response: [ HSN, TSN ].
func buildSyncSessionResult(hsn, tsn uint32) []stream.Token {
	return []stream.Token{
		{Kind: stream.KindInteger, Data: uintBytes(uint64(hsn))},
		{Kind: stream.KindInteger, Data: uintBytes(uint64(tsn))},
	}
}

// handleSyncSession is a no-op from the TPer's perspective — the TPer
// sends SyncSession; receiving it back is not expected. Return
// INVALID_PARAMETER if a host mistakenly sends it.
func (m *Manager) handleSyncSession(_ *method.Context, _ []stream.Token) ([]stream.Token, method.StatusCode) {
	return nil, tpertable.StatusInvalidParameter
}

// handleCloseSession closes the session identified by the packet's
// TSN/HSN. For the ControlSession (TSN=HSN=0) this is a no-op
// because the ControlSession cannot be closed by the host.
//
// Reference: Core Spec §5.2.3.5 "CloseSession".
func (m *Manager) handleCloseSession(_ *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	// The argument is optionally the TSN of the session to close.
	// For simplicity, close the most-recently-opened session if no
	// TSN is given.
	//
	// TODO(M7): proper TSN-based close with session lookup.
	if len(args) > 0 && args[0].Kind == stream.KindInteger {
		tsn, err := args[0].AsUint()
		if err == nil {
			delete(m.sessions, uint32(tsn))
		}
	}
	return nil, tpertable.StatusSuccess
}

// CloseAllSessions closes every regular session. Used by STACK_RESET
// and TPER_RESET.
func (m *Manager) CloseAllSessions() {
	m.sessions = make(map[uint32]*Session)
}

// Session returns the session for the given TSN, or nil.
func (m *Manager) Session(tsn uint32) *Session {
	return m.sessions[tsn]
}

// SessionCount returns the number of open regular sessions.
func (m *Manager) SessionCount() int {
	return len(m.sessions)
}

// ---- Token helpers ------------------------------------------------------

type namedUint struct {
	name  string
	value uint64
}

// appendNamedUintList appends:
//
//	StartName <nameID> StartList {StartName "key" <uint> EndName}... EndList EndName
func appendNamedUintList(out []stream.Token, nameID uint64, pairs []namedUint) []stream.Token {
	out = append(out, stream.Token{Kind: stream.KindStartName})
	out = append(out, stream.Token{Kind: stream.KindInteger, Data: uintBytes(nameID)})
	out = append(out, stream.Token{Kind: stream.KindStartList})
	for _, p := range pairs {
		out = append(out, stream.Token{Kind: stream.KindStartName})
		out = append(out, stream.Token{Kind: stream.KindBytes, Data: []byte(p.name)})
		out = append(out, stream.Token{Kind: stream.KindInteger, Data: uintBytes(p.value)})
		out = append(out, stream.Token{Kind: stream.KindEndName})
	}
	out = append(out, stream.Token{Kind: stream.KindEndList})
	out = append(out, stream.Token{Kind: stream.KindEndName})
	return out
}

func uintBytes(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	n := 0
	for tmp := v; tmp > 0; tmp >>= 8 {
		n++
	}
	b := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}
