// Package session holds the TPer's session state. See doc.go for the
// spec anchor.
package session

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/compacket"
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// Session represents a regular session open with an SP.
//
// Reference: Core Spec §3.3.7.1.
type Session struct {
	TSN      uint32
	HSN      uint32
	SPUID    uid.UID
	ReadOnly bool
	Authed   map[uid.UID]bool
}

// Manager tracks the ControlSession and regular sessions for the
// TPer. It processes incoming ComPacket bytes, dispatches method
// calls, and returns response ComPacket bytes.
//
// Reference: Core Spec §3.3.7 and §5.2.
type Manager struct {
	tper        *tpertable.TPer
	registry    *method.Registry
	sessions    map[uint32]*Session // keyed by TSN
	nextTSN     uint32
	maxSessions int
	properties  Properties
}

// Properties holds the TPer's communication properties reported
// by the Properties method (Table 167).
type Properties struct {
	MaxMethods                uint32
	MaxSubpackets             uint32
	MaxPacketSize             uint32
	MaxPackets                uint32
	MaxComPacketSize          uint32
	MaxResponseComPacketSize  uint32
	MaxSessions               uint32
	MaxIndTokenSize           uint32
	MaxAggTokenSize           uint32
	MaxAuthentications        uint32
	MaxTransactionLimit       uint32
	DefSessionTimeout         uint32
	MaxSessionTimeout         uint32
	MinSessionTimeout         uint32
}

// DefaultProperties returns a set of properties suitable for the
// simulator. These satisfy the Core Spec minimums (§5.2.2.2, Table
// 167) and Pyrite Table 15 requirements.
func DefaultProperties() Properties {
	return Properties{
		MaxMethods:               1,
		MaxSubpackets:            1,
		MaxPacketSize:            2028,
		MaxPackets:               1,
		MaxComPacketSize:         2048,
		MaxResponseComPacketSize: 2048,
		MaxSessions:              1,
		MaxIndTokenSize:          1992,
		MaxAggTokenSize:          1992,
		MaxAuthentications:       2,
		MaxTransactionLimit:      0, // Pyrite does not require transactions
		DefSessionTimeout:        0,
		MaxSessionTimeout:        0,
		MinSessionTimeout:        0,
	}
}

// NewManager creates a session Manager with the default properties.
func NewManager(tper *tpertable.TPer, reg *method.Registry) *Manager {
	m := &Manager{
		tper:        tper,
		registry:    reg,
		sessions:    make(map[uint32]*Session),
		nextTSN:     4096, // first non-reserved TSN (§3.3.7.1.1)
		maxSessions: 1,
		properties:  DefaultProperties(),
	}
	// Register Session Manager methods.
	reg.Register(uid.SMUID, uid.MethodProperties, m.handleProperties)
	reg.Register(uid.SMUID, uid.MethodStartSession, m.handleStartSession)
	reg.Register(uid.SMUID, uid.MethodSyncSession, m.handleSyncSession)
	reg.Register(uid.SMUID, uid.MethodCloseSession, m.handleCloseSession)
	return m
}

// MergeRegistry copies all handlers from src into the Manager's
// internal registry, overwriting any existing entries with the same
// (InvokingUID, MethodUID) key. Session Manager methods already
// registered by NewManager are not overwritten because they use
// uid.SMUID as the InvokingUID.
func (m *Manager) MergeRegistry(src *method.Registry) {
	src.ForEach(func(invoking, meth uid.UID, h method.Handler) {
		m.registry.Register(invoking, meth, h)
	})
}

// ProcessComPacket takes a ComPacket payload from an IF-SEND on a
// dynamic ComID, dispatches every method call it contains, and
// returns the response ComPacket payload for the next IF-RECV.
func (m *Manager) ProcessComPacket(payload []byte) ([]byte, error) {
	cp, _, err := compacket.UnmarshalComPacket(payload)
	if err != nil {
		return emptyComPacket(0, 0), nil
	}

	packets, err := cp.Packets()
	if err != nil || len(packets) == 0 {
		return emptyComPacket(cp.ComID, cp.ComIDExtension), nil
	}

	// Process only the first packet (synchronous protocol: one
	// method per ComPacket in Pyrite §3.3.4).
	pkt := packets[0]
	subs, err := pkt.SubPackets()
	if err != nil || len(subs) == 0 {
		return emptyComPacket(cp.ComID, cp.ComIDExtension), nil
	}

	// Decode the token stream from the first Data SubPacket.
	tokens, err := stream.DecodeAll(subs[0].Payload)
	if err != nil {
		return emptyComPacket(cp.ComID, cp.ComIDExtension), nil
	}

	call, _, err := method.ParseCall(tokens)
	if err != nil {
		return emptyComPacket(cp.ComID, cp.ComIDExtension), nil
	}

	// Dispatch.
	var respBytes []byte
	handler := m.registry.Lookup(call.InvokingUID, call.MethodUID)
	if handler == nil {
		respBytes = method.BuildErrorResponse(
			call.InvokingUID, call.MethodUID,
			tpertable.StatusNotAuthorized,
		)
	} else {
		ctx := &method.Context{InvokingUID: call.InvokingUID}
		if pkt.TSN != 0 || pkt.HSN != 0 {
			if sess, ok := m.sessions[pkt.TSN]; ok {
				ctx.SP = m.tper.SP(sess.SPUID)
				ctx.Authed = sess.Authed
			}
		}
		results, status := handler(ctx, call.Args)
		respBytes = method.BuildResponse(
			call.InvokingUID, call.MethodUID,
			results, status,
		)
	}

	// Wrap: tokens → SubPacket → Packet → ComPacket.
	var sub []byte
	sub = compacket.SubPacket{Kind: compacket.KindData, Payload: respBytes}.MarshalAppend(sub)
	var pktBuf []byte
	pktBuf = compacket.Packet{
		TSN:     pkt.TSN,
		HSN:     pkt.HSN,
		Payload: sub,
	}.MarshalAppend(pktBuf)
	respCP := compacket.ComPacket{
		ComID:          cp.ComID,
		ComIDExtension: cp.ComIDExtension,
		Payload:        pktBuf,
	}
	return respCP.MarshalAppend(nil), nil
}

func emptyComPacket(comID, ext uint16) []byte {
	return compacket.ComPacket{ComID: comID, ComIDExtension: ext}.MarshalAppend(nil)
}
