package tper

import (
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// minComPacketSize is the smallest buffer that Pyrite allows, both for
// the TPer's MaxComPacketSize and MaxResponseComPacketSize and for the
// MaxComPacketSize of the host.
const minComPacketSize = 2048 // Ref: Pyrite SSC v2.01 §4.1.1.1, Table 15

// reply is what the TPer sends in answer to an IF-SEND: tokens of the
// data stream, in a Packet of the session that the TPer and host session
// numbers name.
//
// Ref: Core Spec §3.2.3.3, Table 18; §3.3.10.
type reply struct {
	tsn, hsn uint32
	tokens   []byte
}

// comPacketSend processes an IF-SEND on security protocol 0x01 to a
// statically allocated ComID.
//
// Parameters:
//   - comID: the ComID.
//   - st: the state of the ComID.
//   - data: the payload; its length is the transfer length.
//
// Returns nil once the payload is processed; an error wrapping
// ErrSyncProtocolViolation if the ComID has a response that the host has
// not retrieved yet; an error wrapping ErrInvalidTransferLength if the
// payload is larger than the TPer's MaxComPacketSize; or an error of
// go-tcg-storage's encoders, which would be a bug.
//
// The TPer processes the payload before it returns, so a ComID is never
// seen processing (S2): it awaits an IF-RECV (S3) if the payload has a
// response, and an IF-SEND (S1) otherwise. While it awaits an IF-RECV,
// every IF-SEND is a violation, whatever its length, and leaves the
// pending response in place.
//
// Ref: Core Spec §3.3.10.2.1; §3.3.10.4 to §3.3.10.7; Pyrite SSC v2.01
// §3.3.1.
func (t *TPer) comPacketSend(comID uint16, st *comIDState, data []byte) error {
	if st.pending != nil {
		return fmt.Errorf("%w: ComID 0x%04x awaits an IF-RECV", ErrSyncProtocolViolation, comID)
	}
	if uint64(len(data)) > uint64(t.profile.MaxComPacketSize) {
		return fmt.Errorf("%w: IF-SEND of %d bytes to ComID 0x%04x exceeds MaxComPacketSize %d",
			ErrInvalidTransferLength, len(data), comID, t.profile.MaxComPacketSize)
	}
	r, err := t.comPacket(comID, st, data)
	if err != nil || r == nil {
		return err
	}
	st.pending, err = responseComPacket(comID, *r)
	return err
}

// comPacket finds the Packet in the payload of an IF-SEND and passes it
// to its session.
//
// Parameters:
//   - comID: the ComID of the IF-SEND.
//   - st: the state of the ComID.
//   - data: the payload of the IF-SEND.
//
// Returns the reply, nil if the TPer sends none, or an error of
// go-tcg-storage's encoder, which would be a bug.
//
// The TPer discards a payload that is not a ComPacket of the ComID or
// whose Packets do not decode (Core Spec §3.3.10.7 a; Pyrite SSC
// §3.3.4.1.3), and an empty ComPacket has no response (§3.3.10.6 S2:S1
// d). It reads the first Packet only, as the TPer reports a MaxPackets of
// 1 and may ignore the rest (§5.2.2.4.1.3). A Packet with TSN and HSN 0
// belongs to the control session, any other to the open session on the
// ComID with its TSN and HSN; the TPer discards a Packet of no session,
// because it cannot resolve the session (§3.3.10.7 a). It ignores the
// sequence numbers and acknowledgements that it does not support
// (§5.2.2.4.1.9, §5.2.2.4.1.10).
//
// A Packet cannot exceed the TPer's MaxPacketSize, because a ComPacket
// no larger than its MaxComPacketSize cannot hold one.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.3; §3.3.2; §3.3.7.1; §3.3.10.6; §5.2.2.4.1.
func (t *TPer) comPacket(comID uint16, st *comIDState, data []byte) (*reply, error) {
	var c packet.ComPacket
	if err := c.UnmarshalBinary(data); err != nil || c.ComID != comID || c.ComIDExtension != 0x0000 {
		return nil, nil
	}
	pkts, err := c.Packets()
	if err != nil || len(pkts) == 0 {
		return nil, nil
	}
	p := pkts[0]
	if p.TSN == 0 && p.HSN == 0 {
		return t.controlSession(comID, st, p)
	}
	s := t.findSession(comID, p.TSN)
	if s == nil || s.hsn != p.HSN {
		return nil, nil
	}
	return t.regularSession(s, p)
}

// controlSession runs the Session Manager on a Packet of the control
// session.
//
// Parameters:
//   - comID: the ComID of the IF-SEND.
//   - st: the state of the ComID.
//   - p: the Packet.
//
// Returns the reply, nil if the TPer sends none, or an error of
// go-tcg-storage's encoder, which would be a bug.
//
// The TPer discards a Packet whose SubPackets do not decode, or that has
// more SubPackets than its MaxSubpackets of 1 (Core Spec §5.2.2.4.1.1). It
// ignores a Credit Control SubPacket, as the synchronous protocol does
// (§5.2.2.4.1.11). An empty Packet or SubPacket has no response
// (§3.3.10.6 S2:S1 d).
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.3; §3.3.7.1.2; §3.3.10.7 a; §5.2.2.4.1.
func (t *TPer) controlSession(comID uint16, st *comIDState, p packet.Packet) (*reply, error) {
	subs, err := p.SubPackets()
	if err != nil || len(subs) != 1 || subs[0].Kind != packet.KindData {
		return nil, nil
	}
	tokens, err := t.sessionManager(comID, st, subs[0].Data)
	if err != nil || tokens == nil {
		return nil, err
	}
	return &reply{tokens: tokens}, nil
}

// regularSession runs a Packet of a regular session.
//
// Parameters:
//   - s: the session.
//   - p: the Packet.
//
// Returns the reply, nil if the TPer sends none, or an error of
// go-tcg-storage's encoder, which would be a bug.
//
// The TPer runs the data of a Packet with one Data SubPacket in the
// session and answers in a Packet of the session. It ignores a Packet
// with one Credit Control SubPacket, as the synchronous protocol does
// (Core Spec §5.2.2.4.1.11), and an empty Packet has no response
// (§3.3.10.6 S2:S1 d).
//
// The TPer aborts the session over an error in a Packet that it resolved
// to the session: SubPackets that do not decode or that are of an unknown
// kind (§3.3.10.7 b), more SubPackets than its MaxSubpackets of 1
// (§5.2.2.4.1.1), and the errors in the data that sessionData finds
// (Pyrite SSC §3.3.4.1.3). It answers the IF-SEND with CloseSession,
// which it may prepare for retrieval by the host (§3.3.10.7 b; Pyrite SSC
// §4.1.1.4), unless the data completed a method before the error: then
// the answer is the method's response, which the TPer sends as it must
// (§3.2.2.4).
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.2.3; §3.3.7.1; §3.3.10.7; §5.2.2.4.1; Pyrite SSC
// v2.01 §3.3.4.1.3.
func (t *TPer) regularSession(s *session, p packet.Packet) (*reply, error) {
	subs, err := p.SubPackets()
	switch {
	case err != nil || len(subs) > 1:
		return t.abortSession(s)
	case len(subs) == 0 || subs[0].Kind == packet.KindCreditControl:
		return nil, nil
	case subs[0].Kind != packet.KindData:
		return t.abortSession(s)
	}
	tokens, abort, err := t.sessionData(s, subs[0].Data)
	switch {
	case err != nil:
		return nil, err
	case abort && tokens == nil:
		return t.abortSession(s)
	case abort:
		t.closeSession(s)
	case tokens == nil:
		return nil, nil
	}
	return &reply{tsn: s.tsn, hsn: s.hsn, tokens: tokens}, nil
}

// abortSession aborts a session over an error in one of its payloads.
//
// Parameters:
//   - s: the session.
//
// Returns the reply, CloseSession on the control session, or an error of
// go-tcg-storage's encoder, which would be a bug.
//
// CloseSession names the session by its HSN and TSN, in that order, and
// travels on the control session, as Session Manager methods do.
//
// The caller holds t.mu.
//
// Ref: Core Spec §3.3.7.1.5; §5.2.3.5 "CloseSession"; Pyrite SSC v2.01
// §3.3.4.1.3; §4.1.1.4.
func (t *TPer) abortSession(s *session) (*reply, error) {
	t.closeSession(s)
	mc := method.NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMCloseSession, 0)
	mc.UInt(uint(s.hsn))
	mc.UInt(uint(s.tsn))
	tokens, err := marshalResponse(mc, method.StatusSuccess)
	if err != nil {
		return nil, err
	}
	return &reply{tokens: tokens}, nil
}

// responseComPacket frames a reply.
//
// Parameters:
//   - comID: the ComID.
//   - r: the reply.
//
// Returns a ComPacket of the ComID that holds one Packet of the reply's
// session with one Data SubPacket, or an error of go-tcg-storage's
// encoders, which would be a bug.
//
// SeqNumber, AckType and Acknowledgement are 0, because the TPer supports
// neither sequence numbers nor ACK/NAK (Core Spec §5.2.2.4.1.9,
// §5.2.2.4.1.10).
//
// The response respects the host's properties and the profile's limit
// for responses: the only response, to Properties, takes less than 512
// bytes, and the TPer never assumes a MaxComPacketSize below 2048 bytes
// or a MaxPacketSize below 2028 for the host, nor takes a limit below
// 2048 bytes. Methods with longer responses answer with RESPONSE_OVERFLOW
// instead when they do not fit (Pyrite SSC §3.3.1).
//
// Ref: Core Spec §3.2.3, Tables 17, 18 and 20; §5.2.2.4.1.
func responseComPacket(comID uint16, r reply) ([]byte, error) {
	sub, err := packet.SubPacket{Kind: packet.KindData, Data: r.tokens}.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("tper: encode a response: %w", err)
	}
	pkt, err := packet.Packet{TSN: r.tsn, HSN: r.hsn, Payload: sub}.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("tper: encode a response: %w", err)
	}
	b, err := packet.ComPacket{ComID: comID, Payload: pkt}.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("tper: encode a response: %w", err)
	}
	return b, nil
}

// comPacketRecv answers an IF-RECV on security protocol 0x01 from a
// statically allocated ComID.
//
// Parameters:
//   - comID: the ComID.
//   - st: the state of the ComID.
//   - allocLen: the allocation length of the IF-RECV.
//
// Returns the response ComPacket, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Without a pending response, the ComID awaits an IF-SEND and returns an
// empty ComPacket. A pending response that fits the allocation length is
// returned, and the ComID awaits the next IF-SEND. One that does not fit
// stays pending, and an empty ComPacket tells the host its size in
// OutstandingData and MinTransfer, which both count the whole ComPacket,
// headers included.
//
// Ref: Core Spec §3.2.3.2.1.4, §3.2.3.2.1.5; §3.3.10.2.1, Table 45;
// §3.3.10.5, §3.3.10.6.
func (t *TPer) comPacketRecv(comID uint16, st *comIDState, allocLen uint32) ([]byte, error) {
	switch {
	case st.pending == nil:
		return emptyComPacket(comID, 0, 0)
	case uint64(allocLen) < uint64(len(st.pending)):
		n := uint32(len(st.pending))
		return emptyComPacket(comID, n, n)
	}
	resp := st.pending
	st.pending = nil
	return resp, nil
}

// emptyComPacket encodes a ComPacket without payload for a statically
// allocated ComID.
//
// Parameters:
//   - comID: the ComID. Its extension is 0x0000, as for every statically
//     allocated ComID (Pyrite SSC v2.01 §3.3.3).
//   - outstanding: the OutstandingData field.
//   - minTransfer: the MinTransfer field.
//
// Returns the 20 bytes of the ComPacket, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Ref: Core Spec §3.2.3.2, Table 17; §3.3.10.2.1, Table 45.
func emptyComPacket(comID uint16, outstanding, minTransfer uint32) ([]byte, error) {
	b, err := packet.ComPacket{ComID: comID, OutstandingData: outstanding, MinTransfer: minTransfer}.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("tper: encode an empty ComPacket: %w", err)
	}
	return b, nil
}
