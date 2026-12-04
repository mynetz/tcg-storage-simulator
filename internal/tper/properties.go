package tper

import (
	"bytes"
	"fmt"
	"math"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// packetOverhead is the number of bytes that a ComPacket with one Packet
// and one SubPacket adds to the data of the SubPacket.
const packetOverhead = packet.ComPacketHeaderSize + packet.PacketHeaderSize + packet.SubPacketHeaderSize // Ref: Core Spec §5.2.2.4, Table 168

// noLimit is the value of a communication property that sets no limit,
// for each property of a size, a count or a timeout that the TPer reports
// or supports for the host.
const noLimit = 0 // Ref: Core Spec §5.2.2.2, Table 167

// property is a communication property and its value.
//
// Ref: Core Spec §5.2.2.2, Table 167.
type property struct {
	name  string
	value uint32
}

// tperProperties returns the communication properties of the TPer.
//
// Returns the properties that Pyrite requires the TPer to report, in the
// order of Table 15, except MaxTransactionLimit. The receive buffer of
// the profile sets MaxComPacketSize, and MaxPacketSize and
// MaxIndTokenSize follow from it as in the initial assumptions (Core Spec
// Table 168). MaxResponseComPacketSize is the profile's limit for
// responses. Without a limit, the TPer reports the most that one IF-RECV
// transfers, 2^32 - 1 bytes, as an allocation length counts 32 bits:
// noLimit, which Table 167 also allows, falls short of the 2048 bytes that
// Pyrite requires as a number (Table 15), and the TCG test case UCT-02
// checks it as one. The TPer takes and sends one Packet with one
// SubPacket and one method at a time. MaxSessions and MaxAuthentications
// are the minimums, which its sessions keep to. Session timeouts are not
// implemented, so DefSessionTimeout is noLimit.
//
// The TPer omits the properties of capabilities it lacks (Core Spec
// §5.2.2.2): MaxReadSessions for read-only sessions, which Pyrite does
// not require (§4.1.1.2); MaxAggTokenSize and ContinuedTokens for
// continued tokens; SequenceNumbers and AckNak; and Asynchronous, as the
// TPer implements the synchronous protocol only. Hosts keep their initial
// assumptions for these (Core Spec §5.2.2.4).
//
// It omits MaxTransactionLimit as well, because it does not support
// transactions (issue #10), as Core Spec §3.3.7.3.1 requires of such a
// TPer. Pyrite requires transactions, with a MaxTransactionLimit of at
// least 1 (Table 15), so here the TPer follows the Core Spec rather than
// Pyrite. Without the property, transaction control tokens are invalid
// tokens (§3.2.2.4.1), which payloadTokens rejects.
//
// Ref: Core Spec §5.2.2.2, Table 167; §3.3.7.3.1; Pyrite SSC v2.01
// §4.1.1.1, Table 15. TCG Storage Opal Family Test Cases v1.02, UCT-02.
func (t *TPer) tperProperties() []property {
	buf := t.profile.MaxComPacketSize
	resp := t.profile.MaxResponseComPacketSize
	if resp == noLimit {
		resp = math.MaxUint32
	}
	return []property{
		{"MaxComPacketSize", buf},
		{"MaxResponseComPacketSize", resp},
		{"MaxPacketSize", buf - packet.ComPacketHeaderSize},
		{"MaxIndTokenSize", buf - packetOverhead},
		{"MaxPackets", 1},
		{"MaxSubpackets", 1},
		{"MaxMethods", 1},
		{"MaxSessions", maxSessions},
		{"MaxAuthentications", maxAuthentications},
		{"DefSessionTimeout", noLimit},
	}
}

// hostProperties are the communication properties of the host on a
// ComID, as the TPer uses them for what it sends. Each is a size or a
// count, or noLimit for none.
//
// Ref: Core Spec §5.2.2.2, Table 167; §5.2.2.3; §5.2.2.4.1; Pyrite SSC
// v2.01 §4.1.1.1, Table 15.
type hostProperties struct {
	maxComPacketSize uint64
	maxPacketSize    uint64
	maxIndTokenSize  uint64
	maxPackets       uint64
	maxSubpackets    uint64
	maxMethods       uint64
}

// hostProperty is a host property that the TPer supports: its name, the
// field that holds it, and the values the TPer uses.
type hostProperty struct {
	name  string
	value *uint64
	// min is the initial assumption, the smallest value the TPer uses.
	min uint64
	// max is the largest value the TPer uses, or noLimit if it uses any.
	max uint64
}

// properties returns the host properties that the TPer supports.
//
// Parameters:
//   - limit: the profile's limit for the ComPackets that the TPer sends,
//     or noLimit.
//
// Returns the properties in the order of Pyrite Table 15, each pointing
// into h.
//
// The minimum of each property is the initial assumption that Pyrite
// sets. The maximum Pyrite leaves to the vendor: for the size of a
// ComPacket it is the profile's limit for responses, and for a Packet and
// a token that limit less the headers around them. Without a limit, and
// for the counts, there is no maximum: the TPer builds its responses in
// memory, and it sends one Packet with one SubPacket and one method,
// which any count allows. The TPer does not support the host's
// MaxResponseComPacketSize, which Pyrite lets it ignore, nor the
// properties of the capabilities it lacks (see tperProperties).
//
// Ref: Pyrite SSC v2.01 §4.1.1.1, Table 15; Core Spec §5.2.2.4, Table 168.
func (h *hostProperties) properties(limit uint32) []hostProperty {
	size := func(headers uint64) uint64 {
		if limit == noLimit {
			return noLimit
		}
		return uint64(limit) - headers
	}
	return []hostProperty{
		{"MaxComPacketSize", &h.maxComPacketSize, minComPacketSize, size(0)},
		{"MaxPacketSize", &h.maxPacketSize, minComPacketSize - packet.ComPacketHeaderSize, size(packet.ComPacketHeaderSize)},
		{"MaxIndTokenSize", &h.maxIndTokenSize, minComPacketSize - packetOverhead, size(packetOverhead)},
		{"MaxPackets", &h.maxPackets, 1, noLimit},
		{"MaxSubpackets", &h.maxSubpackets, 1, noLimit},
		{"MaxMethods", &h.maxMethods, 1, noLimit},
	}
}

// set sets a host property to the value that the host offers.
//
// Parameters:
//   - v: the value.
//
// A value of 0 is no limit for each host property that the TPer
// supports (Core Spec Table 167), not a value below the minimum, so the
// TPer uses it as no limit, or its maximum if it has one. In place of a
// value below the minimum it uses the minimum (§5.2.2.3, §5.2.2.4), and
// in place of a value above its maximum the maximum (Pyrite SSC Table 15).
//
// Ref: Core Spec §5.2.2.2, Table 167; §5.2.2.3; §5.2.2.4; Pyrite SSC
// v2.01 §4.1.1.1, Table 15.
func (p hostProperty) set(v uint64) {
	switch {
	case v == noLimit:
		*p.value = p.max
	case v < p.min:
		*p.value = p.min
	case p.max != noLimit && v > p.max:
		*p.value = p.max
	default:
		*p.value = v
	}
}

// initialHostProperties returns what the TPer assumes about the host
// before Properties tells it more.
//
// Returns the minimum of every property, which is the initial assumption.
//
// Ref: Core Spec §5.2.2.4; Pyrite SSC v2.01 §4.1.1.1, Table 15.
func initialHostProperties() hostProperties {
	var h hostProperties
	for _, p := range h.properties(noLimit) {
		*p.value = p.min
	}
	return h
}

// properties runs the Properties method on the control session of a
// ComID.
//
// Parameters:
//   - st: the state of the ComID.
//   - params: the parameters of the call.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// The only parameter is the optional HostProperties, named 0, a list of
// named values. Any other parameter, a HostProperties that is not a list
// of named values with byte names, or a property the TPer supports with
// a value that is not a uinteger fails the method with INVALID_PARAMETER,
// as a type mismatch (Core Spec §3.2.2.4.2). Properties the TPer does not
// support are ignored and not returned (§5.2.2.3).
//
// The TPer takes the host's values as offered, 0 as no limit, and
// changes only those beyond its minimum or maximum (see hostProperty.set).
// It returns the values it uses (§5.2.2.1.2.2), so a host never sizes its
// requests for responses that the TPer cannot send. The values replace
// those of earlier calls on the ComID, and only if the call succeeds.
//
// Ref: Core Spec §5.2.2.1 to §5.2.2.4; Pyrite SSC v2.01 §4.1.1.1,
// Table 15.
func (t *TPer) properties(st *comIDState, params list) ([]byte, error) {
	host := st.host
	sent := false
	for _, param := range params {
		n, ok := param.(named)
		if name, isUint := n.name.(uint64); !ok || !isUint || name != method.PropertiesHostProperties || sent {
			return propertiesFailure(method.StatusInvalidParameter)
		}
		sent = true
		values, ok := n.value.(list)
		if !ok {
			return propertiesFailure(method.StatusInvalidParameter)
		}
		for _, v := range values {
			hp, ok := v.(named)
			name, isBytes := hp.name.([]byte)
			if !ok || !isBytes {
				return propertiesFailure(method.StatusInvalidParameter)
			}
			for _, p := range host.properties(t.profile.MaxResponseComPacketSize) {
				if !bytes.Equal(name, []byte(p.name)) {
					continue
				}
				value, ok := hp.value.(uint64)
				if !ok {
					return propertiesFailure(method.StatusInvalidParameter)
				}
				p.set(value)
			}
		}
	}
	st.host = host

	mc := method.NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMProperties, 0)
	mc.StartList()
	for _, p := range t.tperProperties() {
		mc.NamedUInt(p.name, uint(p.value))
	}
	mc.EndList()
	if sent {
		// The TPer returns every host property it supports, with the
		// value it uses (§5.2.2.1.2.2, §5.2.2.3).
		mc.StartOptionalParameter(method.PropertiesHostProperties, "HostProperties")
		mc.StartList()
		for _, p := range host.properties(t.profile.MaxResponseComPacketSize) {
			mc.NamedUInt(p.name, uint(*p.value))
		}
		mc.EndList()
		mc.EndOptionalParameter()
	}
	return marshalResponse(mc, method.StatusSuccess)
}

// propertiesFailure returns the response to a Properties call that fails.
//
// Parameters:
//   - status: the status of the method.
//
// Returns the tokens of the response, without results, or an error of
// go-tcg-storage's encoder, which would be a bug.
//
// A Session Manager method that fails answers in its normal format with
// the status (Core Spec §3.2.4.2); a failed method may return an empty
// list of results.
func propertiesFailure(status method.Status) ([]byte, error) {
	return marshalResponse(method.NewMethodCall(uid.InvokeIDSMU, uid.MethodIDSMProperties, 0), status)
}

// marshalResponse encodes the response to a Session Manager method, which
// is a call of the same method from the TPer to the host.
//
// Parameters:
//   - mc: the call, with its parameters.
//   - status: the status of the method.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Ref: Core Spec §5.2.1; §3.2.4.2.
func marshalResponse(mc *method.MethodCall, status method.Status) ([]byte, error) {
	b, err := mc.MarshalBinaryWithStatus(status)
	if err != nil {
		return nil, fmt.Errorf("tper: encode a Session Manager response: %w", err)
	}
	return b, nil
}
