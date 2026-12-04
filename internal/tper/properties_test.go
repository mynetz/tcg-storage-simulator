package tper

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"testing"
)

// ascii returns the hex of a string, for the names in hand-written
// tokens.
func ascii(s string) string {
	return " " + hex.EncodeToString([]byte(s)) + " "
}

// propertiesCall returns the hex of a Properties call from the host.
//
// Parameters:
//   - params: the hex of its parameters, "" for none.
//
// Ref: Core Spec §3.2.4.2; §5.2.2.1.
func propertiesCall(params string) string {
	return "F8" + hexSMUID + hexProperties + "F0 " + params + " F1" + hexStatusOK
}

// hostPropertiesParam returns the hex of the HostProperties parameter, the
// optional parameter named 0.
//
// Parameters:
//   - entries: the hex of its named values.
//
// Ref: Core Spec §3.2.4.1; §5.2.2.1.1.
func hostPropertiesParam(entries string) string {
	return "F2 00 F0 " + entries + " F1 F3"
}

// hexProperty returns the hex of a named value with a byte name and a
// uinteger value of 1, 2, 4 or 8 bytes, written by hand: a short atom of
// up to 15 bytes or a medium atom for the name, and the shortest of these
// widths for the value.
//
// Ref: Core Spec §3.2.2.3.1, Tables 05, 07 and 10; §3.2.2.3.2.1.
func hexProperty(name string, value uint64) string {
	n := fmt.Sprintf("%02X", 0xA0|len(name))
	if len(name) > 15 {
		n = fmt.Sprintf("D0 %02X", len(name))
	}
	var v string
	switch {
	case value < 64:
		v = fmt.Sprintf("%02X", value)
	case value <= 0xFFFF:
		v = fmt.Sprintf("82 %04X", value)
	case value <= 0xFFFFFFFF:
		v = fmt.Sprintf("84 %08X", value)
	default:
		v = fmt.Sprintf("88 %016X", value)
	}
	return " F2 " + n + ascii(name) + v + " F3 "
}

// defaultTPerProperties is the hex of the TPer properties of the default
// profile, written by hand from Pyrite SSC v2.01 Table 15, whose order it
// follows, and the atom encodings of Core Spec Tables 05, 07 and 10. It
// lacks MaxTransactionLimit, which a TPer without transactions omits
// (Core Spec §3.3.7.3.1), and reports no limit for responses as 2^32 - 1.
var defaultTPerProperties = "F0" +
	"F2 D0 10" + ascii("MaxComPacketSize") + "82 08 00 F3" +
	"F2 D0 18" + ascii("MaxResponseComPacketSize") + "84 FF FF FF FF F3" +
	"F2 AD" + ascii("MaxPacketSize") + "82 07 EC F3" +
	"F2 AF" + ascii("MaxIndTokenSize") + "82 07 C8 F3" +
	"F2 AA" + ascii("MaxPackets") + "01 F3" +
	"F2 AD" + ascii("MaxSubpackets") + "01 F3" +
	"F2 AA" + ascii("MaxMethods") + "01 F3" +
	"F2 AB" + ascii("MaxSessions") + "01 F3" +
	"F2 D0 12" + ascii("MaxAuthentications") + "02 F3" +
	"F2 D0 11" + ascii("DefSessionTimeout") + "00 F3" +
	"F1"

// hexInitialHostProperties is the hex of the HostProperties that the TPer
// returns if the host offers none of them, or values below the minimums:
// the initial assumptions of Pyrite SSC v2.01 Table 15.
var hexInitialHostProperties = hostPropertiesParam(
	"F2 D0 10" + ascii("MaxComPacketSize") + "82 08 00 F3" +
		"F2 AD" + ascii("MaxPacketSize") + "82 07 EC F3" +
		"F2 AF" + ascii("MaxIndTokenSize") + "82 07 C8 F3" +
		"F2 AA" + ascii("MaxPackets") + "01 F3" +
		"F2 AD" + ascii("MaxSubpackets") + "01 F3" +
		"F2 AA" + ascii("MaxMethods") + "01 F3")

// hexNoLimitHostProperties is the hex of the HostProperties that the TPer
// returns with the default profile if the host sets no limit for any of
// them: 0, as Core Spec Table 167 defines it.
var hexNoLimitHostProperties = hostPropertiesParam(
	"F2 D0 10" + ascii("MaxComPacketSize") + "00 F3" +
		"F2 AD" + ascii("MaxPacketSize") + "00 F3" +
		"F2 AF" + ascii("MaxIndTokenSize") + "00 F3" +
		"F2 AA" + ascii("MaxPackets") + "00 F3" +
		"F2 AD" + ascii("MaxSubpackets") + "00 F3" +
		"F2 AA" + ascii("MaxMethods") + "00 F3")

// hexWideHostProperties is the hex of HostProperties with values beyond 32
// bits, in the order of Pyrite SSC v2.01 Table 15, as the host sends and
// the TPer returns them with the default profile.
var hexWideHostProperties = hostPropertiesParam(
	hexProperty("MaxComPacketSize", 1<<32) +
		hexProperty("MaxPacketSize", 1<<40) +
		hexProperty("MaxIndTokenSize", math.MaxUint64) +
		hexProperty("MaxPackets", 1<<32) +
		hexProperty("MaxSubpackets", 1<<33) +
		hexProperty("MaxMethods", 1<<34))

// propertiesResponse returns the hex of the TPer's response to a
// Properties call with the default profile.
//
// Parameters:
//   - host: the hex of the HostProperties parameter in the response, ""
//     for none.
//
// Ref: Core Spec §5.2.1; §5.2.2.1.2.
func propertiesResponse(host string) string {
	return "F8" + hexSMUID + hexProperties + "F0 " + defaultTPerProperties + host + " F1" + hexStatusOK
}

// propertiesFailed returns the hex of the TPer's response to a Properties
// call that fails.
//
// Parameters:
//   - status: the status of the method.
//
// Ref: Core Spec §3.2.4.2; Table 166.
func propertiesFailed(status byte) string {
	return "F8" + hexSMUID + hexProperties + fmt.Sprintf("F0 F1 F9 F0 %02X 00 00 F1", status)
}

// goTCGStorageHostProperties are the HostProperties that go-tcg-storage's
// core.NewControlSession offers, written from its source: a buffer of
// 1 MiB, 1024 Packets and SubPackets, and the properties of capabilities
// that it does not support.
var goTCGStorageHostProperties = hostPropertiesParam(
	hexProperty("MaxMethods", 1) +
		hexProperty("MaxSubpackets", 1024) +
		hexProperty("MaxPacketSize", 1048556) +
		hexProperty("MaxPackets", 1024) +
		hexProperty("MaxComPacketSize", 1048576) +
		hexProperty("MaxIndTokenSize", 1048520) +
		hexProperty("MaxAggTokenSize", 1048520) +
		hexProperty("ContinuedTokens", 0) +
		hexProperty("SequenceNumbers", 0) +
		hexProperty("AckNak", 0) +
		hexProperty("Asynchronous", 0))

// hexGoTCGStorageHostProperties is the hex of the HostProperties that the
// TPer returns to go-tcg-storage: the values it offers for the properties
// that the TPer supports, in the order of Pyrite SSC v2.01 Table 15.
var hexGoTCGStorageHostProperties = hostPropertiesParam(
	"F2 D0 10" + ascii("MaxComPacketSize") + "84 00 10 00 00 F3" +
		"F2 AD" + ascii("MaxPacketSize") + "84 00 0F FF EC F3" +
		"F2 AF" + ascii("MaxIndTokenSize") + "84 00 0F FF C8 F3" +
		"F2 AA" + ascii("MaxPackets") + "82 04 00 F3" +
		"F2 AD" + ascii("MaxSubpackets") + "82 04 00 F3" +
		"F2 AA" + ascii("MaxMethods") + "01 F3")

// exchange sends a call to the control session of a ComID and returns the
// response ComPacket, failing the test if the TPer rejects a command.
func exchange(t *testing.T, tp *TPer, comID uint16, call string) []byte {
	t.Helper()
	if err := tp.IFSend(ProtocolTCG, comID, comPacketOf(comID, 0, packetOf(0, 0, subPacketOf(0, unhex(t, call))))); err != nil {
		t.Fatalf("IFSend(0x01, 0x%04x): %v", comID, err)
	}
	resp, err := tp.IFRecv(ProtocolTCG, comID, 2048)
	if err != nil {
		t.Fatalf("IFRecv(0x01, 0x%04x): %v", comID, err)
	}
	return resp
}

// TestProperties answers Properties calls with the default profile: the
// TPer properties always, and the HostProperties if the host sent them.
// The TPer takes the host's values as offered, 0 as no limit and values
// beyond 32 bits included, and uses the initial assumptions in place of
// values below them.
//
// Ref: Core Spec §5.2.2.1 to §5.2.2.4; §5.2.2.2, Table 167; Pyrite SSC
// v2.01 §4.1.1.1, Table 15.
func TestProperties(t *testing.T) {
	tests := []struct {
		name string
		call string
		resp string
	}{
		{"without HostProperties", propertiesCall(""), propertiesResponse("")},
		{"HostProperties of go-tcg-storage", propertiesCall(goTCGStorageHostProperties), propertiesResponse(hexGoTCGStorageHostProperties)},
		{"empty HostProperties", propertiesCall(hostPropertiesParam("")), propertiesResponse(hexInitialHostProperties)},
		{
			"HostProperties below the minimums",
			propertiesCall(hostPropertiesParam(hexProperty("MaxComPacketSize", 1024) + hexProperty("MaxPacketSize", 1004) +
				hexProperty("MaxIndTokenSize", 968))),
			propertiesResponse(hexInitialHostProperties),
		},
		{
			"HostProperties without limits",
			propertiesCall(hostPropertiesParam(hexProperty("MaxMethods", 0) + hexProperty("MaxSubpackets", 0) +
				hexProperty("MaxPacketSize", 0) + hexProperty("MaxPackets", 0) +
				hexProperty("MaxComPacketSize", 0) + hexProperty("MaxIndTokenSize", 0))),
			propertiesResponse(hexNoLimitHostProperties),
		},
		{"HostProperties beyond 32 bits", propertiesCall(hexWideHostProperties), propertiesResponse(hexWideHostProperties)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := exchange(t, newTPer(t), 0x1000, tc.call)
			if want := controlComPacket(unhex(t, tc.resp)); !bytes.Equal(got, want) {
				t.Errorf("response =\n% x\nwant\n% x", got, want)
			}
		})
	}
}

// responseProperties returns the properties in the response to
// Properties, by name, read with the TPer's own parser, as the response
// is a call.
//
// Returns the TPer properties and the HostProperties, nil if the response
// has none.
func responseProperties(t *testing.T, resp []byte) (tper, host map[string]uint64) {
	t.Helper()
	// The data of the only SubPacket follows the three headers; its
	// Length is at byte 8 of the SubPacket header (Table 20).
	if len(resp) < 56 {
		t.Fatalf("response % x has no SubPacket", resp)
	}
	n := int(binary.BigEndian.Uint32(resp[52:56]))
	if len(resp) < 56+n {
		t.Fatalf("response % x is shorter than its SubPacket", resp)
	}
	toks, ok := payloadTokens(resp[56 : 56+n])
	if !ok {
		t.Fatalf("response % x has unsupported tokens", resp)
	}
	c, err := parseCall(toks)
	if err != nil || len(c.params) == 0 {
		t.Fatalf("response % x is not a call with results: %v", resp, err)
	}
	values := func(l any) map[string]uint64 {
		m := map[string]uint64{}
		for _, v := range l.(list) {
			n := v.(named)
			m[string(n.name.([]byte))] = n.value.(uint64)
		}
		return m
	}
	tper = values(c.params[0])
	if len(c.params) > 1 {
		host = values(c.params[1].(named).value)
	}
	return tper, host
}

// TestPropertiesBuffer answers Properties with a receive buffer of
// 64 KiB. The TPer reports the buffer and no limit for responses, as
// 2^32 - 1, takes the host's values as offered, uses the initial
// assumptions in place of values below them, ignores the host's
// MaxResponseComPacketSize, and keeps the values of earlier calls for
// properties the host omits.
//
// Ref: Core Spec §5.2.2.3, §5.2.2.4; Pyrite SSC v2.01 §4.1.1.1, Table 15.
func TestPropertiesBuffer(t *testing.T) {
	p := Pyrite()
	p.MaxComPacketSize = 64 << 10
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp := exchange(t, tp, 0x1000, propertiesCall(hostPropertiesParam(
		hexProperty("MaxComPacketSize", 1<<20)+hexProperty("MaxPacketSize", 100)+
			hexProperty("MaxIndTokenSize", 32768)+hexProperty("MaxPackets", 1024)+
			hexProperty("MaxResponseComPacketSize", 4096))))
	tper, host := responseProperties(t, resp)
	wantTPer := map[string]uint64{
		"MaxComPacketSize": 65536, "MaxResponseComPacketSize": 4294967295, "MaxPacketSize": 65516,
		"MaxIndTokenSize": 65480, "MaxPackets": 1, "MaxSubpackets": 1, "MaxMethods": 1,
		"MaxSessions": 1, "MaxAuthentications": 2, "DefSessionTimeout": 0,
	}
	wantHost := map[string]uint64{
		"MaxComPacketSize": 1 << 20, "MaxPacketSize": 2028, "MaxIndTokenSize": 32768,
		"MaxPackets": 1024, "MaxSubpackets": 1, "MaxMethods": 1,
	}
	if !reflect.DeepEqual(tper, wantTPer) {
		t.Errorf("TPer properties = %v, want %v", tper, wantTPer)
	}
	if !reflect.DeepEqual(host, wantHost) {
		t.Errorf("HostProperties = %v, want %v", host, wantHost)
	}

	resp = exchange(t, tp, 0x1000, propertiesCall(hostPropertiesParam(hexProperty("MaxPacketSize", 4096))))
	wantHost["MaxPacketSize"] = 4096
	if _, host := responseProperties(t, resp); !reflect.DeepEqual(host, wantHost) {
		t.Errorf("HostProperties of the second call = %v, want %v", host, wantHost)
	}
}

// TestPropertiesResponseLimit answers Properties with a profile that
// limits responses to 4096 bytes. The TPer reports the limit and lowers
// the host's sizes beyond what such a ComPacket holds, no limit
// included; the counts and the sizes within the limit stay as offered.
//
// Ref: Core Spec §5.2.2.2, Table 167; §5.2.2.4.1; Pyrite SSC v2.01
// §4.1.1.1, Table 15.
func TestPropertiesResponseLimit(t *testing.T) {
	p := Pyrite()
	p.MaxResponseComPacketSize = 4096
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp := exchange(t, tp, 0x1000, propertiesCall(hostPropertiesParam(
		hexProperty("MaxComPacketSize", 0)+hexProperty("MaxPacketSize", 3000)+
			hexProperty("MaxIndTokenSize", 1<<20)+hexProperty("MaxPackets", 0))))
	tper, host := responseProperties(t, resp)
	if got := tper["MaxResponseComPacketSize"]; got != 4096 {
		t.Errorf("TPer MaxResponseComPacketSize = %d, want 4096", got)
	}
	wantHost := map[string]uint64{
		"MaxComPacketSize": 4096, "MaxPacketSize": 3000, "MaxIndTokenSize": 4040,
		"MaxPackets": 0, "MaxSubpackets": 1, "MaxMethods": 1,
	}
	if !reflect.DeepEqual(host, wantHost) {
		t.Errorf("HostProperties = %v, want %v", host, wantHost)
	}
}

// TestPropertiesPerComID sets the HostProperties on the first of two
// ComIDs; the second keeps the initial assumptions.
//
// Ref: Core Spec §5.2.2.1; §5.2.2.4.1.
func TestPropertiesPerComID(t *testing.T) {
	p := Pyrite()
	p.NumComIDs = 2
	tp, err := New(p, &countingReader{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	exchange(t, tp, 0x1000, propertiesCall(hostPropertiesParam(hexProperty("MaxComPacketSize", 4096))))
	_, host := responseProperties(t, exchange(t, tp, 0x1001, propertiesCall(hostPropertiesParam(""))))
	if host["MaxComPacketSize"] != 2048 {
		t.Errorf("MaxComPacketSize of ComID 0x1001 = %d, want 2048", host["MaxComPacketSize"])
	}
}

// TestPropertiesFailures sends Properties calls that fail. The response
// carries the status and no results, and the HostProperties keep their
// values.
//
// Ref: Core Spec §3.2.2.4.2 item 4; §3.2.4.2; §5.2.2.1.
func TestPropertiesFailures(t *testing.T) {
	tests := []struct {
		name   string
		call   string
		status byte
	}{
		{"required parameter", propertiesCall("01"), 0x0C},
		{"optional parameter 1", propertiesCall("F2 01 F0 F1 F3"), 0x0C},
		{"optional parameter named by a string", propertiesCall("F2 AE" + ascii("HostProperties") + "F0 F1 F3"), 0x0C},
		{"HostProperties twice", propertiesCall(hostPropertiesParam("") + hostPropertiesParam("")), 0x0C},
		{"HostProperties not a list", propertiesCall("F2 00 01 F3"), 0x0C},
		{"property not a named value", propertiesCall(hostPropertiesParam("01")), 0x0C},
		{"property named by an integer", propertiesCall(hostPropertiesParam("F2 01 01 F3")), 0x0C},
		{"property value not a uinteger", propertiesCall(hostPropertiesParam("F2 D0 10" + ascii("MaxComPacketSize") + "A1 01 F3")), 0x0C},
		{"unexpected token", propertiesCall("F2 00 F0 F9 F1 F3"), 0x0C},
		{"aborted by the host", "F8" + hexSMUID + hexProperties + "F0" + hostPropertiesParam(hexProperty("MaxPacketSize", 4096)) + "F1 F9 F0 3F 00 00 F1", 0x3F},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTPer(t)
			got := exchange(t, tp, 0x1000, tc.call)
			if want := controlComPacket(unhex(t, propertiesFailed(tc.status))); !bytes.Equal(got, want) {
				t.Errorf("response =\n% x\nwant\n% x", got, want)
			}
			_, host := responseProperties(t, exchange(t, tp, 0x1000, propertiesCall(hostPropertiesParam(""))))
			if host["MaxPacketSize"] != 2028 {
				t.Errorf("MaxPacketSize after the failed call = %d, want 2028", host["MaxPacketSize"])
			}
		})
	}
}

// TestPropertiesIgnoresUnsupported sends HostProperties with properties
// the TPer does not support, of any type. It ignores them and does not
// return them.
//
// Ref: Core Spec §5.2.2.3; §5.2.2.4.2.
func TestPropertiesIgnoresUnsupported(t *testing.T) {
	call := propertiesCall(hostPropertiesParam(
		hexProperty("AckNak", 1) + hexProperty("SequenceNumbers", 0) +
			"F2 A3" + ascii("Foo") + "F0 01 F1 F3" + "F2 A3" + ascii("Bar") + "A1 01 F3"))
	got := exchange(t, newTPer(t), 0x1000, call)
	if want := controlComPacket(unhex(t, propertiesResponse(hexInitialHostProperties))); !bytes.Equal(got, want) {
		t.Errorf("response =\n% x\nwant\n% x", got, want)
	}
}
