package tper

import (
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/stream"
)

// Parts of method calls on the Session Manager, written from Core Spec
// §3.2.4.2 and Table 241.
const (
	hexSMUID      = " A8 00 00 00 00 00 00 00 FF "
	hexProperties = " A8 00 00 00 00 00 00 FF 01 "
	hexStatusOK   = " F9 F0 00 00 00 F1 "
)

// unhex decodes a hex string with spaces, as the test vectors are written.
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad test vector %q: %v", s, err)
	}
	return b
}

// tokensOf decodes the hex of a payload into the tokens that parseCall
// reads, and fails the test if the TPer would discard the payload.
func tokensOf(t testing.TB, s string) []stream.RawToken {
	t.Helper()
	toks, ok := payloadTokens(unhex(t, s))
	if !ok {
		t.Fatalf("payload %q has unsupported tokens", s)
	}
	return toks
}

var (
	smuid      = [8]byte{0, 0, 0, 0, 0, 0, 0, 0xFF}
	properties = [8]byte{0, 0, 0, 0, 0, 0, 0xFF, 0x01}
)

// TestPayloadTokens checks which tokens the TPer takes: Empty atoms are
// dropped, and tokens that it cannot decode or does not support make it
// discard the payload. Without transactions, the transaction control
// tokens are among them.
//
// Ref: Core Spec §3.2.2.3.1.5; §3.2.2.4.1 items 4 and 6; Pyrite SSC v2.01
// §3.3.4.1.1, Table 13; §3.3.4.1.3.
func TestPayloadTokens(t *testing.T) {
	toks, ok := payloadTokens(unhex(t, "FF F8 FF 01 FF"))
	want := []stream.RawToken{{Offset: 1, Value: stream.Call}, {Offset: 3, Value: uint64(1)}}
	if !ok || !reflect.DeepEqual(toks, want) {
		t.Errorf("payloadTokens = %#v, %t; want %#v", toks, ok, want)
	}
	for name, data := range map[string]string{
		"signed tiny atom":        "41",
		"signed short atom":       "91 FF",
		"continued byte atom":     "B1 61 A1 62",
		"reserved token":          "F4",
		"truncated atom":          "82 01",
		"medium atom of length 0": "C0 00",
		"Start Transaction":       "FB 00",
		"End Transaction":         "FC 00",
	} {
		if _, ok := payloadTokens(unhex(t, data)); ok {
			t.Errorf("payloadTokens(%s) took the %s", data, name)
		}
	}
}

// TestParseCall parses method calls the TPer processes.
//
// Ref: Core Spec §3.2.4.1, §3.2.4.2; §5.2.2.1.
func TestParseCall(t *testing.T) {
	tests := []struct {
		name string
		data string
		want call
	}{
		{
			name: "without parameters",
			data: "F8" + hexSMUID + hexProperties + "F0 F1" + hexStatusOK,
			want: call{invokingID: smuid, methodID: properties, params: list{}},
		},
		{
			name: "HostProperties",
			data: "F8" + hexSMUID + hexProperties +
				"F0 F2 00 F0 F2 AA 4D 61 78 4D 65 74 68 6F 64 73 01 F3 F1 F3 F1" + hexStatusOK,
			want: call{invokingID: smuid, methodID: properties, params: list{
				named{name: uint64(0), value: list{named{name: []byte("MaxMethods"), value: uint64(1)}}},
			}},
		},
		{
			name: "values of every kind",
			data: "F8" + hexSMUID + hexProperties + "F0 01 F0 F0 F1 F1 A1 61 F2 A1 62 F0 F1 F3 F1" + hexStatusOK,
			want: call{invokingID: smuid, methodID: properties, params: list{
				uint64(1), list{list{}}, []byte("a"), named{name: []byte("b"), value: list{}},
			}},
		},
		{
			name: "aborted by the host",
			data: "F8" + hexSMUID + hexProperties + "F0 F1 F9 F0 01 00 00 F1",
			want: call{invokingID: smuid, methodID: properties, params: list{}, status: 1},
		},
		{
			name: "status list of four values",
			data: "F8" + hexSMUID + hexProperties + "F0 F1 F9 F0 00 00 00 00 F1",
			want: call{invokingID: smuid, methodID: properties, params: list{}},
		},
		{
			name: "tokens after the call",
			data: "F8" + hexSMUID + hexProperties + "F0 F1" + hexStatusOK + "F8 01 F1",
			want: call{invokingID: smuid, methodID: properties, params: list{}, end: 11},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			toks := tokensOf(t, tc.data)
			if tc.want.end == 0 {
				tc.want.end = len(toks)
			}
			got, err := parseCall(toks)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("parseCall = %#v, %v; want %#v", got, err, tc.want)
			}
		})
	}
}

// TestParseCallIgnored parses payloads without a complete method call:
// tokens before the call, unexpected tokens in its header or status list,
// and calls that end early. A control session ignores them all; a regular
// session fails a call with an unexpected token in its header and aborts
// the session for the others.
//
// Ref: Core Spec §3.2.2.4.2 items 2, 3 and 5; §3.3.10.3 a.
func TestParseCallIgnored(t *testing.T) {
	tests := map[string]struct {
		data string
		err  error
	}{
		"empty payload":               {"", errNoCall},
		"token before the call":       {"01 F8" + hexSMUID + hexProperties + "F0 F1" + hexStatusOK, errNoCall},
		"Call alone":                  {"F8", errNoCall},
		"integer as InvokingID":       {"F8 01" + hexProperties + "F0 F1" + hexStatusOK, errHeader},
		"InvokingID of 7 bytes":       {"F8 A7 00 00 00 00 00 00 00" + hexProperties + "F0 F1" + hexStatusOK, errHeader},
		"End List after Call":         {"F8 F1" + hexSMUID + hexProperties + "F0 F1" + hexStatusOK, errHeader},
		"no parameter list":           {"F8" + hexSMUID + hexProperties + hexStatusOK, errHeader},
		"parameter list not closed":   {"F8" + hexSMUID + hexProperties + "F0 01", errNoCall},
		"no End of Data":              {"F8" + hexSMUID + hexProperties + "F0 F1 F0 00 00 00 F1", errNoCall},
		"no status list":              {"F8" + hexSMUID + hexProperties + "F0 F1 F9", errNoCall},
		"status list not closed":      {"F8" + hexSMUID + hexProperties + "F0 F1 F9 F0 00 00 00", errNoCall},
		"empty status list":           {"F8" + hexSMUID + hexProperties + "F0 F1 F9 F0 F1", errNoCall},
		"byte sequence in the status": {"F8" + hexSMUID + hexProperties + "F0 F1 F9 F0 A1 00 00 00 F1", errNoCall},
		"list in the status":          {"F8" + hexSMUID + hexProperties + "F0 F1 F9 F0 00 F0 F1 00 F1", errNoCall},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got, err := parseCall(tokensOf(t, tc.data)); !errors.Is(err, tc.err) {
				t.Errorf("parseCall = %#v, %v; want %v", got, err, tc.err)
			}
		})
	}
}

// TestParseCallParams parses calls whose parameter list holds an
// unexpected token. The method fails with INVALID_PARAMETER, so parseCall
// returns its header and status with the error.
//
// Ref: Core Spec §3.2.2.4.2 item 4.
func TestParseCallParams(t *testing.T) {
	tests := map[string]string{
		"End of Data":            "F9",
		"Call":                   "F8",
		"End of Session":         "FA",
		"End Name without name":  "F3",
		"list as name":           "F2 F0 F1 01 F3",
		"name without value":     "F2 00 F3",
		"name without End Name":  "F2 00 01",
		"value after a name":     "F2 00 01 02 F3",
		"unexpected in a list":   "F0 01 F9 F1",
		"unexpected in a name":   "F2 00 F0 F3 F1 F3",
		"End Name after a value": "01 F3",
	}
	for name, params := range tests {
		t.Run(name, func(t *testing.T) {
			data := "F8" + hexSMUID + hexProperties + "F0 " + params + " F1 F9 F0 05 00 00 F1"
			toks := tokensOf(t, data)
			got, err := parseCall(toks)
			want := call{invokingID: smuid, methodID: properties, status: 5, end: len(toks)}
			if !errors.Is(err, errParams) || !reflect.DeepEqual(got, want) {
				t.Errorf("parseCall = %#v, %v; want %#v, %v", got, err, want, errParams)
			}
		})
	}
}

// FuzzParseCall parses arbitrary payloads. The TPer must not panic, and
// a call it parses must hold only the values that list documents.
func FuzzParseCall(f *testing.F) {
	f.Add(unhex(f, "F8"+hexSMUID+hexProperties+"F0 F2 00 F0 F2 AA 4D 61 78 4D 65 74 68 6F 64 73 01 F3 F1 F3 F1"+hexStatusOK))
	f.Add(unhex(f, "F8"+hexSMUID+hexProperties+"F0 01 F0 F0 F1 F1 A1 61 F2 A1 62 F0 F1 F3 F1"+hexStatusOK))
	f.Add(unhex(f, "F8"+hexSMUID+hexProperties+"F0 F2 00 01 F1 F9 F0 05 00 00 F1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		toks, ok := payloadTokens(data)
		if !ok {
			return
		}
		c, err := parseCall(toks)
		if err != nil {
			return
		}
		var check func(v any)
		check = func(v any) {
			switch x := v.(type) {
			case uint64, []byte:
			case list:
				for _, e := range x {
					check(e)
				}
			case named:
				switch x.name.(type) {
				case uint64, []byte:
				default:
					t.Fatalf("name of type %T", x.name)
				}
				check(x.value)
			default:
				t.Fatalf("value of type %T", v)
			}
		}
		check(c.params)
	})
}
