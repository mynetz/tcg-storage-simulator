package server

import (
	"bytes"
	"context"
	"encoding"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/mynetz/tcg-storage-simulator/internal/tper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive/tpersock"
)

// newServer returns a server for a TPer with the default profile, which
// logs to the test log.
func newServer(t *testing.T) *Server {
	t.Helper()
	tp, err := tper.New(tper.Pyrite(), rand.NewChaCha8([32]byte{}))
	if err != nil {
		t.Fatalf("tper.New: %v", err)
	}
	return New(tp, slog.New(slog.NewTextHandler(t.Output(), nil)))
}

// raw is a payload given as bytes, for requests the encoders cannot
// produce.
type raw []byte

// MarshalBinary returns the bytes of the payload.
//
// Returns r itself. The error is always nil.
func (r raw) MarshalBinary() ([]byte, error) { return r, nil }

// request encodes a request message.
//
// Parameters:
//   - t: the test, failed if the request cannot be encoded.
//   - typ: the request type.
//   - id: the request ID.
//   - p: the payload.
//
// Returns the message.
func request(t *testing.T, typ tpersock.Type, id uint32, p encoding.BinaryMarshaler) []byte {
	t.Helper()
	b, err := p.MarshalBinary()
	if err != nil {
		t.Fatalf("encoding %T: %v", p, err)
	}
	var w bytes.Buffer
	if err := tpersock.WriteMessage(&w, typ, 0, id, b); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	return w.Bytes()
}

// msg is a message that the server sent.
type msg struct {
	h       tpersock.Header
	payload []byte
}

// exchange serves a connection on which a front end sends the given
// requests and then closes the connection.
//
// Parameters:
//   - t: the test, failed if the server's output cannot be framed.
//   - s: the server.
//   - requests: the encoded requests, in order.
//
// Returns the messages the server sent and the error of ServeConn.
func exchange(t *testing.T, s *Server, requests ...[]byte) ([]msg, error) {
	t.Helper()
	var out bytes.Buffer
	err := s.ServeConn(struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(bytes.Join(requests, nil)), &out})
	var msgs []msg
	for out.Len() > 0 {
		h, p, rerr := tpersock.ReadMessage(&out, math.MaxUint32)
		if rerr != nil {
			t.Fatalf("server output: %v", rerr)
		}
		msgs = append(msgs, msg{h: h, payload: p})
	}
	return msgs, err
}

// frontEnd is the HELLO request of a front end with a maximum transfer
// of 1 KiB.
var frontEnd = tpersock.Hello{
	VersionMajor: tpersock.VersionMajor,
	VersionMinor: tpersock.VersionMinor,
	LBASize:      512,
	MaxRanges:    1,
	MaxTransfer:  1024,
}

// hello encodes a HELLO request of frontEnd with ID 1.
func hello(t *testing.T) []byte {
	return request(t, tpersock.TypeHello, 1, frontEnd)
}

// decode decodes a payload, and fails the test if that is not possible.
func decode(t *testing.T, b []byte, p encoding.BinaryUnmarshaler) {
	t.Helper()
	if err := p.UnmarshalBinary(b); err != nil {
		t.Fatalf("decoding %T: %v", p, err)
	}
}

// checkReply checks the header of a reply and returns its status.
//
// Parameters:
//   - t: the test.
//   - m: the message.
//   - typ: the type of the request.
//   - id: the ID of the request.
//
// Returns the status at the start of the payload.
func checkReply(t *testing.T, m msg, typ tpersock.Type, id uint32) tpersock.Status {
	t.Helper()
	if m.h.Type != typ || m.h.Flags != tpersock.FlagReply || m.h.ID != id {
		t.Errorf("message %+v, want a %v reply with ID %d", m.h, typ, id)
	}
	if len(m.payload) < 4 {
		t.Fatalf("%v reply of %d bytes has no status", typ, len(m.payload))
	}
	return tpersock.Status(m.payload[0]) | tpersock.Status(m.payload[1])<<8 |
		tpersock.Status(m.payload[2])<<16 | tpersock.Status(m.payload[3])<<24
}

// TestHello checks the answer to HELLO: a SNAPSHOT with the unlocked
// Global range of a drive in its factory state, then a reply that uses no
// features, whatever the front end offers, and names Pyrite SSC 2.01.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §4.3.5.2, Table 42.
func TestHello(t *testing.T) {
	offer := frontEnd
	offer.Features, offer.EraseMechanisms, offer.MaxRanges = 0x0F, 0x03, 9
	msgs, err := exchange(t, newServer(t), request(t, tpersock.TypeHello, 7, offer))
	if err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("server sent %d messages, want a SNAPSHOT and a reply", len(msgs))
	}

	if h := msgs[0].h; h.Type != tpersock.TypeSnapshot || h.Flags != tpersock.FlagEvent || h.ID != 7 {
		t.Errorf("first message %+v, want a SNAPSHOT event with ID 7", h)
	}
	var snapshot tpersock.Snapshot
	decode(t, msgs[0].payload, &snapshot)
	if want := (tpersock.Snapshot{Generation: 1, Ranges: []tpersock.Range{{Index: 0}}}); !reflect.DeepEqual(snapshot, want) {
		t.Errorf("SNAPSHOT = %+v, want %+v", snapshot, want)
	}

	checkReply(t, msgs[1], tpersock.TypeHello, 7)
	var reply tpersock.HelloReply
	decode(t, msgs[1].payload, &reply)
	want := tpersock.HelloReply{
		VersionMajor: tpersock.VersionMajor,
		VersionMinor: tpersock.VersionMinor,
		SSC:          uint16(feature.CodePyriteV2),
		NumRanges:    1,
	}
	if reply != want {
		t.Errorf("HELLO reply = %+v, want %+v", reply, want)
	}
}

// TestHelloFailures checks HELLO requests that fail: the reply keeps the
// HELLO layout and carries the server's version, and no SNAPSHOT comes
// before it.
func TestHelloFailures(t *testing.T) {
	major2, noRanges := frontEnd, frontEnd
	major2.VersionMajor = 2
	noRanges.MaxRanges = 0
	short, _ := frontEnd.MarshalBinary()
	tests := []struct {
		name string
		p    encoding.BinaryMarshaler
		want tpersock.Status
	}{
		{name: "major version 2", p: major2, want: tpersock.StatusIncompatible},
		{name: "no room for the Global range", p: noRanges, want: tpersock.StatusIncompatible},
		{name: "malformed", p: raw(short[:len(short)-1]), want: tpersock.StatusProtocolError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msgs, err := exchange(t, newServer(t), request(t, tpersock.TypeHello, 1, tc.p))
			if err != nil {
				t.Fatalf("ServeConn: %v", err)
			}
			if len(msgs) != 1 {
				t.Fatalf("server sent %d messages, want the reply alone", len(msgs))
			}
			checkReply(t, msgs[0], tpersock.TypeHello, 1)
			var reply tpersock.HelloReply
			decode(t, msgs[0].payload, &reply)
			want := tpersock.HelloReply{Status: tc.want, VersionMajor: 1, VersionMinor: 0}
			if reply != want {
				t.Errorf("HELLO reply = %+v, want %+v", reply, want)
			}
		})
	}
}

// TestRequestsBeforeHello checks that every request before HELLO fails
// with PROTOCOL_ERROR, in the layout of its type, and that HELLO still
// opens the connection afterwards.
func TestRequestsBeforeHello(t *testing.T) {
	msgs, err := exchange(t, newServer(t),
		request(t, tpersock.TypeIFRecv, 1, tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: 512}),
		request(t, tpersock.TypeIFSend, 2, tpersock.IFSend{Protocol: 0x01, SPSP: 0x0001}),
		request(t, 0x0004, 3, raw(make([]byte, 8))),
		request(t, tpersock.TypeHello, 4, frontEnd),
		request(t, tpersock.TypeIFRecv, 5, tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: 512}),
	)
	if err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	if len(msgs) != 6 {
		t.Fatalf("server sent %d messages, want 6", len(msgs))
	}
	for i, want := range []struct {
		typ  tpersock.Type
		size int
	}{{tpersock.TypeIFRecv, 8}, {tpersock.TypeIFSend, 4}, {0x0004, 4}} {
		if s := checkReply(t, msgs[i], want.typ, uint32(i+1)); s != tpersock.StatusProtocolError {
			t.Errorf("%v reply status = %v, want %v", want.typ, s, tpersock.StatusProtocolError)
		}
		if len(msgs[i].payload) != want.size {
			t.Errorf("%v reply of %d bytes, want %d", want.typ, len(msgs[i].payload), want.size)
		}
	}
	if s := checkReply(t, msgs[4], tpersock.TypeHello, 4); s != tpersock.StatusSuccess {
		t.Errorf("HELLO status = %v, want %v", s, tpersock.StatusSuccess)
	}
	if s := checkReply(t, msgs[5], tpersock.TypeIFRecv, 5); s != tpersock.StatusSuccess {
		t.Errorf("IF_RECV after HELLO: status = %v, want %v", s, tpersock.StatusSuccess)
	}
}

// TestIFRecv forwards Level 0 Discovery to the core and expects the
// core's response, truncated to the allocation length.
//
// Ref: Core Spec §3.3.6.2.
func TestIFRecv(t *testing.T) {
	tp, err := tper.New(tper.Pyrite(), rand.NewChaCha8([32]byte{}))
	if err != nil {
		t.Fatalf("tper.New: %v", err)
	}
	level0, err := tp.IFRecv(tper.ProtocolTCG, 0x0001, 2048)
	if err != nil {
		t.Fatalf("IFRecv: %v", err)
	}

	msgs, err := exchange(t, newServer(t), hello(t),
		request(t, tpersock.TypeIFRecv, 2, tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: 1024}),
		request(t, tpersock.TypeIFRecv, 3, tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: 6}),
	)
	if err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	if len(msgs) != 4 {
		t.Fatalf("server sent %d messages, want 4", len(msgs))
	}
	for i, want := range [][]byte{level0, level0[:6]} {
		m := msgs[2+i]
		checkReply(t, m, tpersock.TypeIFRecv, uint32(2+i))
		var reply tpersock.IFRecvReply
		decode(t, m.payload, &reply)
		if reply.Status != tpersock.StatusSuccess || !bytes.Equal(reply.Data, want) {
			t.Errorf("IF_RECV reply = %v, % x, want SUCCESS, % x", reply.Status, reply.Data, want)
		}
	}
}

// TestIFSend forwards an IF-SEND to the Level 0 Discovery ComID, which the
// core accepts and discards.
//
// Ref: Core Spec §3.3.6.1.
func TestIFSend(t *testing.T) {
	msgs, err := exchange(t, newServer(t), hello(t),
		request(t, tpersock.TypeIFSend, 2, tpersock.IFSend{Protocol: 0x01, SPSP: 0x0001, Data: []byte{1, 2, 3}}),
	)
	if err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	if len(msgs) != 3 {
		t.Fatalf("server sent %d messages, want 3", len(msgs))
	}
	if s := checkReply(t, msgs[2], tpersock.TypeIFSend, 2); s != tpersock.StatusSuccess || len(msgs[2].payload) != 4 {
		t.Errorf("IF_SEND reply = %v in %d bytes, want SUCCESS alone", s, len(msgs[2].payload))
	}
}

// TestCommandFailures checks the statuses of commands that fail, and that
// the connection goes on after each of them.
func TestCommandFailures(t *testing.T) {
	ifRecv := func(proto uint8, comID uint16, allocLen uint32) encoding.BinaryMarshaler {
		return tpersock.IFRecv{Protocol: proto, SPSP: comID, AllocLength: allocLen}
	}
	ifSend := func(proto uint8, comID uint16, n int) encoding.BinaryMarshaler {
		return tpersock.IFSend{Protocol: proto, SPSP: comID, Data: make([]byte, n)}
	}
	badLength, err := tpersock.IFSend{Protocol: 0x01, SPSP: 0x0001, Data: []byte{1}}.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	badLength[8] = 2
	properties := tpersock.IFSend{Protocol: 0x01, SPSP: 0x1000, Data: propertiesComPacket(t)}
	tests := []struct {
		name string
		typ  tpersock.Type
		p    encoding.BinaryMarshaler
		want tpersock.Status
	}{
		{name: "IF_SEND protocol 0x03", typ: tpersock.TypeIFSend, p: ifSend(0x03, 0x1000, 8), want: tpersock.StatusUnsupported},
		{name: "IF_RECV protocol 0x03", typ: tpersock.TypeIFRecv, p: ifRecv(0x03, 0x1000, 512), want: tpersock.StatusUnsupported},
		// GET_COMID needs dynamic ComIDs, which the core does not have.
		{name: "GET_COMID", typ: tpersock.TypeIFRecv, p: ifRecv(0x02, 0x0000, 512), want: tpersock.StatusInvalid},
		// TPER_RESET is disabled in the factory state.
		{name: "TPER_RESET", typ: tpersock.TypeIFSend, p: ifSend(0x02, 0x0004, 1), want: tpersock.StatusInvalid},
		// A HANDLE_COMID_REQUEST is at least 8 bytes long.
		{name: "HANDLE_COMID_REQUEST cut short", typ: tpersock.TypeIFSend, p: ifSend(0x02, 0x1000, 4), want: tpersock.StatusInvalidTransferLength},
		// An IF-SEND while the response to Properties is pending violates
		// the synchronous protocol.
		{name: "Properties", typ: tpersock.TypeIFSend, p: properties, want: tpersock.StatusSuccess},
		{name: "IF_SEND with a response pending", typ: tpersock.TypeIFSend, p: properties, want: tpersock.StatusSyncViolation},
		{name: "IF_SEND inactive ComID", typ: tpersock.TypeIFSend, p: ifSend(0x01, 0x1001, 1), want: tpersock.StatusInvalid},
		{name: "IF_RECV inactive ComID", typ: tpersock.TypeIFRecv, p: ifRecv(0x01, 0x1001, 512), want: tpersock.StatusInvalid},
		{name: "IF_SEND beyond the maximum transfer", typ: tpersock.TypeIFSend, p: ifSend(0x01, 0x0001, 1025), want: tpersock.StatusInvalid},
		{name: "IF_RECV beyond the maximum transfer", typ: tpersock.TypeIFRecv, p: ifRecv(0x01, 0x0001, 1025), want: tpersock.StatusInvalid},
		{name: "IF_SEND malformed", typ: tpersock.TypeIFSend, p: raw(badLength), want: tpersock.StatusProtocolError},
		{name: "IF_RECV malformed", typ: tpersock.TypeIFRecv, p: raw(make([]byte, 17)), want: tpersock.StatusProtocolError},
		{name: "RESET", typ: 0x0004, p: raw(make([]byte, 8)), want: tpersock.StatusUnsupported},
		{name: "MBR_READ", typ: 0x0005, p: raw(make([]byte, 16)), want: tpersock.StatusUnsupported},
	}
	requests := [][]byte{hello(t)}
	for i, tc := range tests {
		requests = append(requests, request(t, tc.typ, uint32(2+i), tc.p))
	}
	msgs, err := exchange(t, newServer(t), requests...)
	if err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	if len(msgs) != 2+len(tests) {
		t.Fatalf("server sent %d messages, want %d", len(msgs), 2+len(tests))
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := msgs[2+i]
			if s := checkReply(t, m, tc.typ, uint32(2+i)); s != tc.want {
				t.Errorf("status = %v, want %v", s, tc.want)
			}
			if want := len(failureReplyBytes(t, tc.typ)); len(m.payload) != want {
				t.Errorf("reply of %d bytes, want %d", len(m.payload), want)
			}
		})
	}
}

// propertiesComPacket returns a ComPacket for the control session of the
// base ComID that holds a Properties call without parameters, written
// from Core Spec §3.2.4.2 and Table 241.
func propertiesComPacket(t *testing.T) []byte {
	t.Helper()
	call := []byte{
		0xF8,                                                 // Call
		0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, // SMUID
		0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x01, // Properties
		0xF0, 0xF1, // no parameters
		0xF9, 0xF0, 0x00, 0x00, 0x00, 0xF1, // End of Data, status list
	}
	sub, err := packet.SubPacket{Kind: packet.KindData, Data: call}.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	pkt, err := packet.Packet{Payload: sub}.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	b, err := packet.ComPacket{ComID: 0x1000, Payload: pkt}.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return b
}

// failureReplyBytes returns the encoded failure reply of a request type.
func failureReplyBytes(t *testing.T, typ tpersock.Type) []byte {
	t.Helper()
	b, err := failureReply(typ, tpersock.StatusInvalid).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return b
}

// TestGeneration checks that every SNAPSHOT carries a larger generation
// than the one before, on one connection and across connections.
func TestGeneration(t *testing.T) {
	s := newServer(t)
	var got []uint64
	for range 2 {
		msgs, err := exchange(t, s, hello(t), hello(t))
		if err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
		for _, m := range msgs {
			if m.h.Type == tpersock.TypeSnapshot {
				g, err := tpersock.Generation(m.payload)
				if err != nil {
					t.Fatalf("Generation: %v", err)
				}
				got = append(got, g)
			}
		}
	}
	if want := []uint64{1, 2, 3, 4}; !reflect.DeepEqual(got, want) {
		t.Errorf("generations = %v, want %v", got, want)
	}
}

// TestServeConnEnds checks how connections end: cleanly between two
// messages, and with an error when the framing breaks.
func TestServeConnEnds(t *testing.T) {
	reply := hello(t)
	reply[4] = byte(tpersock.FlagReply)
	oversized := request(t, tpersock.TypeHello, 1, raw(make([]byte, 4097)))
	tests := []struct {
		name   string
		stream []byte
		want   error
	}{
		{name: "nothing sent"},
		{name: "after HELLO", stream: hello(t)},
		{name: "reply from the front end", stream: reply, want: tpersock.ErrProtocol},
		{name: "beyond the size limit before HELLO", stream: oversized, want: tpersock.ErrProtocol},
		{name: "within a message", stream: hello(t)[:20], want: io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exchange(t, newServer(t), tc.stream); !errors.Is(err, tc.want) {
				t.Errorf("ServeConn error = %v, want %v", err, tc.want)
			}
		})
	}
}

// dialHello connects to a server, sends HELLO and returns the connection
// with the generation of the SNAPSHOT.
//
// Parameters:
//   - t: the test; the connection is closed when it ends.
//   - path: the path of the server's socket.
//
// Returns the connection and the generation.
func dialHello(t *testing.T, path string) (net.Conn, uint64) {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := c.Write(hello(t)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_, p, err := tpersock.ReadMessage(c, frontEnd.MaxTransfer)
	if err != nil {
		t.Fatalf("reading the SNAPSHOT: %v", err)
	}
	g, err := tpersock.Generation(p)
	if err != nil {
		t.Fatalf("Generation: %v", err)
	}
	if _, _, err := tpersock.ReadMessage(c, frontEnd.MaxTransfer); err != nil {
		t.Fatalf("reading the HELLO reply: %v", err)
	}
	return c, g
}

// TestServe serves two front ends on a UNIX socket, one after the other,
// and stops the server.
func TestServe(t *testing.T) {
	dir, err := os.MkdirTemp("", "tper")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	s := newServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()

	first, g1 := dialHello(t, path)
	// The second front end waits in the backlog until the first one is
	// gone.
	second, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, g2 := dialHello(t, path)
	if g2 <= g1 {
		t.Errorf("generation %d after %d, want it to increase", g2, g1)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after the context was cancelled")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket after Serve: %v, want it removed", err)
	}
}
