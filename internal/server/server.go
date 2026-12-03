package server

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"github.com/mynetz/tcg-storage-simulator/internal/tper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive/tpersock"
)

// Server serves a TPer core over the TPer socket protocol.
//
// A Server is safe for concurrent use. Serve serves one connection at a
// time, as the protocol requires.
type Server struct {
	tper *tper.TPer
	log  *slog.Logger
	// generation is the generation of the latest event. It increases
	// across connections, so that no two events the server sends carry
	// the same generation.
	generation atomic.Uint64
}

// New returns a server for a TPer core.
//
// Parameters:
//   - t: the core of the drive to serve.
//   - log: receives a record for every connection and every request.
//
// Returns the server.
func New(t *tper.TPer, log *slog.Logger) *Server {
	return &Server{tper: t, log: log}
}

// Serve accepts connections on l and serves them one at a time.
//
// Parameters:
//   - ctx: stops the server when it is cancelled.
//   - l: the listener, usually on a UNIX socket.
//
// Returns nil once ctx is cancelled, or the error of l.Accept. Serve
// closes l before it returns.
//
// The protocol serves one front end at a time. A front end that connects
// while another one is served waits in the listen backlog, and its HELLO
// is answered once the first one has disconnected. Cancelling ctx also
// closes the connection being served.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	defer func() { _ = l.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.serveConn(ctx, conn)
	}
}

// serveConn serves an accepted connection until it ends, and closes it.
//
// Parameters:
//   - ctx: closes the connection when it is cancelled.
//   - conn: the connection.
func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	s.log.Info("front end connected")
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err := s.ServeConn(conn)
	stop()
	_ = conn.Close()
	if err != nil && ctx.Err() == nil {
		s.log.Warn("connection ended", "error", err)
		return
	}
	s.log.Info("front end disconnected")
}

// ServeConn serves one front end until the connection ends.
//
// Parameters:
//   - rw: the connection to the front end.
//
// Returns nil when the front end closes the connection between two
// messages, or the error that ended the connection: an error wrapping
// tpersock.ErrProtocol for a message that the server cannot frame or that
// a front end must not send, or the error of rw.
//
// A request whose payload is malformed is answered with PROTOCOL_ERROR,
// and the connection goes on, because its framing is intact. A message
// that breaks the framing ends the connection, because the server can no
// longer tell where the next message starts.
func (s *Server) ServeConn(rw io.ReadWriter) error {
	c := &conn{server: s, rw: rw}
	for {
		req, payload, err := tpersock.ReadMessage(rw, c.maxTransfer)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if req.Flags&(tpersock.FlagReply|tpersock.FlagEvent) != 0 {
			return fmt.Errorf("%w: front end sent a %v message with flags %#x",
				tpersock.ErrProtocol, req.Type, uint32(req.Flags))
		}
		if err := c.handle(req, payload); err != nil {
			return err
		}
	}
}

// conn is the state of one connection.
type conn struct {
	server *Server
	rw     io.ReadWriter
	// open is set once a HELLO has succeeded.
	open bool
	// maxTransfer is the maximum transfer that the front end announced in
	// HELLO, or 0 before.
	maxTransfer uint32
}

// answer is what the server sends for one request: its events, then its
// reply.
type answer struct {
	// status is the status of the reply.
	status tpersock.Status
	// events are sent before the reply, in order.
	events []event
	// reply is the reply payload. Without one, the reply is a failure in
	// the layout of the request type; see failureReply.
	reply encoding.BinaryMarshaler
	// attrs describe the request in its log record, as key-value pairs.
	attrs []any
}

// event is an event of a request.
type event struct {
	typ     tpersock.Type
	payload encoding.BinaryMarshaler
}

// failure returns the answer to a request that fails.
//
// Parameters:
//   - status: the status of the reply, other than SUCCESS.
//   - attrs: describe the request in its log record.
//
// Returns the answer, without events.
func failure(status tpersock.Status, attrs ...any) answer {
	return answer{status: status, attrs: attrs}
}

// handle answers one request and logs it.
//
// Parameters:
//   - req: the header of the request.
//   - payload: the payload of the request.
//
// Returns the error of sending the answer, which ends the connection.
//
// Every request before a successful HELLO is out of order and fails with
// PROTOCOL_ERROR. Request types the server does not implement, such as
// RESET and MBR_READ, fail with UNSUPPORTED.
func (c *conn) handle(req tpersock.Header, payload []byte) error {
	start := time.Now()
	var a answer
	switch {
	case req.Type == tpersock.TypeHello:
		a = c.hello(payload)
	case !c.open:
		a = failure(tpersock.StatusProtocolError, "error", "request before a successful HELLO")
	case req.Type == tpersock.TypeIFSend:
		a = c.ifSend(payload)
	case req.Type == tpersock.TypeIFRecv:
		a = c.ifRecv(payload)
	default:
		a = failure(tpersock.StatusUnsupported)
	}
	err := c.send(req, a)

	attrs := append([]any{"type", req.Type, "id", req.ID, "status", a.status}, a.attrs...)
	attrs = append(attrs, "duration", time.Since(start))
	if err != nil {
		attrs = append(attrs, "send_error", err)
	}
	c.server.log.Log(context.Background(), logLevel(a.status), "request", attrs...)
	return err
}

// logLevel returns the level of the log record of a request.
//
// Parameters:
//   - s: the status of the reply.
//
// Returns Info for requests the server answered as the protocol intends,
// including commands the core rejects, which hosts send when they probe a
// drive; Warn for requests that a front end should not have sent; and
// Error when the server failed.
func logLevel(s tpersock.Status) slog.Level {
	switch s {
	case tpersock.StatusSuccess, tpersock.StatusUnsupported, tpersock.StatusInvalid,
		tpersock.StatusInvalidTransferLength, tpersock.StatusSyncViolation:
		return slog.LevelInfo
	case tpersock.StatusInternalError:
		return slog.LevelError
	default:
		return slog.LevelWarn
	}
}

// send writes the events and the reply of an answer.
//
// Parameters:
//   - req: the header of the request.
//   - a: the answer.
//
// Returns nil, or the error of encoding or writing a message.
func (c *conn) send(req tpersock.Header, a answer) error {
	for _, e := range a.events {
		b, err := e.payload.MarshalBinary()
		if err != nil {
			return err
		}
		if err := tpersock.WriteMessage(c.rw, e.typ, tpersock.FlagEvent, req.ID, b); err != nil {
			return err
		}
	}
	reply := a.reply
	if reply == nil {
		reply = failureReply(req.Type, a.status)
	}
	b, err := reply.MarshalBinary()
	if err != nil {
		return err
	}
	return tpersock.WriteMessage(c.rw, req.Type, tpersock.FlagReply, req.ID, b)
}

// failureReply returns the reply payload of a request that failed.
//
// Parameters:
//   - typ: the type of the request.
//   - status: the status of the reply.
//
// Returns the payload in the layout of the request type, without data:
// every reply has the layout of its type, whatever its status. A request
// type the server does not implement gets the status alone, because the
// server cannot know its layout. A failed HELLO carries the server's
// version, which tells a front end that gets INCOMPATIBLE what the server
// speaks.
func failureReply(typ tpersock.Type, status tpersock.Status) encoding.BinaryMarshaler {
	switch typ {
	case tpersock.TypeHello:
		return tpersock.HelloReply{
			Status:       status,
			VersionMajor: tpersock.VersionMajor,
			VersionMinor: tpersock.VersionMinor,
		}
	case tpersock.TypeIFRecv:
		return tpersock.IFRecvReply{Status: status}
	default:
		return tpersock.StatusReply{Status: status}
	}
}

// ranges returns the ranges that the server reports.
//
// Returns the Global range alone, neither lock-enabled nor locked. The
// core has no Locking SP yet, so there is no Locking table to read ranges
// from; this is the Global range of a Pyrite SSC 2.01 drive as it leaves
// the factory.
//
// Ref: Pyrite SSC v2.01 §4.3.5.2, Table 42.
func ranges() []tpersock.Range {
	return []tpersock.Range{{Index: 0}}
}

// hello answers HELLO.
//
// Parameters:
//   - payload: the payload of the request.
//
// Returns a SNAPSHOT event and a successful reply; a failure with
// PROTOCOL_ERROR for a malformed request; or a failure with INCOMPATIBLE
// for a front end that speaks another major version or cannot take the
// server's ranges.
//
// The core enforces nothing through the front end yet, so the server uses
// no features and no erase mechanisms, and it accepts every front end of
// the same major version, whatever that front end offers. The design
// keeps it so until profiles carry requirements. A successful HELLO opens
// the connection and sets its maximum transfer; a failed one closes it to
// every request but HELLO.
func (c *conn) hello(payload []byte) answer {
	c.open, c.maxTransfer = false, 0
	var m tpersock.Hello
	if err := m.UnmarshalBinary(payload); err != nil {
		return failure(tpersock.StatusProtocolError, "error", err)
	}
	attrs := []any{
		"version", fmt.Sprintf("%d.%d", m.VersionMajor, m.VersionMinor),
		"features", fmt.Sprintf("%#x", m.Features),
		"lba_size", m.LBASize,
		"max_ranges", m.MaxRanges,
		"capacity", m.Capacity,
		"max_transfer", m.MaxTransfer,
		"erase_mechanisms", fmt.Sprintf("%#x", m.EraseMechanisms),
	}
	rs := ranges()
	if m.VersionMajor != tpersock.VersionMajor || uint64(m.MaxRanges) < uint64(len(rs)) {
		return failure(tpersock.StatusIncompatible, attrs...)
	}

	c.open, c.maxTransfer = true, m.MaxTransfer
	snapshot := tpersock.Snapshot{Generation: c.server.generation.Add(1), Ranges: rs}
	return answer{
		status: tpersock.StatusSuccess,
		events: []event{{typ: tpersock.TypeSnapshot, payload: snapshot}},
		reply: tpersock.HelloReply{
			VersionMajor: tpersock.VersionMajor,
			VersionMinor: tpersock.VersionMinor,
			SSC:          uint16(c.server.tper.SSC()),
			NumRanges:    uint32(len(rs)),
		},
		attrs: append(attrs, "generation", snapshot.Generation),
	}
}

// ifSend answers IF_SEND by running the command on the core.
//
// Parameters:
//   - payload: the payload of the request.
//
// Returns a successful reply; a failure with PROTOCOL_ERROR for a
// malformed request or INVALID for data beyond the maximum transfer; or
// the failure that coreFailure maps the core's error to.
func (c *conn) ifSend(payload []byte) answer {
	var m tpersock.IFSend
	if err := m.UnmarshalBinary(payload); err != nil {
		return failure(tpersock.StatusProtocolError, "error", err)
	}
	attrs := []any{
		"protocol", fmt.Sprintf("0x%02x", m.Protocol),
		"comid", fmt.Sprintf("0x%04x", m.SPSP),
		"length", len(m.Data),
	}
	if uint64(len(m.Data)) > uint64(c.maxTransfer) {
		return failure(tpersock.StatusInvalid, append(attrs, "error", "data beyond the maximum transfer")...)
	}
	if err := c.server.tper.IFSend(m.Protocol, m.SPSP, m.Data); err != nil {
		return coreFailure(err, attrs)
	}
	return answer{status: tpersock.StatusSuccess, reply: tpersock.StatusReply{}, attrs: attrs}
}

// ifRecv answers IF_RECV by running the command on the core.
//
// Parameters:
//   - payload: the payload of the request.
//
// Returns a successful reply with the core's response; a failure with
// PROTOCOL_ERROR for a malformed request or INVALID for an allocation
// length beyond the maximum transfer; or the failure that coreFailure maps
// the core's error to.
//
// The reply carries the response as the core returns it, at most the
// allocation length long. Padding the host buffer is up to the front end,
// as its interface defines.
func (c *conn) ifRecv(payload []byte) answer {
	var m tpersock.IFRecv
	if err := m.UnmarshalBinary(payload); err != nil {
		return failure(tpersock.StatusProtocolError, "error", err)
	}
	attrs := []any{
		"protocol", fmt.Sprintf("0x%02x", m.Protocol),
		"comid", fmt.Sprintf("0x%04x", m.SPSP),
		"alloc_length", m.AllocLength,
	}
	if m.AllocLength > c.maxTransfer {
		return failure(tpersock.StatusInvalid, append(attrs, "error", "allocation length beyond the maximum transfer")...)
	}
	resp, err := c.server.tper.IFRecv(m.Protocol, m.SPSP, m.AllocLength)
	if err != nil {
		return coreFailure(err, attrs)
	}
	return answer{
		status: tpersock.StatusSuccess,
		reply:  tpersock.IFRecvReply{Data: resp},
		attrs:  append(attrs, "length", len(resp)),
	}
}

// coreFailure returns the answer to a command that the core rejected.
//
// Parameters:
//   - err: the error of the core.
//   - attrs: describe the request in its log record.
//
// Returns a failure with the status of the TPer Error ID that the core's
// error stands for: UNSUPPORTED for a security protocol the core does not
// implement; INVALID for a ComID it does not serve or another invalid
// command parameter; INVALID_TRANSFER_LENGTH for a transfer length the
// command does not allow; SYNC_VIOLATION for a Synchronous Protocol
// Violation; and INTERNAL_ERROR for any other error.
//
// Each TPer Error ID has a status of its own, because interfaces differ
// in which of them they tell apart, and each front end reports them as
// SIIS defines for its interface. An NVMe front end, for example,
// completes all but SYNC_VIOLATION with Invalid Field in Command, and
// SYNC_VIOLATION with Command Sequence Error.
//
// Ref: SIIS v1.20 Tables 14, 18, 19, 25, 33, 37 and 44.
func coreFailure(err error, attrs []any) answer {
	status := tpersock.StatusInternalError
	switch {
	case errors.Is(err, tper.ErrUnsupportedProtocol):
		status = tpersock.StatusUnsupported
	case errors.Is(err, tper.ErrUnsupportedComID), errors.Is(err, tper.ErrInvalidCommandParameter):
		status = tpersock.StatusInvalid
	case errors.Is(err, tper.ErrInvalidTransferLength):
		status = tpersock.StatusInvalidTransferLength
	case errors.Is(err, tper.ErrSyncProtocolViolation):
		status = tpersock.StatusSyncViolation
	}
	return failure(status, append(attrs, "error", err)...)
}
