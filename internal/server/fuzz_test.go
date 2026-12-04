package server

import (
	"bytes"
	"encoding"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/internal/tper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive/tpersock"
)

// FuzzServeConn sends an arbitrary byte stream to the server as one
// connection. The server must not panic, must end the connection when the
// stream ends, and must send nothing but SNAPSHOT events and replies whose
// payloads decode in the layout of their type.
func FuzzServeConn(f *testing.F) {
	frame := func(typ tpersock.Type, id uint32, p encoding.BinaryMarshaler) []byte {
		b, err := p.MarshalBinary()
		if err != nil {
			f.Fatalf("encoding %T: %v", p, err)
		}
		var w bytes.Buffer
		if err := tpersock.WriteMessage(&w, typ, 0, id, b); err != nil {
			f.Fatalf("WriteMessage: %v", err)
		}
		return w.Bytes()
	}
	unlimited := frontEnd
	unlimited.MaxTransfer = math.MaxUint32
	session := bytes.Join([][]byte{
		frame(tpersock.TypeHello, 1, frontEnd),
		frame(tpersock.TypeIFRecv, 2, tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: 1024}),
		frame(tpersock.TypeIFSend, 3, tpersock.IFSend{Protocol: 0x01, SPSP: 0x0001, Data: []byte{1, 2, 3}}),
		frame(0x0004, 4, raw(make([]byte, 8))),
	}, nil)
	f.Add(session)
	f.Add(session[:50])
	f.Add(bytes.Join([][]byte{
		frame(tpersock.TypeHello, 1, unlimited),
		frame(tpersock.TypeIFRecv, 2, tpersock.IFRecv{Protocol: 0x01, SPSP: 0x0001, AllocLength: math.MaxUint32}),
	}, nil))
	f.Fuzz(func(t *testing.T, stream []byte) {
		tp, err := tper.New(tper.Pyrite(), rand.NewChaCha8([32]byte{}))
		if err != nil {
			t.Fatalf("tper.New: %v", err)
		}
		var out bytes.Buffer
		_ = New(tp, slog.New(slog.DiscardHandler)).ServeConn(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(stream), &out})

		for out.Len() > 0 {
			h, p, err := tpersock.ReadMessage(&out, math.MaxUint32)
			if err != nil {
				t.Fatalf("server output: %v", err)
			}
			var dec encoding.BinaryUnmarshaler
			switch {
			case h.Flags == tpersock.FlagEvent && h.Type == tpersock.TypeSnapshot:
				dec = new(tpersock.Snapshot)
			case h.Flags != tpersock.FlagReply:
				t.Fatalf("server sent %+v, which is neither a reply nor a SNAPSHOT", h)
			case h.Type == tpersock.TypeHello:
				dec = new(tpersock.HelloReply)
			case h.Type == tpersock.TypeIFRecv:
				dec = new(tpersock.IFRecvReply)
			default:
				dec = new(tpersock.StatusReply)
			}
			if err := dec.UnmarshalBinary(p); err != nil {
				t.Errorf("%v message: %v", h.Type, err)
			}
		}
	})
}
