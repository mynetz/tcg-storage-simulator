package simulator_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/comid"
	"github.com/mynetz/tcg-storage-simulator/pkg/discovery"
	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
)

// writeEnvelope helper builds a well-formed outgoing envelope for
// the host side.
func writeEnvelope(proto uint8, c uint16, body []byte) []byte {
	buf := make([]byte, simulator.EnvelopeHeaderSize+len(body))
	buf[0] = proto
	binary.BigEndian.PutUint16(buf[1:3], c)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(body)))
	copy(buf[7:], body)
	return buf
}

// readEnvelope parses one incoming envelope.
func readEnvelope(b []byte, n int) (proto uint8, c uint16, body []byte, err error) {
	if n < simulator.EnvelopeHeaderSize {
		return 0, 0, nil, errShort(n)
	}
	proto = b[0]
	c = binary.BigEndian.Uint16(b[1:3])
	length := int(binary.BigEndian.Uint32(b[3:7]))
	if simulator.EnvelopeHeaderSize+length > n {
		return 0, 0, nil, errShort(n)
	}
	body = b[simulator.EnvelopeHeaderSize : simulator.EnvelopeHeaderSize+length]
	return proto, c, body, nil
}

type errShort int

func (e errShort) Error() string { return "short" }

// TestL0Discovery_RoundTrip sends an IF-SEND primer for ComID 0x0001
// and reads back the Level 0 Discovery response.
func TestL0Discovery_RoundTrip(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// Prime: IF-SEND (proto=0x01, ComID=0x0001, body=nil).
	req := writeEnvelope(0x01, comid.L0Discovery, nil)
	n, err := sim.Write(req)
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}
	if n != len(req) {
		t.Fatalf("Write consumed %d, want %d", n, len(req))
	}

	// Read the response envelope.
	buf := make([]byte, 4096)
	n, err = sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	proto, c, body, err := readEnvelope(buf, n)
	if err != nil {
		t.Fatalf("readEnvelope err=%v", err)
	}
	if proto != 0x01 || c != comid.L0Discovery {
		t.Fatalf("envelope = (proto=%#x, comID=%#x), want (01, 0001)", proto, c)
	}

	// Parse the body via the discovery package and verify features.
	resp, err := discovery.Parse(body)
	if err != nil {
		t.Fatalf("Parse err=%v", err)
	}
	if resp.MajorVersion != 0x0000 || resp.MinorVersion != 0x0001 {
		t.Fatalf("version = %+v", resp)
	}
	if len(resp.Features) < 2 {
		t.Fatalf("got %d features, want at least 2", len(resp.Features))
	}
	if resp.Features[0].Code != discovery.FeatureTPer {
		t.Fatalf("first feature code = %#x", resp.Features[0].Code)
	}
	if resp.Features[1].Code != discovery.FeatureLocking {
		t.Fatalf("second feature code = %#x", resp.Features[1].Code)
	}
}

// TestDiscovery_ExtraFeatures verifies that SSC-contributed feature
// descriptors appear in the response after sorting by code.
func TestDiscovery_ExtraFeatures(t *testing.T) {
	extra := discovery.FeatureDescriptor{
		Code:    0x0404, // Data Removal Mechanism (Pyrite) — placeholder here
		Version: 1,
		Data:    make([]byte, 16),
	}
	sim, err := simulator.New(simulator.Config{ExtraFeatures: []discovery.FeatureDescriptor{extra}})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	_, err = sim.Write(writeEnvelope(0x01, comid.L0Discovery, nil))
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}
	buf := make([]byte, 4096)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	_, _, body, err := readEnvelope(buf, n)
	if err != nil {
		t.Fatalf("readEnvelope err=%v", err)
	}
	resp, err := discovery.Parse(body)
	if err != nil {
		t.Fatalf("Parse err=%v", err)
	}
	// Last feature by sort order should be 0x0404.
	got := resp.Features[len(resp.Features)-1].Code
	if got != 0x0404 {
		t.Fatalf("last feature = %#x, want 0x0404", got)
	}
}

// TestSPL_RoundTrip verifies ProtocolID 0x00 returns the Supported
// Security Protocols List.
func TestSPL_RoundTrip(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	_, err = sim.Write(writeEnvelope(0x00, 0x0000, nil))
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}
	buf := make([]byte, 64)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	proto, c, body, err := readEnvelope(buf, n)
	if err != nil {
		t.Fatalf("readEnvelope err=%v", err)
	}
	if proto != 0x00 || c != 0x0000 {
		t.Fatalf("envelope = (%#x, %#x)", proto, c)
	}
	// Body: 6 reserved | 2 length | N protocol IDs.
	if len(body) < 11 {
		t.Fatalf("body too short: %d", len(body))
	}
	listLen := int(binary.BigEndian.Uint16(body[6:8]))
	if listLen+8 != len(body) {
		t.Fatalf("listLen=%d, body len=%d", listLen, len(body))
	}
	ids := body[8 : 8+listLen]
	if !bytes.Equal(ids, []byte{0x00, 0x01, 0x02}) {
		t.Fatalf("list = % X", ids)
	}
}

// TestRead_NoResponseYetReturnsEmptyEnvelope ensures Read never
// blocks and returns a zero-filled envelope before any Write.
func TestRead_NoResponseYetReturnsEmptyEnvelope(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	buf := make([]byte, 16)
	n, err := sim.Read(buf)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	if n != simulator.EnvelopeHeaderSize {
		t.Fatalf("n=%d, want %d", n, simulator.EnvelopeHeaderSize)
	}
	for i := 0; i < simulator.EnvelopeHeaderSize; i++ {
		if buf[i] != 0 {
			t.Fatalf("byte %d = %#x, want 0", i, buf[i])
		}
	}
}

// TestWrite_FramingErrors exercises both FramingShortHeader and
// FramingLengthMismatch.
func TestWrite_FramingErrors(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	// Short header: 5 bytes.
	_, err = sim.Write(make([]byte, 5))
	var fe *simulator.FramingError
	if !errors.As(err, &fe) || fe.Kind != simulator.FramingShortHeader {
		t.Fatalf("short header err=%v", err)
	}

	// Length mismatch: header claims 10, only 0 body bytes follow.
	bad := make([]byte, 7)
	binary.BigEndian.PutUint32(bad[3:7], 10)
	_, err = sim.Write(bad)
	if !errors.As(err, &fe) || fe.Kind != simulator.FramingLengthMismatch {
		t.Fatalf("length mismatch err=%v", err)
	}
}

// TestWrite_UnknownProtocol returns the typed transport error for a
// ProtocolID that has no handler registered.
func TestWrite_UnknownProtocol(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	// ProtocolID 0x03 is not registered — should produce an error.
	_, err = sim.Write(writeEnvelope(0x03, 0x0000, nil))
	if err == nil {
		t.Fatal("expected error for ProtocolID 0x03")
	}
}

// TestRead_ShortBuffer requeues the pending response.
func TestRead_ShortBuffer(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })

	_, err = sim.Write(writeEnvelope(0x01, comid.L0Discovery, nil))
	if err != nil {
		t.Fatalf("Write err=%v", err)
	}
	// L0 Discovery is > 48 bytes; a 16-byte buffer must bounce.
	small := make([]byte, 16)
	_, err = sim.Read(small)
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("expected ErrShortBuffer, got %v", err)
	}
	// Subsequent Read with a bigger buffer must succeed.
	big := make([]byte, 4096)
	n, err := sim.Read(big)
	if err != nil {
		t.Fatalf("Read err=%v", err)
	}
	if n < simulator.EnvelopeHeaderSize+48 {
		t.Fatalf("Read %d bytes", n)
	}
}

// TestClose_Idempotent verifies Close is a no-op on repeated calls
// and that subsequent I/O returns io.ErrClosedPipe.
func TestClose_Idempotent(t *testing.T) {
	sim, err := simulator.New(simulator.Config{})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	if err := sim.Close(); err != nil {
		t.Fatalf("Close err=%v", err)
	}
	if err := sim.Close(); err != nil {
		t.Fatalf("Close (second call) err=%v", err)
	}
	if _, err := sim.Write(writeEnvelope(0x00, 0, nil)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Write after Close err=%v", err)
	}
	if _, err := sim.Read(make([]byte, 64)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Read after Close err=%v", err)
	}
}

// TestComIDRange exposes the configured ComID window.
func TestComIDRange(t *testing.T) {
	sim, err := simulator.New(simulator.Config{BaseComID: 0x1234, NumComIDs: 3})
	if err != nil {
		t.Fatalf("New err=%v", err)
	}
	t.Cleanup(func() { _ = sim.Close() })
	first, last := sim.ComIDRange()
	if first != 0x1234 || last != 0x1236 {
		t.Fatalf("range = %#x..%#x", first, last)
	}
}

// Assert *Simulator satisfies the intended io.ReadWriteCloser surface.
var _ io.ReadWriteCloser = (*simulator.Simulator)(nil)
