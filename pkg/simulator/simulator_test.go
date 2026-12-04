package simulator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/internal/tper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/packet"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// newSimulator returns a simulated drive and fails the test if that is
// not possible.
func newSimulator(t *testing.T) *Simulator {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// level0Start is the start of the Level 0 Discovery header of the
// simulated drive: length 0x84, data structure version 0x0000/0x0001.
var level0Start = []byte{0x00, 0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x01}

// TestIFRecvInPlace checks that IFRecv writes the response into the
// caller's array, without replacing it, and pads the rest with zeros.
//
// Ref: Core Spec §3.3.6.2.
func TestIFRecvInPlace(t *testing.T) {
	buf := bytes.Repeat([]byte{0xFF}, 512)
	data := buf
	if err := newSimulator(t).IFRecv(drive.SecurityProtocolTCGManagement, 0x0001, &data); err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	if len(data) != len(buf) || &data[0] != &buf[0] {
		t.Fatal("IFRecv replaced the buffer")
	}
	if !bytes.Equal(buf[:len(level0Start)], level0Start) {
		t.Errorf("response starts with % x, want % x", buf[:len(level0Start)], level0Start)
	}
	// The response is 4 bytes plus the length in its header.
	if pad := buf[4+0x84:]; !bytes.Equal(pad, make([]byte, len(pad))) {
		t.Errorf("padding = % x, want zeros", pad)
	}
}

// TestIFRecvShortBuffer checks that a buffer shorter than the response
// receives its beginning.
//
// Ref: Core Spec §3.3.6.2.
func TestIFRecvShortBuffer(t *testing.T) {
	data := make([]byte, 6)
	if err := newSimulator(t).IFRecv(drive.SecurityProtocolTCGManagement, 0x0001, &data); err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	if !bytes.Equal(data, level0Start[:6]) {
		t.Errorf("IFRecv = % x, want % x", data, level0Start[:6])
	}
}

// TestIFSendLevel0Discovery checks that an IF-SEND to the Level 0
// Discovery ComID succeeds.
//
// Ref: Core Spec §3.3.6.1.
func TestIFSendLevel0Discovery(t *testing.T) {
	if err := newSimulator(t).IFSend(drive.SecurityProtocolTCGManagement, 0x0001, []byte{1, 2, 3}); err != nil {
		t.Errorf("IFSend = %v, want nil", err)
	}
}

// TestRejectedCommands checks that rejected commands fail with
// drive.ErrNotSupported itself, which go-tcg-storage compares with ==.
func TestRejectedCommands(t *testing.T) {
	tests := []struct {
		name  string
		proto drive.SecurityProtocol
		sps   uint16
	}{
		{name: "protocol 0x00, certificate data", proto: drive.SecurityProtocolInformation, sps: 0x0001},
		{name: "GET_COMID", proto: drive.SecurityProtocolTCGTPer, sps: 0x0000},
		{name: "TPER_RESET", proto: drive.SecurityProtocolTCGTPer, sps: 0x0004},
		{name: "protocol 0x03", proto: 0x03, sps: 0x1000},
		{name: "inactive ComID", proto: drive.SecurityProtocolTCGManagement, sps: 0x1001},
		{name: "negative protocol", proto: -1, sps: 0x0001},
		{name: "protocol above 0xFF", proto: 0x101, sps: 0x0001},
	}
	s := newSimulator(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.IFSend(tc.proto, tc.sps, []byte{0}); err != drive.ErrNotSupported {
				t.Errorf("IFSend error = %v, want %v", err, drive.ErrNotSupported)
			}
			data := make([]byte, 512)
			if err := s.IFRecv(tc.proto, tc.sps, &data); err != drive.ErrNotSupported {
				t.Errorf("IFRecv error = %v, want %v", err, drive.ErrNotSupported)
			}
		})
	}
}

// TestSyncProtocolViolation sends a Properties call twice without reading
// the response in between. The second IF-SEND fails with the core's
// error, not drive.ErrNotSupported: an NVMe drive reports a Synchronous
// Protocol Violation as Command Sequence Error, which go-tcg-storage's
// NVMe driver returns as an error of its own.
//
// Ref: Core Spec §3.3.10.2.1; SIIS v1.20 §6.5, Table 25.
func TestSyncProtocolViolation(t *testing.T) {
	s := newSimulator(t)
	call := []byte{
		0xF8,                                                 // Call
		0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, // SMUID
		0xA8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x01, // Properties
		0xF0, 0xF1, // no parameters
		0xF9, 0xF0, 0x00, 0x00, 0x00, 0xF1, // End of Data, status list
	}
	sub, err := packet.SubPacket{Kind: packet.KindData, Data: call}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := packet.Packet{Payload: sub}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	comPacket, err := packet.ComPacket{ComID: 0x1000, Payload: pkt}.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.IFSend(drive.SecurityProtocolTCGManagement, 0x1000, comPacket); err != nil {
		t.Fatalf("first IFSend: %v", err)
	}
	if err := s.IFSend(drive.SecurityProtocolTCGManagement, 0x1000, comPacket); !errors.Is(err, tper.ErrSyncProtocolViolation) {
		t.Errorf("second IFSend error = %v, want %v", err, tper.ErrSyncProtocolViolation)
	}
}

// TestIdentify checks the identity of the simulated drive.
func TestIdentify(t *testing.T) {
	s := newSimulator(t)
	id, err := s.Identify()
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	want := drive.Identity{
		Protocol:     identityProtocol,
		Model:        identityModel,
		SerialNumber: identitySerial,
		Firmware:     identityFirmware,
	}
	if *id != want {
		t.Errorf("Identify = %+v, want %+v", *id, want)
	}
	sn, err := s.SerialNumber()
	if err != nil || string(sn) != identitySerial {
		t.Errorf("SerialNumber = %q, %v, want %q", sn, err, identitySerial)
	}
}

// TestClose checks that every call fails with ErrClosed after Close.
func TestClose(t *testing.T) {
	s := newSimulator(t)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	data := make([]byte, 512)
	calls := map[string]error{
		"Close":  s.Close(),
		"IFSend": s.IFSend(drive.SecurityProtocolTCGManagement, 0x0001, nil),
		"IFRecv": s.IFRecv(drive.SecurityProtocolTCGManagement, 0x0001, &data),
	}
	_, calls["Identify"] = s.Identify()
	_, calls["SerialNumber"] = s.SerialNumber()
	for name, err := range calls {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s after Close = %v, want %v", name, err, ErrClosed)
		}
	}
}

// TestSecurityProtocolList checks the supported security protocol list:
// 0x00, which the drive answers itself, and 0x01 and 0x02, which the core
// implements.
//
// Ref: SPC-4 §7.7.1.3, Table 512; Pyrite SSC v2.01 §3.3.2.
func TestSecurityProtocolList(t *testing.T) {
	data := bytes.Repeat([]byte{0xFF}, 16)
	if err := newSimulator(t).IFRecv(drive.SecurityProtocolInformation, 0x0000, &data); err != nil {
		t.Fatalf("IFRecv: %v", err)
	}
	want := []byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Reserved
		0x00, 0x03, // List length
		0x00, 0x01, 0x02, // Supported protocols
		0x00, 0x00, 0x00, 0x00, 0x00, // Pad bytes
	}
	if !bytes.Equal(data, want) {
		t.Errorf("IFRecv = % x, want % x", data, want)
	}
}

// TestIFSendProtocolInformation checks that security protocol 0x00 has
// no IF-SEND.
//
// Ref: SIIS v1.20 §6.3.1, Table 23.
func TestIFSendProtocolInformation(t *testing.T) {
	if err := newSimulator(t).IFSend(drive.SecurityProtocolInformation, 0x0000, []byte{0}); err != drive.ErrNotSupported {
		t.Errorf("IFSend error = %v, want %v", err, drive.ErrNotSupported)
	}
}
