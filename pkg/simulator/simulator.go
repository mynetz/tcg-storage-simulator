package simulator

import (
	"crypto/rand"
	"errors"
	"math"
	"sync/atomic"

	"github.com/mynetz/tcg-storage-simulator/internal/tper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The identity of the simulated drive, as Identify and SerialNumber
// report it.
const (
	identityProtocol = "Simulated"
	identityModel    = "TCG Storage Simulator"
	identitySerial   = "SIM0001"
	identityFirmware = "dev"
)

// ErrClosed reports a call to a simulated drive that has been closed.
var ErrClosed = errors.New("simulator: drive is closed")

// Simulator is a simulated drive. It implements drive.DriveIntf.
//
// A Simulator is safe for concurrent use.
type Simulator struct {
	tper   *tper.TPer
	closed atomic.Bool
}

var _ drive.DriveIntf = (*Simulator)(nil)

// New returns a simulated Pyrite SSC 2.01 drive in its factory state.
//
// Returns the drive, or an error if the core rejects the drive's profile,
// which would be a bug. The drive draws the bytes of its Random method
// from crypto/rand.
//
// go-tcg-storage's tests call New, so its signature changes only in ways
// that keep existing calls compiling.
func New() (*Simulator, error) {
	t, err := tper.New(tper.Pyrite(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Simulator{tper: t}, nil
}

// IFSend runs one IF-SEND command.
//
// Parameters:
//   - proto: the security protocol.
//   - sps: the SP Specific field; the ComID for TCG protocols.
//   - data: the payload; len(data) is the transfer length.
//
// Returns nil once the command is processed, drive.ErrNotSupported if the
// drive rejects it, or ErrClosed after Close.
//
// Security protocol 0x00 has no IF-SEND (SIIS v1.20 §6.3.1, Table 23), so
// the drive rejects it.
func (s *Simulator) IFSend(proto drive.SecurityProtocol, sps uint16, data []byte) error {
	if s.closed.Load() {
		return ErrClosed
	}
	p, ok := protocolID(proto)
	if !ok || proto == drive.SecurityProtocolInformation {
		return drive.ErrNotSupported
	}
	return driveError(s.tper.IFSend(p, sps, data))
}

// IFRecv runs one IF-RECV command.
//
// Parameters:
//   - proto: the security protocol.
//   - sps: the SP Specific field; the ComID for TCG protocols.
//   - data: the receive buffer; len(*data) is the allocation length.
//
// Returns nil once the response is in the buffer, drive.ErrNotSupported
// if the drive rejects the command, or ErrClosed after Close.
//
// The drive answers security protocol 0x00 itself and forwards the other
// protocols to the core. The response is copied into the array behind
// *data and the rest of the buffer is set to zero, as a device pads a
// response shorter than the allocation length (Core Spec §3.3.6.2). *data
// itself is never replaced, because go-tcg-storage's callers keep reading
// the array they passed in.
func (s *Simulator) IFRecv(proto drive.SecurityProtocol, sps uint16, data *[]byte) error {
	if s.closed.Load() {
		return ErrClosed
	}
	p, ok := protocolID(proto)
	if !ok {
		return drive.ErrNotSupported
	}
	buf := *data
	var resp []byte
	var err error
	if proto == drive.SecurityProtocolInformation {
		resp, err = s.protocolInformation(sps)
	} else {
		resp, err = s.tper.IFRecv(p, sps, allocLen(buf))
	}
	if err != nil {
		return driveError(err)
	}
	n := copy(buf, resp)
	clear(buf[n:])
	return nil
}

// protocolInformation answers an IF-RECV on security protocol 0x00, which
// belongs to the storage controller rather than to the TPer.
//
// Parameters:
//   - sps: the SP Specific field; 0x0000 asks for the supported security
//     protocol list.
//
// Returns the list, holding 0x00 and the protocols the core implements,
// or drive.ErrNotSupported for any other SP Specific value. That includes
// certificate data (0x0001), which the simulated drive does not provide;
// go-tcg-storage's drive.Certificate then fails as it does for drives that
// reject it.
//
// Ref: SPC-4 §7.7.1.3, Table 512; SIIS v1.20 §4.6.1, §6.6.2.
func (s *Simulator) protocolInformation(sps uint16) ([]byte, error) {
	if sps != 0x0000 {
		return nil, drive.ErrNotSupported
	}
	protos := []drive.SecurityProtocol{drive.SecurityProtocolInformation}
	for _, p := range s.tper.Protocols() {
		protos = append(protos, drive.SecurityProtocol(p))
	}
	return drive.EncodeSecurityProtocolList(protos)
}

// Identify returns the identity of the simulated drive.
//
// Returns the identity, or ErrClosed after Close.
func (s *Simulator) Identify() (*drive.Identity, error) {
	if s.closed.Load() {
		return nil, ErrClosed
	}
	return &drive.Identity{
		Protocol:     identityProtocol,
		Model:        identityModel,
		SerialNumber: identitySerial,
		Firmware:     identityFirmware,
	}, nil
}

// SerialNumber returns the serial number of the simulated drive.
//
// Returns the serial number, or ErrClosed after Close.
func (s *Simulator) SerialNumber() ([]byte, error) {
	if s.closed.Load() {
		return nil, ErrClosed
	}
	return []byte(identitySerial), nil
}

// Close closes the simulated drive; later calls fail with ErrClosed.
//
// Returns nil, or ErrClosed if the drive is already closed, as closing a
// device twice fails.
func (s *Simulator) Close() error {
	if s.closed.Swap(true) {
		return ErrClosed
	}
	return nil
}

// protocolID converts a go-tcg-storage security protocol to the protocol
// ID of the interface commands.
//
// Parameters:
//   - proto: the security protocol.
//
// Returns the protocol ID and true, or false if proto does not fit in the
// one-byte Security Protocol field.
func protocolID(proto drive.SecurityProtocol) (uint8, bool) {
	if proto < 0 || proto > math.MaxUint8 {
		return 0, false
	}
	return uint8(proto), true
}

// allocLen returns the allocation length that a host buffer stands for.
//
// Parameters:
//   - buf: the host buffer.
//
// Returns len(buf), capped at the 32 bits of the Allocation Length field
// of the interface commands.
func allocLen(buf []byte) uint32 {
	if uint64(len(buf)) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(len(buf))
}

// driveError maps an error of the core to the error a real drive reports
// through go-tcg-storage's drivers.
//
// Parameters:
//   - err: the error of the core, or nil.
//
// Returns drive.ErrNotSupported for the commands the core rejects with an
// invalid security protocol, transfer length or other command parameter,
// which an NVMe drive answers with Invalid Field in Command (SIIS v1.20
// §6.5, Table 25), and err otherwise. That includes a Synchronous Protocol
// Violation, which an NVMe drive answers with Command Sequence Error and
// go-tcg-storage's NVMe driver returns as an error of its own.
// drive.ErrNotSupported is returned unwrapped, because go-tcg-storage
// compares it with ==.
func driveError(err error) error {
	if errors.Is(err, tper.ErrUnsupportedProtocol) || errors.Is(err, tper.ErrUnsupportedComID) ||
		errors.Is(err, tper.ErrInvalidTransferLength) || errors.Is(err, tper.ErrInvalidCommandParameter) {
		return drive.ErrNotSupported
	}
	return err
}
