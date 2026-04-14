// SimDrive adapts a *simulator.Simulator to the drive.DriveIntf
// interface from github.com/open-source-firmware/go-tcg-storage. This
// allows go-tcg-storage's core, table, and session packages to operate
// against the in-memory simulator without a physical drive.
//
// The adapter bridges two transport models:
//   - The simulator exposes io.Reader / io.Writer with a 7-byte
//     envelope header (ProtocolID | ComID | TransferLength).
//   - go-tcg-storage uses IFSend / IFRecv with an explicit
//     SecurityProtocol and ComID.
//
// Reference: Core Spec v2.01 §3.3.6, §3.3.3.
package simdrive

import (
	"encoding/binary"

	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// Compile-time check that *SimDrive satisfies drive.DriveIntf.
var _ drive.DriveIntf = (*SimDrive)(nil)

// SimDrive wraps a *simulator.Simulator as a drive.DriveIntf.
type SimDrive struct {
	sim     *simulator.Simulator
	ident   drive.Identity
	serial  []byte
	pending bool // true when IFSend queued a response for the next IFRecv
}

// SimDriveOption configures a SimDrive.
type SimDriveOption func(*SimDrive)

// WithIdentity overrides the default simulated drive identity.
func WithIdentity(ident drive.Identity) SimDriveOption {
	return func(d *SimDrive) { d.ident = ident }
}

// WithSerialNumber overrides the raw serial number bytes returned by
// SerialNumber.
func WithSerialNumber(serial []byte) SimDriveOption {
	return func(d *SimDrive) { d.serial = serial }
}

// NewSimDrive wraps sim as a drive.DriveIntf. The returned adapter is
// not safe for concurrent use; callers must serialise access (which
// matches normal go-tcg-storage usage).
func NewSimDrive(sim *simulator.Simulator, opts ...SimDriveOption) *SimDrive {
	d := &SimDrive{
		sim: sim,
		ident: drive.Identity{
			Protocol:     "Simulated",
			SerialNumber: "SIM0001",
			Model:        "TCG Storage Simulator",
			Firmware:     "1.0",
		},
		serial: []byte("SIM0001"),
	}
	for _, o := range opts {
		o(d)
	}
	return d
}

// IFSend sends data to the simulator on the given security protocol and
// ComID. For session traffic (proto 0x01), the simulator queues a
// response that the next IFRecv retrieves. For ComID management (proto
// 0x02), the simulator uses a deferred-response model: the
// HANDLE_COMID_REQUEST handler stores its response internally and
// returns nil, so we consume the empty queued response here to keep the
// pending-state correct.
//
// Reference: Core Spec v2.01 §3.3.3.
func (d *SimDrive) IFSend(proto drive.SecurityProtocol, sps uint16, data []byte) error {
	env := makeEnvelope(uint8(proto), sps, data)
	if _, err := d.sim.Write(env); err != nil {
		return err
	}

	if proto == drive.SecurityProtocolTCGTPer {
		// Proto 0x02 (ComID management) deferred responses: consume
		// the empty placeholder so the next IFRecv triggers
		// GET_COMID_RESPONSE.
		var discard [512]byte
		d.sim.Read(discard[:])
	} else {
		d.pending = true
	}
	return nil
}

// IFRecv receives data from the simulator. If a prior IFSend already
// queued a response (proto 0x01 session traffic), this call reads it
// directly. Otherwise it writes an empty query envelope to trigger the
// simulator (e.g. Level 0 Discovery, Security Protocol List, GetComID)
// before reading.
//
// Reference: Core Spec v2.01 §3.3.6.
func (d *SimDrive) IFRecv(proto drive.SecurityProtocol, sps uint16, data *[]byte) error {
	if !d.pending {
		// No prior IFSend queued a response — trigger one.
		env := makeEnvelope(uint8(proto), sps, nil)
		if _, err := d.sim.Write(env); err != nil {
			return err
		}
	}
	d.pending = false

	// Allocate a read buffer large enough for the envelope header
	// plus the caller's buffer. Use at least 4096 bytes to avoid
	// ErrShortBuffer for typical discovery / ComPacket responses.
	need := len(*data)
	if need < 4096 {
		need = 4096
	}
	buf := make([]byte, need+simulator.EnvelopeHeaderSize)
	n, err := d.sim.Read(buf)
	if err != nil {
		return err
	}

	// Strip the 7-byte envelope header and copy the body into the
	// caller's buffer, zeroing any trailing space.
	body := buf[simulator.EnvelopeHeaderSize:n]
	copy(*data, body)
	for i := len(body); i < len(*data); i++ {
		(*data)[i] = 0
	}
	return nil
}

// Identify returns the simulated drive identity.
func (d *SimDrive) Identify() (*drive.Identity, error) {
	return &d.ident, nil
}

// SerialNumber returns the simulated serial number bytes.
func (d *SimDrive) SerialNumber() ([]byte, error) {
	return d.serial, nil
}

// Close delegates to the simulator.
func (d *SimDrive) Close() error {
	return d.sim.Close()
}

// makeEnvelope builds the 7-byte-prefixed envelope that the simulator
// expects on Write. Layout: [proto(1) | comID(2) | length(4) | body…].
func makeEnvelope(proto uint8, comID uint16, body []byte) []byte {
	env := make([]byte, simulator.EnvelopeHeaderSize+len(body))
	env[0] = proto
	binary.BigEndian.PutUint16(env[1:3], comID)
	binary.BigEndian.PutUint32(env[3:7], uint32(len(body)))
	copy(env[simulator.EnvelopeHeaderSize:], body)
	return env
}
