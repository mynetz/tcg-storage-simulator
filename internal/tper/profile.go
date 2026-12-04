package tper

import (
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// Profile describes the personality of a simulated drive: the parameters
// that its SSC leaves to the vendor. A TPer keeps the profile it was
// created with, as a drive keeps the configuration it left the factory
// with.
//
// Profiles describe Pyrite SSC 2.01 drives.
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §3.1.1.5, Table 8; §3.3.1;
// §4.1.1.1, Table 15; §4.2.1.8, Table 23; §4.2.3.1, Table 25.
type Profile struct {
	// BaseComID is the first statically allocated ComID.
	BaseComID uint16
	// NumComIDs is the number of statically allocated ComIDs.
	NumComIDs uint16
	// MaxComPacketSize is the size of the TPer's receive buffer in bytes,
	// the same for every ComID: the largest ComPacket the TPer takes in an
	// IF-SEND.
	MaxComPacketSize uint32
	// MaxResponseComPacketSize is the largest ComPacket in bytes that the
	// TPer sends in an IF-RECV, the same for every ComID, or noLimit, 0,
	// for no limit (Core Spec §5.2.2.2, Table 167). The TPer lowers the
	// sizes that a host offers in Properties to what this limit lets it
	// send. Properties reports no limit as 2^32 - 1 (see tperProperties).
	MaxResponseComPacketSize uint32
	// DataRemovalMechanisms are the data removal mechanisms the drive
	// supports. The first of them is active in the Original Factory
	// State.
	DataRemovalMechanisms feature.DataRemovalMechanism
	// MSID is the PIN of C_PIN_MSID, which anybody can read, and the PIN
	// with which C_PIN_SID leaves the factory: at most 32 bytes, the size
	// of the password type (Core Spec §5.1.3.63).
	MSID []byte
	// SIDTryLimit is the TryLimit of C_PIN_SID: the number of failed
	// attempts to authenticate SID after which its password is locked
	// until a power cycle, or 0 for no limit (Core Spec §5.3.4.1.1.2).
	SIDTryLimit uint32
	// GUDID is the GUDID column of the TPerInfo table, in the NAA IEEE
	// Registered format: 0x02 0x23 0x00 0x08, then the NAA 0x5 in the
	// upper four bits of byte 4, the IEEE company ID and a
	// vendor-specific identifier (Core Spec §5.4.2.2, Table 212).
	GUDID [12]byte
}

// definedDataRemovalMechanisms holds the data removal mechanisms that
// Pyrite defines, bits 0 to 5; bits 6 and 7 are reserved, as are the
// values 6 and 7 of the data_removal_mechanism type that selects one.
const definedDataRemovalMechanisms = feature.DataRemovalOverwriteDataErase | feature.DataRemovalBlockErase | // Ref: Pyrite SSC v2.01 §3.1.1.5.2, Table 8; §4.2.5.1, Table 29
	feature.DataRemovalCryptoErase | feature.DataRemovalUnmap | feature.DataRemovalResetWritePointers |
	feature.DataRemovalVendorSpecificErase

// maxPasswordSize is the most bytes that a value of the password type,
// a PIN, holds.
const maxPasswordSize = 32 // Ref: Core Spec §5.1.3.63 "password"

// Pyrite returns the default profile of a Pyrite SSC 2.01 drive.
//
// Returns a profile with base ComID 0x1000, the first ComID outside the
// reserved range (Core Spec §3.3.3, Table 26), one ComID, a receive buffer
// of 2048 bytes, the minimum that Pyrite allows, no limit on the size of
// responses, and Overwrite Data Erase, the data removal mechanism that
// matches a front end erasing by writing zeroes. The MSID is
// "TCG-STORAGE-SIMULATOR-MSID", SID has no TryLimit, and the GUDID
// carries the company ID 52-54-00 and the identifier 1.
//
// The smallest buffer tests how hosts cope with a TPer that takes little
// at a time, such as the size of the chunks in which they write byte
// tables. Responses have no limit because the simulator builds them in
// memory, with no buffer of a fixed size, so it can send as much as a
// host takes. The MSID's 26 bytes are more than the 16 that `gosedctl
// reset-sid` requires of a PIN, and without a TryLimit, hosts that try
// passwords never lock SID out. The IEEE has not assigned the company ID
// 52-54-00; QEMU uses it for the EUI-64 of its emulated NVMe namespaces,
// so it names the simulator after the emulator in front of it without
// claiming a vendor's company ID.
func Pyrite() Profile {
	return Profile{
		BaseComID:                0x1000,
		NumComIDs:                1,
		MaxComPacketSize:         minComPacketSize,
		MaxResponseComPacketSize: noLimit,
		DataRemovalMechanisms:    feature.DataRemovalOverwriteDataErase,
		MSID:                     []byte("TCG-STORAGE-SIMULATOR-MSID"),
		SIDTryLimit:              0,
		GUDID:                    [12]byte{0x02, 0x23, 0x00, 0x08, 0x55, 0x25, 0x40, 0x00, 0x00, 0x00, 0x00, 0x01},
	}
}

// validate checks the profile against Pyrite SSC 2.01.
//
// Returns nil for a valid profile, or an error wrapping ErrInvalidProfile
// that names the first rule the profile violates.
//
// The rules are the SHALLs of the specification that profile values can
// violate. The ComID range must also stay clear of the reserved ComIDs
// that select commands of their own: GET_COMID (0x0000), Level 0
// Discovery (0x0001), TPER_RESET (0x0004) and the Block SID Authentication
// command (0x0005), which Pyrite makes mandatory (§2.10).
//
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §3.1.1.5.2, Table 8; §3.3.3,
// Table 12; §4.1.1.1, Table 15; §4.2.3.1, Table 25; Core Spec §5.1.3.63;
// §5.2.2.2, Table 167; §5.4.2.2, Table 212.
func (p Profile) validate() error {
	switch {
	case p.NumComIDs == 0:
		return fmt.Errorf("%w: the number of ComIDs must be at least 1", ErrInvalidProfile)
	case p.BaseComID < 0x0006:
		return fmt.Errorf("%w: base ComID 0x%04x is reserved", ErrInvalidProfile, p.BaseComID)
	case uint32(p.BaseComID)+uint32(p.NumComIDs)-1 > 0xFFFF:
		return fmt.Errorf("%w: %d ComIDs from 0x%04x exceed 0xFFFF",
			ErrInvalidProfile, p.NumComIDs, p.BaseComID)
	case p.MaxComPacketSize < minComPacketSize:
		return fmt.Errorf("%w: MaxComPacketSize %d is below the minimum of %d",
			ErrInvalidProfile, p.MaxComPacketSize, minComPacketSize)
	case p.MaxResponseComPacketSize != noLimit && p.MaxResponseComPacketSize < minComPacketSize:
		return fmt.Errorf("%w: MaxResponseComPacketSize %d is below the minimum of %d",
			ErrInvalidProfile, p.MaxResponseComPacketSize, minComPacketSize)
	case p.DataRemovalMechanisms&(feature.DataRemovalOverwriteDataErase|feature.DataRemovalBlockErase) == 0:
		return fmt.Errorf("%w: Overwrite Data Erase or Block Erase must be supported", ErrInvalidProfile)
	case p.DataRemovalMechanisms&feature.DataRemovalCryptoErase != 0:
		return fmt.Errorf("%w: Crypto Erase must not be supported", ErrInvalidProfile)
	case p.DataRemovalMechanisms&^definedDataRemovalMechanisms != 0:
		return fmt.Errorf("%w: data removal mechanisms 0x%02x include reserved bits", ErrInvalidProfile, uint8(p.DataRemovalMechanisms))
	case len(p.MSID) > maxPasswordSize:
		return fmt.Errorf("%w: the MSID of %d bytes exceeds %d bytes", ErrInvalidProfile, len(p.MSID), maxPasswordSize)
	case [4]byte(p.GUDID[:4]) != [4]byte{0x02, 0x23, 0x00, 0x08} || p.GUDID[4]>>4 != 0x5:
		return fmt.Errorf("%w: GUDID % x is not in the NAA IEEE Registered format", ErrInvalidProfile, p.GUDID)
	}
	return nil
}
