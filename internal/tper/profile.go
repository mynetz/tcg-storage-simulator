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
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §3.1.1.5, Table 8.
type Profile struct {
	// BaseComID is the first statically allocated ComID.
	BaseComID uint16
	// NumComIDs is the number of statically allocated ComIDs.
	NumComIDs uint16
	// DataRemovalMechanisms are the data removal mechanisms the drive
	// supports.
	DataRemovalMechanisms feature.DataRemovalMechanism
}

// Pyrite returns the default profile of a Pyrite SSC 2.01 drive.
//
// Returns a profile with base ComID 0x1000, the first ComID outside the
// reserved range (Core Spec §3.3.3, Table 26), one ComID, and Overwrite
// Data Erase, the data removal mechanism that matches a front end erasing
// by writing zeroes.
func Pyrite() Profile {
	return Profile{
		BaseComID:             0x1000,
		NumComIDs:             1,
		DataRemovalMechanisms: feature.DataRemovalOverwriteDataErase,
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
// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6; §3.1.1.5.2; §3.3.3, Table 12.
func (p Profile) validate() error {
	switch {
	case p.NumComIDs == 0:
		return fmt.Errorf("%w: the number of ComIDs must be at least 1", ErrInvalidProfile)
	case p.BaseComID < 0x0006:
		return fmt.Errorf("%w: base ComID 0x%04x is reserved", ErrInvalidProfile, p.BaseComID)
	case uint32(p.BaseComID)+uint32(p.NumComIDs)-1 > 0xFFFF:
		return fmt.Errorf("%w: %d ComIDs from 0x%04x exceed 0xFFFF",
			ErrInvalidProfile, p.NumComIDs, p.BaseComID)
	case p.DataRemovalMechanisms&(feature.DataRemovalOverwriteDataErase|feature.DataRemovalBlockErase) == 0:
		return fmt.Errorf("%w: Overwrite Data Erase or Block Erase must be supported", ErrInvalidProfile)
	case p.DataRemovalMechanisms&feature.DataRemovalCryptoErase != 0:
		return fmt.Errorf("%w: Crypto Erase must not be supported", ErrInvalidProfile)
	}
	return nil
}
