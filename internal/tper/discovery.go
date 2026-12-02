package tper

import (
	"encoding"
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
)

// level0 builds the Level 0 Discovery response for the current state.
//
// Returns the response, or an error if go-tcg-storage cannot encode a
// descriptor, which would be a bug in the core.
//
// The response carries the descriptors that Pyrite SSC 2.01 requires:
// TPer, Locking, Pyrite SSC V2.00 and Supported Data Removal Mechanism. A
// TPer reports no feature it does not implement (Core Spec §3.3.6.3), so
// the TPer descriptor claims no optional capability, such as ComID
// management, and there is no Block SID descriptor yet.
//
// Ref: Core Spec §3.3.6; Pyrite SSC v2.01 §3.1.1, Tables 3–7.
func (t *TPer) level0() ([]byte, error) {
	features := []struct {
		code    feature.FeatureCode
		version uint8
		data    encoding.BinaryMarshaler
	}{
		{
			// The synchronous protocol and data stream encoding are
			// mandatory (Pyrite SSC Table 4).
			code:    feature.CodeTPer,
			version: 0x1,
			data:    &feature.TPer{SyncSupported: true, StreamingSupported: true},
		},
		{
			// In the factory state the Locking SP is Manufactured-Inactive,
			// so locking is not enabled and nothing is locked (Pyrite SSC
			// §3.1.1.3.3, Core Spec §3.3.6.5.3). Pyrite requires no media
			// encryption, and this TPer has no shadow MBR, which the
			// encoder reports as MBR Shadowing Not Supported.
			code:    feature.CodeLocking,
			version: 0x2,
			data:    &feature.Locking{LockingSupported: true},
		},
		{
			// The C_PIN_SID fields keep their only defined value 0x00:
			// the SID PIN starts as, and reverts to, the MSID PIN.
			code:    feature.CodePyriteV2,
			version: 0x1,
			data: &feature.PyriteV2{CommonSSC: feature.CommonSSC{
				BaseComID: t.profile.BaseComID,
				NumComID:  t.profile.NumComIDs,
			}},
		},
		{
			// No data removal is in progress, and no removal time is
			// reported.
			code:    feature.CodeDataRemoval,
			version: 0x1,
			data:    &feature.DataRemoval{SupportedMechanisms: t.profile.DataRemovalMechanisms},
		},
	}

	descs := make([]feature.Descriptor, 0, len(features))
	for _, f := range features {
		data, err := f.data.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("tper: encode feature 0x%04x: %w", uint16(f.code), err)
		}
		descs = append(descs, feature.Descriptor{Code: f.code, Version: f.version, Data: data})
	}
	// Data structure version 0x0000/0x0001 (Core Spec §3.3.6.2.2,
	// §3.3.6.2.3).
	return feature.EncodeLevel0(feature.Level0Header{MajorVersion: 0x0000, MinorVersion: 0x0001}, descs...)
}
