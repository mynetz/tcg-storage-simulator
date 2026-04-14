// Package pyrite composes the generic Core Spec TPer into a Pyrite
// SSC 2.01 compliant device. See doc.go for the full spec anchor.
package pyrite

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/mynetz/tcg-storage-simulator/pkg/discovery"
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/templates/base"
	"github.com/mynetz/tcg-storage-simulator/pkg/templates/crypto"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// Well-known UIDs not yet in the global catalogue.
var (
	// RowSPLocking is the SP-table row describing the Locking SP.
	// Ref: Pyrite SSC v2.01 §4.2.3.3 Table 27.
	RowSPLocking = uid.New(0x00, 0x00, 0x02, 0x05, 0x00, 0x00, 0x00, 0x02)

	// RowCPINMSID is the C_PIN row for the MSID credential.
	// Ref: Pyrite SSC v2.01 §4.2.1.8 Table 23.
	RowCPINMSID = uid.New(0x00, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x02)

	// DataStoreTable is the UID of the Pyrite DataStore byte table.
	// Ref: Pyrite SSC v2.01 §4.3.7.1.
	DataStoreTable = uid.New(0x00, 0x00, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00)

	// MethodActivate is the Admin Template Activate method UID.
	// Ref: Core Spec §6.3 Table 242; Pyrite SSC v2.01 §5.1.1.
	MethodActivate = uid.New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x02, 0x03)

	// MethodRevert is the Admin Template Revert method UID.
	// Ref: Core Spec §6.3 Table 242; Pyrite SSC v2.01 §5.1.2.
	MethodRevert = uid.New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x02, 0x02)

	// MethodRevertSP is the Base Template RevertSP (self-revert) method UID.
	// Ref: Core Spec §6.3 Table 242; Pyrite SSC v2.01 §5.1.3.
	MethodRevertSP = uid.New(0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02)
)

// Feature codes defined by the Pyrite SSC specification.
const (
	// FeaturePyriteSSC is the Pyrite SSC V2.00 feature descriptor code.
	// Ref: Pyrite SSC v2.01 §3.1.1.4, Table 6.
	FeaturePyriteSSC uint16 = 0x0303

	// FeatureDataRemoval is the Supported Data Removal Mechanism
	// feature descriptor code.
	// Ref: Pyrite SSC v2.01 §3.1.1.5, Table 7.
	FeatureDataRemoval uint16 = 0x0404
)

// Default constants for Pyrite SSC configuration.
const (
	defaultMSIDLen      = 32
	defaultDataStoreLen = 4096
)

// Options configures the Pyrite SSC composition.
//
// Reference: Pyrite SSC v2.01 §4.
type Options struct {
	// MSID is the Manufacturing SID credential. When nil, a random
	// 32-byte value is generated.
	MSID []byte

	// BaseComID is the first ComID assigned to this TPer.
	BaseComID uint16

	// NumComIDs is the number of ComIDs available.
	NumComIDs uint16

	// DataStoreSize is the size in bytes of the Locking SP DataStore
	// byte table. Default: 4096.
	DataStoreSize int
}

// Result holds the artefacts produced by Apply.
type Result struct {
	// TPer is the fully populated TPer.
	TPer *tpertable.TPer

	// Registry is the method registry with Base, Crypto, and
	// Pyrite-specific handlers installed.
	Registry *method.Registry

	// ExtraFeatures are the Pyrite-specific L0 Discovery feature
	// descriptors (0x0303 and 0x0404).
	ExtraFeatures []discovery.FeatureDescriptor
}

// Apply builds a Pyrite SSC v2.01 compliant TPer with a preconfigured
// Admin SP (Issued) and Locking SP (Manufactured-Inactive). It
// registers all method handlers and returns the Pyrite-specific Level
// 0 Discovery feature descriptors.
//
// Reference: Pyrite SSC v2.01 §4 (SPs and tables), §5 (methods and
// life cycle), §3.1.1.4 and §3.1.1.5 (feature descriptors).
func Apply(opts Options) Result {
	msid := opts.MSID
	if msid == nil {
		msid = make([]byte, defaultMSIDLen)
		if _, err := rand.Read(msid); err != nil {
			panic("pyrite: failed to generate MSID: " + err.Error())
		}
	}
	dsSize := opts.DataStoreSize
	if dsSize <= 0 {
		dsSize = defaultDataStoreLen
	}

	tper := tpertable.NewTPer()
	b := tpertable.NewBuilder(tper)

	buildAdminSP(b, msid)
	buildLockingSP(b, msid, dsSize)

	// Register method handlers.
	reg := method.NewRegistry()
	base.Register(reg)
	crypto.Register(reg)
	registerPyriteMethods(reg, tper, msid)

	return Result{
		TPer:     tper,
		Registry: reg,
		ExtraFeatures: []discovery.FeatureDescriptor{
			pyriteFeatureDescriptor(opts.BaseComID, opts.NumComIDs, msid),
			dataRemovalFeatureDescriptor(),
		},
	}
}

// cpinColumns returns the standard C_PIN table columns.
//
// Reference: Core Spec §5.3.2.11 Table 53.
func cpinColumns() []tpertable.Column {
	return []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
		{Number: 3, Name: "PIN", Secret: true},
	}
}

// authorityColumns returns the standard Authority table columns.
//
// Reference: Core Spec §5.3.2.5 Table 46.
func authorityColumns() []tpertable.Column {
	return []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
		{Number: 5, Name: "IsClass"},
		{Number: 7, Name: "Credential"},
	}
}

// buildAdminSP populates the Admin SP per Pyrite SSC v2.01 §4.2.
func buildAdminSP(b *tpertable.Builder, msid []byte) {
	b.AddSP(uid.RowSPAdmin, "Admin", tpertable.LifeIssued)

	// C_PIN table (§4.2.1.8 Table 23).
	b.AddObjectTable(uid.CPINTable, "C_PIN", cpinColumns(), 0)
	b.InsertRow(uid.CPINTable, uid.RowCPINSID, tpertable.Row{
		0: uid.RowCPINSID.Bytes(),
		1: []byte("SID"),
		3: dup(msid), // C_PIN_SID initially = MSID
	})
	b.InsertRow(uid.CPINTable, RowCPINMSID, tpertable.Row{
		0: RowCPINMSID.Bytes(),
		1: []byte("MSID"),
		3: dup(msid),
	})

	// Authority table (§4.2.1.7 Table 22).
	b.AddObjectTable(uid.AuthorityTable, "Authority", authorityColumns(), 0)
	b.InsertRow(uid.AuthorityTable, uid.AuthSID, tpertable.Row{
		0: uid.AuthSID.Bytes(),
		1: []byte("SID"),
		7: uid.RowCPINSID.Bytes(), // Credential → C_PIN_SID
	})

	// SPInfo table (§4.2.1.1 Table 16).
	b.AddObjectTable(uid.SPInfoTable, "SPInfo", []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
	}, 1)
	b.InsertRow(uid.SPInfoTable, uid.RowSPInfo, tpertable.Row{
		0: uid.RowSPInfo.Bytes(),
		1: []byte("Admin"),
	})

	// SPTemplates table (§4.2.1.2 Table 17).
	b.AddObjectTable(uid.SPTemplatesTable, "SPTemplates", []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
	}, 0)
	b.InsertRow(uid.SPTemplatesTable, uid.SPTemplateBase, tpertable.Row{
		0: uid.SPTemplateBase.Bytes(),
		1: []byte("Base"),
	})
	b.InsertRow(uid.SPTemplatesTable, uid.SPTemplateAdmin, tpertable.Row{
		0: uid.SPTemplateAdmin.Bytes(),
		1: []byte("Admin"),
	})
	b.InsertRow(uid.SPTemplatesTable, uid.SPTemplateCrypto, tpertable.Row{
		0: uid.SPTemplateCrypto.Bytes(),
		1: []byte("Crypto"),
	})

	// SP table (§4.2.3.3 Table 27) — lists Admin and Locking SPs.
	b.AddObjectTable(uid.SPTable, "SP", []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
	}, 0)
	b.InsertRow(uid.SPTable, uid.RowSPAdmin, tpertable.Row{
		0: uid.RowSPAdmin.Bytes(),
		1: []byte("Admin"),
	})
	b.InsertRow(uid.SPTable, RowSPLocking, tpertable.Row{
		0: RowSPLocking.Bytes(),
		1: []byte("Locking"),
	})
}

// buildLockingSP populates the Locking SP per Pyrite SSC v2.01 §4.3.
func buildLockingSP(b *tpertable.Builder, msid []byte, dsSize int) {
	b.AddSP(RowSPLocking, "Locking", tpertable.LifeManufacturedInactive)

	// C_PIN table (§4.3.1 Table 38).
	b.AddObjectTable(uid.CPINTable, "C_PIN", cpinColumns(), 0)
	b.InsertRow(uid.CPINTable, uid.RowCPINSID, tpertable.Row{
		0: uid.RowCPINSID.Bytes(),
		1: []byte("SID"),
		3: dup(msid),
	})

	// Authority table (§4.3.1 Table 37).
	b.AddObjectTable(uid.AuthorityTable, "Authority", authorityColumns(), 0)
	b.InsertRow(uid.AuthorityTable, uid.AuthSID, tpertable.Row{
		0: uid.AuthSID.Bytes(),
		1: []byte("SID"),
		7: uid.RowCPINSID.Bytes(),
	})

	// LockingInfo table (§4.3.5.1 Tables 40-41).
	b.AddObjectTable(uid.LockingInfoTable, "LockingInfo", []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
		{Number: 7, Name: "AlignmentRequired"},
		{Number: 9, Name: "LogicalBlockSize"},
	}, 1)
	b.InsertRow(uid.LockingInfoTable, uid.RowLockingInfo, tpertable.Row{
		0: uid.RowLockingInfo.Bytes(),
		1: []byte("LockingInfo"),
	})

	// Locking table (§4.3.5.2 Table 42) — global range only.
	b.AddObjectTable(uid.LockingTable, "Locking", []tpertable.Column{
		{Number: 0, Name: "UID"},
		{Number: 1, Name: "Name"},
		{Number: 5, Name: "RangeStart"},
		{Number: 6, Name: "RangeLength"},
		{Number: 7, Name: "ReadLockEnabled"},
		{Number: 8, Name: "WriteLockEnabled"},
		{Number: 9, Name: "ReadLocked"},
		{Number: 10, Name: "WriteLocked"},
	}, 0)
	b.InsertRow(uid.LockingTable, uid.RowLockingGlobalRange, tpertable.Row{
		0:  uid.RowLockingGlobalRange.Bytes(),
		1:  []byte("GlobalRange"),
		7:  {0}, // ReadLockEnabled = false
		8:  {0}, // WriteLockEnabled = false
		9:  {0}, // ReadLocked = false
		10: {0}, // WriteLocked = false
	})

	// DataStore byte table (§4.3.7.1).
	b.AddByteTable(DataStoreTable, "DataStore", dsSize)
}

// pyriteFeatureDescriptor builds the Pyrite SSC V2.00 feature
// descriptor (feature code 0x0303).
//
// Reference: Pyrite SSC v2.01 §3.1.1.4, Table 6.
// Version field = 0x02 (V2.00).
// Body layout (12 bytes):
//
//	bytes 0-1  BaseComID
//	bytes 2-3  NumberComIDs
//	bytes 4-7  Reserved
//	byte  8    InitialC_PIN_SIDIndicator (bit 0)
//	byte  9    BehaviorC_PIN_SIDuponTPerRevert
//	bytes 10-11 Reserved
func pyriteFeatureDescriptor(baseComID, numComIDs uint16, msid []byte) discovery.FeatureDescriptor {
	body := make([]byte, 12)
	binary.BigEndian.PutUint16(body[0:2], baseComID)
	binary.BigEndian.PutUint16(body[2:4], numComIDs)
	// bytes 4-7 Reserved (zero).

	// InitialC_PIN_SIDIndicator: bit 0 = 1 means C_PIN_SID == MSID
	// (the initial factory state).
	body[8] = 0x01

	// BehaviorC_PIN_SIDuponTPerRevert (byte 9): 0 = C_PIN_SID is
	// reset to MSID on Revert.
	_ = msid // used for documentation; the bit field is 0.

	return discovery.FeatureDescriptor{
		Code:    FeaturePyriteSSC,
		Version: 0x02,
		Data:    body,
	}
}

// dataRemovalFeatureDescriptor builds the Supported Data Removal
// Mechanism feature descriptor (feature code 0x0404).
//
// Reference: Pyrite SSC v2.01 §3.1.1.5, Tables 7-10.
// Version field = 0x01.
// Body layout (12 bytes):
//
//	byte  0    Supported Data Removal Mechanism bitfield
//	byte  1    Byte 1 of time format for mechanism 0 (overwrite)
//	bytes 2-5  Time for mechanisms 1-4
//	byte  6    Time for mechanism 5
//	bytes 7-11 Reserved
func dataRemovalFeatureDescriptor() discovery.FeatureDescriptor {
	body := make([]byte, 12)
	// Bit 0 = Overwrite supported (Pyrite always supports overwrite
	// as the data removal mechanism).
	body[0] = 0x01
	return discovery.FeatureDescriptor{
		Code:    FeatureDataRemoval,
		Version: 0x01,
		Data:    body,
	}
}

// dup returns a copy of b.
func dup(b []byte) []byte {
	c := make([]byte, len(b))
	copy(c, b)
	return c
}
