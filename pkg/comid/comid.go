// Package comid implements ComID validation and bookkeeping. See
// doc.go for the spec anchor.
package comid

// Reserved ComIDs per Core Spec §3.3.2 and Table 26.
const (
	// Reserved is ComID 0x0000; never used by any operation.
	//
	// Ref: Core Spec §3.3.3 Table 26.
	Reserved uint16 = 0x0000

	// L0Discovery is ComID 0x0001 used for Level 0 Discovery IF-RECV.
	//
	// Ref: Core Spec §3.3.6 Table 26.
	L0Discovery uint16 = 0x0001

	// BlockSID is ComID 0x0005 used by the Block SID Authentication
	// feature set.
	//
	// Ref: Core Spec Table 26; TCG Storage Feature Set: Block SID
	// Authentication v1.01 r1.00.
	BlockSID uint16 = 0x0005
)

// Range boundaries per Core Spec §3.3.3.
//
//   0x0000..0x07FF  TCG-reserved.
//   0x0800..0x0FFF  Vendor-unique.
//   0x1000..0xFFFF  Dynamically-allocated ("non-reserved") ComIDs used
//                   for ComID management (Protocol ID 0x01 and 0x02).
const (
	// FirstTCGReserved is the first ComID reserved for TCG use.
	FirstTCGReserved uint16 = 0x0000
	// LastTCGReserved is the last ComID reserved for TCG use.
	LastTCGReserved uint16 = 0x07FF

	// FirstVendorUnique is the first ComID in the vendor-unique range.
	FirstVendorUnique uint16 = 0x0800
	// LastVendorUnique is the last ComID in the vendor-unique range.
	LastVendorUnique uint16 = 0x0FFF

	// FirstDynamic is the first ComID that a TPer may dynamically
	// allocate to a host application via GET_COMID.
	FirstDynamic uint16 = 0x1000
)

// IsReserved reports whether c lies in the TCG-reserved range
// 0x0000..0x07FF.
func IsReserved(c uint16) bool {
	return c <= LastTCGReserved
}

// IsVendorUnique reports whether c lies in the vendor-unique range
// 0x0800..0x0FFF.
func IsVendorUnique(c uint16) bool {
	return c >= FirstVendorUnique && c <= LastVendorUnique
}

// IsDynamic reports whether c lies in the dynamically-allocated
// non-reserved range 0x1000..0xFFFF.
func IsDynamic(c uint16) bool {
	return c >= FirstDynamic
}
