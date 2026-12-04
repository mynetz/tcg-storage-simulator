package tper

import "github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"

// lifeCycle is the life cycle state of an SP, as the LifeCycleState column
// of the Admin SP's SP table records it.
//
// Pyrite defines the life cycle of SPs created in manufacturing; the
// TPer has no other SPs.
//
// Ref: Core Spec §4.1; Pyrite SSC v2.01 §5.2.2; §5.2.3, Table 44.
type lifeCycle uint

const (
	// manufacturedInactive is the state of an SP that Activate has not
	// turned on yet. Sessions cannot be opened to it.
	manufacturedInactive lifeCycle = 8 // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured-inactive"
	// manufactured is the state of an SP that behaves as an issued SP.
	manufactured lifeCycle = 9 // Ref: Pyrite SSC v2.01 §5.2.3, Table 44 "manufactured"
)

// securityProvider is an SP of the TPer.
//
// Ref: Core Spec §4 "Security Providers".
type securityProvider struct {
	// uid is the UID of the SP's object in the Admin SP's SP table,
	// which StartSession names in its SPID parameter.
	uid uid.SPID
	// lifeCycle is the life cycle state of the SP.
	lifeCycle lifeCycle
}

// factorySPs returns the SPs of a Pyrite TPer in their Original Factory
// State.
//
// Returns the Admin SP, which is Manufactured, and the Locking SP, which
// is Manufactured-Inactive until Activate turns it on. Pyrite lets the
// Locking SP be created in manufacturing or later; the TPer creates it in
// manufacturing, as the SP table of the Admin SP lists it.
//
// Ref: Pyrite SSC v2.01 §4.2.3.3, Table 27; §5.2.2.
func factorySPs() []*securityProvider {
	return []*securityProvider{
		{uid: uid.AdminSP, lifeCycle: manufactured},
		{uid: uid.LockingSP, lifeCycle: manufacturedInactive},
	}
}

// findSP returns the SP with a UID.
//
// Parameters:
//   - id: the UID of the SP's object in the SP table.
//
// Returns the SP, or nil if the TPer has no SP with that UID.
//
// The caller holds t.mu.
func (t *TPer) findSP(id uid.SPID) *securityProvider {
	for _, sp := range t.sps {
		if sp.uid == id {
			return sp
		}
	}
	return nil
}
