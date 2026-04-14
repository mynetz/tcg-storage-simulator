package tpertable

// LifeCycle represents an SP's life-cycle state. The Core Spec
// defines Issued-family states (§4.2); Pyrite SSC adds
// Manufactured-family states (Pyrite §5.2.2).
//
// Reference: TCG Storage Architecture Core Specification v2.01 §4
// "Life Cycle of SPs".
type LifeCycle uint8

// Life-cycle states.
const (
	// LifeIssued is the normal operational state for an Issued SP.
	// Ref: Core Spec §4.2, §4.5.1.
	LifeIssued LifeCycle = iota + 1

	// LifeIssuedDisabled restricts method access; Get on most columns
	// is still allowed, Set and other mutating methods are denied.
	// Ref: Core Spec §4.2, §4.5.2.
	LifeIssuedDisabled

	// LifeIssuedFrozen blocks new sessions on the SP.
	// Ref: Core Spec §4.2, §4.5.3.
	LifeIssuedFrozen

	// LifeIssuedDisabledFrozen combines Disabled + Frozen.
	// Ref: Core Spec §4.2, §4.5.4.
	LifeIssuedDisabledFrozen

	// LifeFailed indicates permanent failure; almost all operations
	// return SP_FAILED.
	// Ref: Core Spec §4.2, §4.5.5.
	LifeFailed

	// LifeManufacturedInactive is the initial state for a Manufactured
	// SP that has not yet been Activated. Most methods are denied.
	//
	// Ref: Pyrite SSC v2.01 §5.2.2.1.
	LifeManufacturedInactive

	// LifeManufactured is the operational state for a Manufactured SP
	// (post-Activate). Equivalent to Issued for method-access
	// purposes.
	//
	// Ref: Pyrite SSC v2.01 §5.2.2.1.
	LifeManufactured
)

// String renders a LifeCycle.
func (l LifeCycle) String() string {
	switch l {
	case LifeIssued:
		return "Issued"
	case LifeIssuedDisabled:
		return "Issued-Disabled"
	case LifeIssuedFrozen:
		return "Issued-Frozen"
	case LifeIssuedDisabledFrozen:
		return "Issued-Disabled-Frozen"
	case LifeFailed:
		return "Failed"
	case LifeManufacturedInactive:
		return "Manufactured-Inactive"
	case LifeManufactured:
		return "Manufactured"
	default:
		return "Unknown"
	}
}

// IsOperational reports whether the SP allows normal method
// invocations. LifeIssued and LifeManufactured are operational;
// all other states restrict access.
func (l LifeCycle) IsOperational() bool {
	return l == LifeIssued || l == LifeManufactured
}

// GateStatus returns the StatusCode that a method invocation on
// this SP should immediately return when the SP is not operational,
// or StatusSuccess if no gate applies.
//
// Reference: Core Spec §4.5 "State Behaviors".
func (l LifeCycle) GateStatus() StatusCode {
	switch l {
	case LifeIssued, LifeManufactured:
		return StatusSuccess
	case LifeIssuedDisabled, LifeManufacturedInactive:
		return StatusSPDisabled
	case LifeIssuedFrozen:
		return StatusSPFrozen
	case LifeIssuedDisabledFrozen:
		return StatusSPFrozen // Frozen takes precedence for session open
	case LifeFailed:
		return StatusSPFailed
	default:
		return StatusFail
	}
}
