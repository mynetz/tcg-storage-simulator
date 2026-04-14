package tpertable

// StatusCode is the method status code returned in the status list
// appended after EndOfData.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §5.1.5
// "Method Status Codes", Table 166.
type StatusCode uint8

// Status codes from Table 166. Every constant cites the Core Spec
// subsection that defines the code's semantics.
const (
	// StatusSuccess is returned when a method completes without error.
	// Ref: Core Spec §5.1.5.1.
	StatusSuccess StatusCode = 0x00
	// StatusNotAuthorized is returned when the caller lacks permission.
	// Ref: Core Spec §5.1.5.2.
	StatusNotAuthorized StatusCode = 0x01
	// StatusSPBusy indicates a conflicting session is already open.
	// Ref: Core Spec §5.1.5.3.
	StatusSPBusy StatusCode = 0x03
	// StatusSPFailed indicates the SP is in the Failed life-cycle state.
	// Ref: Core Spec §5.1.5.4.
	StatusSPFailed StatusCode = 0x04
	// StatusSPDisabled indicates the SP is in the Issued-Disabled state.
	// Ref: Core Spec §5.1.5.5.
	StatusSPDisabled StatusCode = 0x05
	// StatusSPFrozen indicates the SP is in the Issued-Frozen or
	// Issued-Disabled-Frozen state.
	// Ref: Core Spec §5.1.5.6.
	StatusSPFrozen StatusCode = 0x06
	// StatusNoSessionsAvailable indicates the session limit is reached.
	// Ref: Core Spec §5.1.5.7.
	StatusNoSessionsAvailable StatusCode = 0x07
	// StatusUniquenessConflict indicates a duplicate unique column value.
	// Ref: Core Spec §5.1.5.8.
	StatusUniquenessConflict StatusCode = 0x08
	// StatusInsufficientSpace indicates the TPer or SP is full.
	// Ref: Core Spec §5.1.5.9.
	StatusInsufficientSpace StatusCode = 0x09
	// StatusInsufficientRows indicates supporting metadata cannot be
	// created. Ref: Core Spec §5.1.5.10.
	StatusInsufficientRows StatusCode = 0x0A
	// StatusInvalidParameter indicates a bad method parameter.
	// Ref: Core Spec §5.1.5.11.
	StatusInvalidParameter StatusCode = 0x0C
	// StatusTPerMalfunction indicates an internal TPer error.
	// Ref: Core Spec §5.1.5.12.
	StatusTPerMalfunction StatusCode = 0x0F
	// StatusTransactionFailure indicates a transactional error.
	// Ref: Core Spec §5.1.5.13.
	StatusTransactionFailure StatusCode = 0x10
	// StatusResponseOverflow indicates the response exceeds the buffer.
	// Ref: Core Spec §5.1.5.14.
	StatusResponseOverflow StatusCode = 0x11
	// StatusAuthorityLockedOut indicates the authority is locked out.
	// Ref: Core Spec §5.1.5.15.
	StatusAuthorityLockedOut StatusCode = 0x12
	// StatusFail is the catch-all failure code.
	// Ref: Core Spec §5.1.5.16.
	StatusFail StatusCode = 0x3F
)

// String renders a StatusCode for diagnostics.
func (s StatusCode) String() string {
	switch s {
	case StatusSuccess:
		return "SUCCESS"
	case StatusNotAuthorized:
		return "NOT_AUTHORIZED"
	case StatusSPBusy:
		return "SP_BUSY"
	case StatusSPFailed:
		return "SP_FAILED"
	case StatusSPDisabled:
		return "SP_DISABLED"
	case StatusSPFrozen:
		return "SP_FROZEN"
	case StatusNoSessionsAvailable:
		return "NO_SESSIONS_AVAILABLE"
	case StatusUniquenessConflict:
		return "UNIQUENESS_CONFLICT"
	case StatusInsufficientSpace:
		return "INSUFFICIENT_SPACE"
	case StatusInsufficientRows:
		return "INSUFFICIENT_ROWS"
	case StatusInvalidParameter:
		return "INVALID_PARAMETER"
	case StatusTPerMalfunction:
		return "TPER_MALFUNCTION"
	case StatusTransactionFailure:
		return "TRANSACTION_FAILURE"
	case StatusResponseOverflow:
		return "RESPONSE_OVERFLOW"
	case StatusAuthorityLockedOut:
		return "AUTHORITY_LOCKED_OUT"
	case StatusFail:
		return "FAIL"
	default:
		return "UNKNOWN"
	}
}
