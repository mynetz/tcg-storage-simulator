package tper

import "errors"

// Errors the core returns for commands it rejects at the interface level,
// and for profiles it cannot simulate. Errors carry details by wrapping
// one of these values; match them with errors.Is.
//
// The interface errors stand for the TPer Error IDs of SIIS v1.20, which
// each front end reports as SIIS defines for its interface (Tables 14,
// 18, 19, 25, 33, 37 and 44): ErrUnsupportedProtocol for "Invalid
// Security Protocol ID parameter", ErrInvalidTransferLength for "Invalid
// Transfer Length parameter on IF-SEND", ErrUnsupportedComID and
// ErrInvalidCommandParameter for "Other Invalid Command Parameter", and
// ErrSyncProtocolViolation for "Synchronous Protocol Violation".
var (
	// ErrUnsupportedProtocol reports a command on a security protocol the
	// core does not implement.
	ErrUnsupportedProtocol = errors.New("tper: unsupported security protocol")
	// ErrUnsupportedComID reports a command on a ComID the core does not
	// serve. A TPer may report "Other Invalid Command Parameter" for such
	// commands (Core Spec §3.3.3.2, §3.3.3.3; Pyrite SSC §3.3.3).
	ErrUnsupportedComID = errors.New("tper: unsupported ComID")
	// ErrInvalidTransferLength reports an IF-SEND whose transfer length
	// the command does not allow, which a TPer reports as "Invalid
	// Transfer Length parameter on IF-SEND" (Core Spec §3.3.4.7.5,
	// §3.3.10.7 c).
	ErrInvalidTransferLength = errors.New("tper: invalid transfer length")
	// ErrInvalidCommandParameter reports a command on a ComID the core
	// serves that it rejects anyway, with "Other Invalid Command
	// Parameter", such as a disabled TPER_RESET (Pyrite SSC §3.2.3).
	ErrInvalidCommandParameter = errors.New("tper: invalid command parameter")
	// ErrSyncProtocolViolation reports an IF-SEND on security protocol
	// 0x01 to a ComID whose response the host has not retrieved yet,
	// which a TPer reports as "Synchronous Protocol Violation" (Core Spec
	// §3.3.10.2.1, §3.3.10.5).
	ErrSyncProtocolViolation = errors.New("tper: synchronous protocol violation")
	// ErrInvalidProfile reports a profile that violates the SSC it
	// describes.
	ErrInvalidProfile = errors.New("tper: invalid profile")
)
