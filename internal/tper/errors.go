package tper

import "errors"

// Errors the core returns for commands it rejects at the interface level,
// and for profiles it cannot simulate. Errors carry details by wrapping
// one of these values; match them with errors.Is.
var (
	// ErrUnsupportedProtocol reports a command on a security protocol the
	// core does not implement.
	ErrUnsupportedProtocol = errors.New("tper: unsupported security protocol")
	// ErrUnsupportedComID reports a command on a ComID the core does not
	// serve. A TPer may report "Other Invalid Command Parameter" for such
	// commands (Core Spec §3.3.3.2, §3.3.3.3).
	ErrUnsupportedComID = errors.New("tper: unsupported ComID")
	// ErrInvalidProfile reports a profile that violates the SSC it
	// describes.
	ErrInvalidProfile = errors.New("tper: invalid profile")
)
