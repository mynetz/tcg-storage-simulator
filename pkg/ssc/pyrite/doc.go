// Package pyrite composes the generic Core Spec TPer into a Pyrite
// SSC 2.01 compliant device: preconfigured Admin SP and Locking SP,
// the Pyrite-specific Level 0 Discovery feature descriptors
// (feature code 0x0303 "Pyrite SSC V2.00" and feature code 0x0404
// "Supported Data Removal Mechanism"), the Pyrite-specific methods
// Activate / Revert / RevertSP, and the Manufactured SP life-cycle.
//
// Reference: TCG Storage Security Subsystem Class: Pyrite v2.01
// r1.00, chapters 3 through 5.
package pyrite
