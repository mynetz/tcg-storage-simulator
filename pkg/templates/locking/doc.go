// Package locking implements the Locking Template: LockingInfo,
// Locking, MBRControl and MBR tables, and the locking-state
// transitions. Pyrite uses only the global locking range; multi-range
// locking is added for Opal 2.30.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §5.7
// "Locking Template".
package locking
