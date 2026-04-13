// Package simulator is the public entry point of the TCG Storage
// device simulator. A Simulator emulates the TPer side of the TCG
// Storage protocol stack behind an io.Reader / io.Writer pair where
// each Write is exactly one IF-SEND and each Read is exactly one
// IF-RECV.
//
// The transport envelope prepended to each Write/Read payload is:
//
//	+--------+---------+---------+--------------------+
//	| 1 byte | 2 bytes | 4 bytes |  TransferLength B  |
//	| ProtID |  ComID  |  TLen   |       Payload      |
//	+--------+---------+---------+--------------------+
//
// All multi-byte fields are big-endian. See CLAUDE.md and
// .claude/agents/transport-framing.md for the full framing contract.
package simulator
