// Package tpertable is the TPer's in-memory state: Security
// Providers, Object and Byte tables, the ACE/ACL evaluator,
// column-type enforcement, and the life-cycle state machine. SSC
// packages populate initial state through a builder API; they do not
// manipulate the store's internals directly.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §3.2.5
// "Tables", §3.4 "SP Operation Descriptions", §4 "Life Cycle of SPs"
// and §5.1 "Globally Applicable SP Values".
package tpertable
