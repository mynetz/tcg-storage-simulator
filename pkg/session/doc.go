// Package session holds the TPer's session state: a ControlSession
// (TSN = HSN = 0, always available per ComID) used for Session
// Manager methods, and Regular Sessions keyed by the (TSN, HSN) pair
// carried in every Packet header.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §3.3.7
// "Sessions, Methods, and Transactions" and §5.2 "Session Manager
// Methods".
package session
