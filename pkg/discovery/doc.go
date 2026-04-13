// Package discovery assembles Level 0 Discovery responses: the
// discovery header followed by a sequence of feature descriptors
// (TPer, Locking, SSC-specific, …). SSC packages contribute their
// feature descriptors through the descriptor-builder helpers exported
// here.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §3.3.6
// "Level 0 Discovery" (Tables 38–43).
package discovery
