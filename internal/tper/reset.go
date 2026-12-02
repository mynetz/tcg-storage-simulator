package tper

import "fmt"

// comIDTPerReset is the ComID of the TPER_RESET command on security
// protocol 0x02.
const comIDTPerReset uint16 = 0x0004 // Ref: Pyrite SSC v2.01 §3.2.3, Table 11; §3.3.3, Table 12

// tperReset processes a TPER_RESET command.
//
// Returns an error wrapping ErrInvalidCommandParameter, because the
// command is disabled.
//
// TPER_RESET is enabled by the ProgrammaticResetEnable column of the Admin
// SP's TPerInfo table, which is preconfigured FALSE and which only SID can
// set. The core has no Admin SP yet, so the command stays disabled, and a
// disabled TPER_RESET is aborted with "Other Invalid Command Parameter".
//
// The caller holds t.mu.
//
// Ref: Pyrite SSC v2.01 §3.2.3, Table 11; §4.2.3.1, Tables 24 and 25.
func (t *TPer) tperReset() error {
	return fmt.Errorf("%w: TPER_RESET is disabled", ErrInvalidCommandParameter)
}
