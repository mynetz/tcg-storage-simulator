package tper

import (
	"fmt"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/schema"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/uid"
)

// comIDTPerReset is the ComID of the TPER_RESET command on security
// protocol 0x02.
const comIDTPerReset uint16 = 0x0004 // Ref: Pyrite SSC v2.01 §3.2.3, Table 11; §3.3.3, Table 12

// tperReset processes a TPER_RESET command.
//
// Parameters:
//   - data: the payload, which the TPer ignores.
//
// Returns nil once the TPer has reset, or an error wrapping
// ErrInvalidCommandParameter if the command is disabled or has a transfer
// length of 0, which Table 11 forbids.
//
// TPER_RESET is enabled while the ProgrammaticResetEnable column of the
// Admin SP's TPerInfo object is True, which it is not in the Original
// Factory State and which only SID can set. A disabled TPER_RESET is
// aborted with "Other Invalid Command Parameter". An enabled one aborts
// the open sessions of all ComIDs, without CloseSession, invalidates the
// command and response buffers of all ComIDs and resets their
// synchronous protocol stacks, which includes the host's communication
// properties. The TPer has no dynamic ComIDs, transactions or methods in
// progress to abort. The effects on the locking ranges and the shadow MBR
// follow with them in steps 2e and 2g.
//
// The caller holds t.mu.
//
// Ref: Pyrite SSC v2.01 §3.2.3, Table 11; §4.2.3.1, Tables 24 and 25.
func (t *TPer) tperReset(data []byte) error {
	info := t.adminSP().table(uid.Admin_TPerInfoTable).row(uid.Admin_TPerInfoObj)
	switch {
	case info.cells[schema.TPerInfoProgrammaticResetEnable] != boolean(true):
		return fmt.Errorf("%w: TPER_RESET is disabled", ErrInvalidCommandParameter)
	case len(data) == 0:
		return fmt.Errorf("%w: TPER_RESET without data", ErrInvalidCommandParameter)
	}
	t.sessions = nil
	for i := range t.comIDs {
		t.comIDs[i] = newComIDState()
	}
	return nil
}
