package pyrite

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// registerPyriteMethods installs the Pyrite SSC-specific method
// handlers (Activate, Revert, RevertSP) into the registry.
//
// Reference: Pyrite SSC v2.01 §5.1.
func registerPyriteMethods(reg *method.Registry, tper *tpertable.TPer, msid []byte) {
	// Activate is invoked on the Locking SP's row in the Admin SP's
	// SP table. InvokingUID = RowSPLocking.
	// Ref: §5.1.1.
	reg.Register(RowSPLocking, MethodActivate, makeActivateHandler(tper))

	// Revert is invoked on an SP's row in the Admin SP's SP table.
	// Register for both Admin SP and Locking SP rows.
	// Ref: §5.1.2.
	revertH := makeRevertHandler(tper, msid)
	reg.Register(uid.RowSPAdmin, MethodRevert, revertH)
	reg.Register(RowSPLocking, MethodRevert, revertH)

	// RevertSP is invoked as ThisSP.RevertSP from within the Locking
	// SP's own session.
	// Ref: §5.1.3.
	reg.Register(uid.ThisSP, MethodRevertSP, makeRevertSPHandler(tper, msid))
}

// makeActivateHandler returns a handler for the Activate method.
//
// Activate transitions the Locking SP from Manufactured-Inactive to
// Manufactured. It is an SP Object Method invoked on the Locking SP's
// row in the Admin SP's SP table.
//
// Reference: Pyrite SSC v2.01 §5.1.1.
func makeActivateHandler(tper *tpertable.TPer) method.Handler {
	return func(_ *method.Context, _ []stream.Token) ([]stream.Token, method.StatusCode) {
		lockingSP := tper.SP(RowSPLocking)
		if lockingSP == nil {
			return nil, tpertable.StatusFail
		}

		// Activate is only valid when the Locking SP is in the
		// Manufactured-Inactive state.
		if lockingSP.Life != tpertable.LifeManufacturedInactive {
			return nil, tpertable.StatusInvalidParameter
		}

		lockingSP.Life = tpertable.LifeManufactured
		return nil, tpertable.StatusSuccess
	}
}

// makeRevertHandler returns a handler for the Revert method.
//
// Revert returns the target SP to Original Factory State (OFS):
//   - All object table rows are cleared and byte tables zeroed.
//   - The SP's tables are re-populated with factory defaults.
//   - C_PIN_SID is reset to the MSID value.
//   - For the Locking SP, life cycle returns to Manufactured-Inactive.
//
// The method is invoked from the Admin SP on the target SP's row in
// the SP table.
//
// Reference: Pyrite SSC v2.01 §5.1.2.
func makeRevertHandler(tper *tpertable.TPer, msid []byte) method.Handler {
	return func(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
		_ = args

		targetUID := ctx.InvokingUID

		// Determine which SP is being reverted.
		targetSP := tper.SP(targetUID)
		if targetSP == nil {
			return nil, tpertable.StatusInvalidParameter
		}

		// Reset all tables to empty state.
		tper.ResetSP(targetUID)

		// Re-populate factory defaults based on which SP was reverted.
		b := tpertable.NewBuilder(tper).SelectSP(targetUID)
		switch targetUID {
		case uid.RowSPAdmin:
			revertAdminSP(b, msid)
		case RowSPLocking:
			revertLockingSP(b, targetSP, msid)
		}

		return nil, tpertable.StatusSuccess
	}
}

// revertAdminSP restores Admin SP factory rows after a ResetSP call.
func revertAdminSP(b *tpertable.Builder, msid []byte) {
	// C_PIN: restore SID and MSID rows.
	b.InsertRow(uid.CPINTable, uid.RowCPINSID, tpertable.Row{
		0: uid.RowCPINSID.Bytes(),
		1: []byte("SID"),
		3: dup(msid),
	})
	b.InsertRow(uid.CPINTable, RowCPINMSID, tpertable.Row{
		0: RowCPINMSID.Bytes(),
		1: []byte("MSID"),
		3: dup(msid),
	})

	// Authority: restore SID row.
	b.InsertRow(uid.AuthorityTable, uid.AuthSID, tpertable.Row{
		0: uid.AuthSID.Bytes(),
		1: []byte("SID"),
		7: uid.RowCPINSID.Bytes(),
	})

	// SPInfo singleton.
	b.InsertRow(uid.SPInfoTable, uid.RowSPInfo, tpertable.Row{
		0: uid.RowSPInfo.Bytes(),
		1: []byte("Admin"),
	})

	// SPTemplates.
	b.InsertRow(uid.SPTemplatesTable, uid.SPTemplateBase, tpertable.Row{
		0: uid.SPTemplateBase.Bytes(),
		1: []byte("Base"),
	})
	b.InsertRow(uid.SPTemplatesTable, uid.SPTemplateAdmin, tpertable.Row{
		0: uid.SPTemplateAdmin.Bytes(),
		1: []byte("Admin"),
	})
	b.InsertRow(uid.SPTemplatesTable, uid.SPTemplateCrypto, tpertable.Row{
		0: uid.SPTemplateCrypto.Bytes(),
		1: []byte("Crypto"),
	})

	// SP table rows.
	b.InsertRow(uid.SPTable, uid.RowSPAdmin, tpertable.Row{
		0: uid.RowSPAdmin.Bytes(),
		1: []byte("Admin"),
	})
	b.InsertRow(uid.SPTable, RowSPLocking, tpertable.Row{
		0: RowSPLocking.Bytes(),
		1: []byte("Locking"),
	})
}

// revertLockingSP restores Locking SP factory rows after a ResetSP
// call and transitions its life cycle back to Manufactured-Inactive.
func revertLockingSP(b *tpertable.Builder, sp *tpertable.SP, msid []byte) {
	sp.Life = tpertable.LifeManufacturedInactive

	// C_PIN.
	b.InsertRow(uid.CPINTable, uid.RowCPINSID, tpertable.Row{
		0: uid.RowCPINSID.Bytes(),
		1: []byte("SID"),
		3: dup(msid),
	})

	// Authority.
	b.InsertRow(uid.AuthorityTable, uid.AuthSID, tpertable.Row{
		0: uid.AuthSID.Bytes(),
		1: []byte("SID"),
		7: uid.RowCPINSID.Bytes(),
	})

	// LockingInfo singleton.
	b.InsertRow(uid.LockingInfoTable, uid.RowLockingInfo, tpertable.Row{
		0: uid.RowLockingInfo.Bytes(),
		1: []byte("LockingInfo"),
	})

	// Locking global range.
	b.InsertRow(uid.LockingTable, uid.RowLockingGlobalRange, tpertable.Row{
		0:  uid.RowLockingGlobalRange.Bytes(),
		1:  []byte("GlobalRange"),
		7:  {0},
		8:  {0},
		9:  {0},
		10: {0},
	})
}

// makeRevertSPHandler returns a handler for the RevertSP method.
//
// RevertSP is a self-revert invoked from inside the Locking SP's own
// session (InvokingUID = ThisSP). On success the invoking session is
// closed by the session layer (the handler signals this via the
// KindEndOfSession token in its result).
//
// Reference: Pyrite SSC v2.01 §5.1.3.
func makeRevertSPHandler(tper *tpertable.TPer, msid []byte) method.Handler {
	return func(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
		_ = args

		if ctx.SP == nil {
			return nil, tpertable.StatusFail
		}

		spUID := ctx.SP.UID

		// ResetSP clears all tables.
		tper.ResetSP(spUID)

		// Re-populate factory defaults.
		b := tpertable.NewBuilder(tper).SelectSP(spUID)
		revertLockingSP(b, ctx.SP, msid)

		// Signal the session layer to close this session by returning
		// an EndOfSession token. The session layer interprets this as
		// an immediate session teardown after flushing the response.
		closeToken := stream.Token{Kind: stream.KindEndOfSession}
		return []stream.Token{closeToken}, tpertable.StatusSuccess
	}
}
