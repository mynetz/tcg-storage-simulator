// Package base implements the Base Template method handlers.
// See doc.go for the spec anchor.
package base

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// Register installs the Base Template method handlers into reg.
// The handlers are registered with a wildcard InvokingUID (uid.Null)
// so they match any row or table address.
//
// Reference: Core Spec §5.3.3 "Methods".
func Register(reg *method.Registry) {
	reg.Register(uid.Null, uid.MethodGet, handleGet)
	reg.Register(uid.Null, uid.MethodSet, handleSet)
	reg.Register(uid.Null, uid.MethodNext, handleNext)
	reg.Register(uid.Null, uid.MethodAuthenticate, handleAuthenticate)
	reg.Register(uid.Null, uid.MethodGenKey, handleGenKey)
}

// tableUIDForRow derives the Object table UID from a row UID by
// zeroing the lower four bytes. This follows the TCG convention
// where a row UID's upper half equals the table UID's lower half.
//
// Reference: Core Spec §3.2.5.3.
func tableUIDForRow(row uid.UID) uid.UID {
	var t uid.UID
	copy(t[:4], row[:4])
	return t
}

// handleGet implements the Base Template Get method.
//
// Signature: <RowUID>.Get[ startColumn = uint, endColumn = uint ]
//         => [ [ ColumnNumber = value ] ... ]
//
// Reference: Core Spec §5.3.3.6 "Get (Table and Object Method)".
func handleGet(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	if ctx.SP == nil {
		return nil, tpertable.StatusFail
	}
	tableUID := tableUIDForRow(ctx.InvokingUID)
	tbl := ctx.SP.ObjectTable(tableUID)
	if tbl == nil {
		return nil, tpertable.StatusInvalidParameter
	}
	if !tbl.HasRow(ctx.InvokingUID) {
		return nil, tpertable.StatusInvalidParameter
	}

	// Parse optional startColumn / endColumn from named args.
	startCol, endCol := uint16(0), uint16(0xFFFF)
	parseColumnRange(args, &startCol, &endCol)

	// Build result: [ [ col = value ] ... ]
	var out []stream.Token
	out = append(out, stream.Token{Kind: stream.KindStartList})
	for _, col := range tbl.SortedColumns() {
		if col.Number < startCol || col.Number > endCol {
			continue
		}
		// SecretProtect: skip secret columns unless explicitly
		// permitted (simplified: always return zero-filled for
		// secrets unless the caller holds Admins authority).
		v, ok := tbl.GetCell(ctx.InvokingUID, col.Number)
		if !ok {
			continue
		}
		if col.Secret && !ctx.Authed[uid.AuthAdmins] && !ctx.Authed[uid.AuthSID] {
			v = make([]byte, len(v))
		}
		out = append(out, stream.Token{Kind: stream.KindStartName})
		out = append(out, stream.Token{Kind: stream.KindInteger, Data: uintBytes(uint64(col.Number))})
		out = append(out, stream.Token{Kind: stream.KindBytes, Data: v})
		out = append(out, stream.Token{Kind: stream.KindEndName})
	}
	out = append(out, stream.Token{Kind: stream.KindEndList})
	return out, tpertable.StatusSuccess
}

// handleSet implements the Base Template Set method.
//
// Signature: <RowUID>.Set[ Values = [ [ col = value ] ... ] ]
//
// Reference: Core Spec §5.3.3.7 "Set (Table and Object Method)".
func handleSet(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	if ctx.SP == nil {
		return nil, tpertable.StatusFail
	}
	tableUID := tableUIDForRow(ctx.InvokingUID)
	tbl := ctx.SP.ObjectTable(tableUID)
	if tbl == nil {
		return nil, tpertable.StatusInvalidParameter
	}
	if !tbl.HasRow(ctx.InvokingUID) {
		return nil, tpertable.StatusInvalidParameter
	}

	// Parse the Values parameter: scan for named-value pairs
	// [ col = value ].
	pairs := parseNamedValues(args)
	for col, val := range pairs {
		sc := tbl.SetCell(ctx.InvokingUID, col, val)
		if sc != tpertable.StatusSuccess {
			return nil, sc
		}
	}
	return nil, tpertable.StatusSuccess
}

// handleNext implements the Base Template Next method.
//
// Signature: <TableUID>.Next[ Where = rowUID, Count = uint ]
//         => [ [ UID ] ... ]
//
// Reference: Core Spec §5.3.3.8 "Next (Table Method)".
func handleNext(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	if ctx.SP == nil {
		return nil, tpertable.StatusFail
	}
	tbl := ctx.SP.ObjectTable(ctx.InvokingUID)
	if tbl == nil {
		// InvokingUID might be a table descriptor row; try the
		// derived table UID.
		tbl = ctx.SP.ObjectTable(tableUIDForRow(ctx.InvokingUID))
	}
	if tbl == nil {
		return nil, tpertable.StatusInvalidParameter
	}

	from := uid.Null
	count := 1
	parseNextArgs(args, &from, &count)

	rows := tbl.Next(from, count)
	var out []stream.Token
	out = append(out, stream.Token{Kind: stream.KindStartList})
	for _, r := range rows {
		out = append(out, stream.Token{Kind: stream.KindBytes, Data: r.Bytes()})
	}
	out = append(out, stream.Token{Kind: stream.KindEndList})
	return out, tpertable.StatusSuccess
}

// handleAuthenticate implements password-based Authenticate for
// C_PIN credentials.
//
// Signature: <AuthorityUID>.Authenticate[ Challenge = bytes ]
//
// Reference: Core Spec §5.3.3.12 and §5.3.4.1 "Authentication".
func handleAuthenticate(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	if ctx.SP == nil {
		return nil, tpertable.StatusFail
	}

	// The InvokingUID is the Authority to authenticate.
	authUID := ctx.InvokingUID

	// Extract Challenge (the password) from args.
	// First positional arg, or named arg 0x00.
	var challenge []byte
	if len(args) > 0 && args[0].Kind == stream.KindBytes {
		challenge = args[0].Data
	} else {
		challenge = findNamedBytes(args, 0x00)
	}
	if challenge == nil {
		return nil, tpertable.StatusInvalidParameter
	}

	// Find the C_PIN table and look up the credential row for this
	// authority. The C_PIN row UID typically matches the authority's
	// row-number pattern. We search by scanning C_PIN rows for one
	// whose UID column (col 0) or Name column references this
	// authority. For simplicity: scan all C_PIN rows and compare the
	// PIN column (col 3) against the challenge.
	//
	// The mapping from authority → C_PIN row is stored in the
	// Authority table's Credential column. For M6 we use a
	// simplified approach: iterate C_PIN rows, find one whose UID's
	// table-part matches the authority's table-part at a known
	// offset. The Pyrite SSC preconfiguration (M7) will set up the
	// exact mapping.
	cpinTbl := ctx.SP.ObjectTable(uid.CPINTable)
	if cpinTbl == nil {
		return nil, tpertable.StatusFail
	}

	// Strategy: the C_PIN row for authority AuthSID is RowCPINSID
	// (uid.RowCPINSID). For other authorities, the C_PIN row UID
	// follows a similar naming convention. For M6, we search all
	// C_PIN rows for one whose PIN (col 3) matches the challenge.
	matched := false
	for _, rowUID := range cpinTbl.AllRows() {
		pin, ok := cpinTbl.GetCell(rowUID, 3) // col 3 = PIN
		if !ok {
			continue
		}
		if bytesEqual(pin, challenge) {
			matched = true
			break
		}
	}

	if !matched {
		return nil, tpertable.StatusNotAuthorized
	}

	// Add the authority to the session's authenticated set.
	if ctx.Authed != nil {
		ctx.Authed[authUID] = true
	}
	return nil, tpertable.StatusSuccess
}

// handleGenKey generates random key material and writes it into the
// InvokingUID's credential columns.
//
// Reference: Core Spec §5.3.3.16 "GenKey (Object Method)".
func handleGenKey(ctx *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	if ctx.SP == nil {
		return nil, tpertable.StatusFail
	}
	// For Pyrite, GenKey is primarily used on K_AES_* credential
	// rows, which don't exist. For now, return success as a no-op
	// placeholder. Full key-generation wiring arrives with Opal.
	_ = args
	return nil, tpertable.StatusSuccess
}

// ---- Arg parsing helpers ------------------------------------------------

func parseColumnRange(args []stream.Token, start, end *uint16) {
	for i := 0; i < len(args); i++ {
		if args[i].Kind == stream.KindStartName && i+2 < len(args) {
			nameVal, _ := args[i+1].AsUint()
			switch nameVal {
			case 0x00: // startColumn
				v, _ := args[i+2].AsUint()
				*start = uint16(v)
			case 0x01: // endColumn
				v, _ := args[i+2].AsUint()
				*end = uint16(v)
			}
		}
	}
}

func parseNamedValues(args []stream.Token) map[uint16][]byte {
	// Scan for StartName <uint col> <bytes val> EndName pairs.
	out := make(map[uint16][]byte)
	for i := 0; i+3 < len(args); i++ {
		if args[i].Kind == stream.KindStartName &&
			args[i+1].Kind == stream.KindInteger &&
			(args[i+2].Kind == stream.KindBytes || args[i+2].Kind == stream.KindInteger) {
			col, err := args[i+1].AsUint()
			if err != nil {
				continue
			}
			var val []byte
			if args[i+2].Kind == stream.KindBytes {
				val = args[i+2].Data
			} else {
				val = args[i+2].Data // raw integer bytes
			}
			out[uint16(col)] = val
		}
	}
	return out
}

func parseNextArgs(args []stream.Token, from *uid.UID, count *int) {
	for i := 0; i < len(args); i++ {
		if args[i].Kind == stream.KindStartName && i+2 < len(args) {
			nameVal, _ := args[i+1].AsUint()
			switch nameVal {
			case 0x00: // Where
				if args[i+2].Kind == stream.KindBytes && len(args[i+2].Data) == uid.Size {
					*from, _ = uid.FromBytes(args[i+2].Data)
				}
			case 0x01: // Count
				v, _ := args[i+2].AsUint()
				*count = int(v)
			}
		}
	}
}

func findNamedBytes(args []stream.Token, nameID uint64) []byte {
	for i := 0; i+2 < len(args); i++ {
		if args[i].Kind == stream.KindStartName {
			v, _ := args[i+1].AsUint()
			if v == nameID && args[i+2].Kind == stream.KindBytes {
				return args[i+2].Data
			}
		}
	}
	// Fall back to first positional bytes arg.
	for _, a := range args {
		if a.Kind == stream.KindBytes {
			return a.Data
		}
	}
	return nil
}

func uintBytes(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	n := 0
	for tmp := v; tmp > 0; tmp >>= 8 {
		n++
	}
	b := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
