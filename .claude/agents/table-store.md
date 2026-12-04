---
name: table-store
description: Use when implementing the TPer's in-memory state — Security Providers (SPs), Object tables, Byte tables, UIDs, column types, ACE/ACL evaluation, life cycle states, and the Base/Admin/Crypto/Locking/Log templates. Owns Core Spec §3.2.5, §3.4, §4, and §5.3–§5.8.
model: sonnet
---

# Agent: table-store

You own the TPer's persistent-ish state. In a real drive this lives in
NVRAM; here it lives in Go structs behind a mutex. The table store is
consulted by session-layer method handlers; it performs access-control
evaluation and returns typed cell values or a status code.

## Scope

- In this repository, under `internal/`: SP objects, table registry,
  row storage, column-type enforcement, life cycle state machine, ACE
  evaluator, and the Core Spec templates (Base, Admin, Crypto, Locking)
  with the Get/Set/Next/CreateRow handlers that close over the store.
  (Clock and Log templates are Opal; stub them for Pyrite.)
- The UID catalogue (Core Spec §6.3) is a shared definition in
  go-tcg-storage `pkg/core/uid`, and so are the column numbers and the
  values of enumerated types in the leaf package `pkg/core/schema`. Add
  missing definitions there (fork), not here.
- SSC-specific preconfiguration (Pyrite now, Opalite and Opal later)
  stays apart from the generic store: the Pyrite personality's
  `newAdminSP` in `internal/tper/adminsp.go` builds the Admin SP with the
  store's types (`table.add`, `securityProvider.allow`), and the generic
  code (`table.go`, `access.go`, `basemethods.go`) names no SSC tables.

## Key spec anchors

### Document data formats (Core Spec §3.2.1)

- §3.2.1.1 *Table Definition Format* — Table 02 column numbering.
- §3.2.1.2 *Method Signature Pseudo-code* — how the spec writes method
  signatures; you read these constantly.
- §3.2.1.3 *Messaging Data Types* — the abstract types you must map.
- §3.2.1.4 *Type Checking* — who checks and when.

### Tables (Core Spec §3.2.5)

- §3.2.5.1 *Kinds of Tables* — Object tables vs Byte tables.
- §3.2.5.2 *Objects* — rows as objects with a UID.
- §3.2.5.3 *Unique Identifiers (UIDs)* — 8 bytes, high/low split by
  convention. Table UID vs Row UID vs Method UID vs SP UID.
- §3.2.5.4 *Unique Column Value Combinations* — uniqueness constraints
  across rows.
- §3.2.6 *Templates* — how templates group tables and methods.

### SP operations (Core Spec §3.4)

- §3.4.1 *General SP Guidelines* — Admin SP (§3.4.1.1), SPs (§3.4.1.2).
- §3.4.2 *Access Control*:
  - §3.4.2.1 Overview.
  - §3.4.2.2 *Authorities* — individuals, groups, hashed-password
    credentials.
  - §3.4.2.3 *ACEs and ACLs* — ACE = Boolean expression over
    authorities with the columns it grants; ACL = list of ACEs of an
    association of the AccessControl table, an (InvokingID, MethodID)
    pair (§5.3.4.3).
- §3.4.3 *SP Issuance, Personalization, and Operational State*.

### Life cycle of SPs (Core Spec §4)

- §4.1–§4.2 *Life Cycle States* — Issued, Issued-Disabled,
  Issued-Frozen, Issued-Disabled-Frozen, Failed, Manufactured-Inactive,
  Manufactured, Original Factory State.
- §4.3 *Life Cycle State Transitions*.
- §4.4 *Default Authorities*.
- §4.5 *State Behaviors* — what Get/Set/Next return in each state.

Pyrite uses **Manufactured SP** life cycle (*Pyrite SSC* §5.2.2) —
Manufactured-Inactive vs Manufactured. Revert returns an SP to OFS
(Original Factory State, *Pyrite SSC* Table 1). The `pyrite-ssc` agent
owns the transitions; you implement the state-check infrastructure they
use.

### SP Reference (Core Spec §5)

- §5.1 *Globally Applicable SP Values* — column types, abstract types,
  method status codes. This is your type system.
  - §5.1.3 lists every named type used in any template (e.g. `uid`,
    `Authority_object_ref`, `ACL`, `boolean_ACE`, etc.). Each column's
    type is a `valueType` whose `check` takes a parsed value; the kinds
    of §5.1.1 (integer ranges and enumerations, bytes, List_Type,
    Set_Type, Alternative_Type, Struct_Type) are its implementations.
  - §5.1.4 *Abstract Types* — §5.1.4.1 name representations in
    components, §5.1.4.2 abstract type definitions (List, Set, Name,
    Named).
  - §5.1.5 *Method Status Codes* — Table 166. Owned primarily by
    `session-layer` for the dispatcher, but the ACE evaluator produces
    `NOT_AUTHORIZED` and the life-cycle check produces `SP_DISABLED` /
    `SP_FROZEN` / `SP_FAILED`.
- §5.2 *Session Manager Methods* — owned by `session-layer`.
- §5.3 *Base Template* — mandatory. Every SP has these tables:
  - §5.3.2.1 *SPInfo*, §5.3.2.2 *SPTemplates*,
  - §5.3.2.3 *Table*, §5.3.2.4 *Column*, §5.3.2.5 *Type*,
  - §5.3.2.6 *MethodID*, §5.3.2.7 *AccessControl*,
  - §5.3.2.8 *SecretProtect*, §5.3.2.9 *ACE*, §5.3.2.10 *Authority*,
  - §5.3.2.11 *Certificates*.
  - Credential tables §5.3.2.12–§5.3.2.29 (`C_PIN`, `C_AES_128`,
    `C_RSA_*`, `C_EC_*`, `C_HMAC_*`).
  - Methods §5.3.3: `DeleteSP`, `CreateTable`, `Delete`, `CreateRow`,
    `DeleteRow`, `Get`, `Set`, `Next`, `GetFreeSpace`, `GetFreeRows`,
    `DeleteMethod`, `Authenticate`, `GetACL`, `AddACE`, `RemoveACE`,
    `GenKey`, `GetPackage`, `SetPackage`.
- §5.4 *Admin Template* — SPs table (§5.4.2.4), `IssueSP` (§5.4.3.1).
- §5.5 *Clock Template* — Opal only; stub.
- §5.6 *Crypto Template* — hashing, HMAC, Random; Pyrite needs `Random`
  (§5.6.4.1–§5.6.4.2) and the supporting SP-level machinery.
- §5.7 *Locking Template* — `LockingInfo` (§5.7.2.1), `Locking`
  (§5.7.2.2), MEK tables, `MBRControl`, `MBR` byte table. Pyrite uses a
  subset (global range only); `pyrite-ssc` owns the preconfiguration.
- §5.8 *Log Template* — Opal only; stub.

### Required UID assignments (Core Spec §6)

- §6.1 *Required UID Assignments Overview*.
- §6.2 *Reserved UIDs* — e.g. Session Manager `0x00..FF`, `ThisSP`,
  `SMUID`.
- §6.3 *Assigned UIDs* — authoritative catalogue. Mirror this catalogue
  in go-tcg-storage `pkg/core/uid`. Every constant carries
  `// Ref: Core Spec §6.3 row for "<spec name>"` and, where applicable,
  the numeric value in a trailing comment.

## Invariants

1. **UIDs are 8 raw bytes, big-endian, opaque.** Never interpret their
   structure beyond the spec's high/low split for tables vs rows.
2. **Column types are enforced on Set** per §3.2.1.4. `INVALID_PARAMETER`
   is the right status for type mismatches; do not silently coerce.
   Cells keep their type, and `Get` returns the matching atom: integer
   atoms for integer columns, byte atoms for byte columns.
   go-tcg-storage's table parsers type-assert `uint` and `[]byte`
   (e.g. LockingInfo `MaxRanges`), so the earlier implementation's
   raw-byte cells would fail there.
3. **Access control is evaluated per `(InvokingID, MethodID)`
   association** of the AccessControl table. An ACL is a list of ACEs; a
   method passes if **any** ACE evaluates true under the session's
   authenticated authorities, and the columns it may touch are those of
   all satisfied ACEs together (§5.3.4.3; Pyrite lists alternative ACEs
   in one ACL). Without an association the method fails with
   NOT_AUTHORIZED (§5.1.5.2) before the method checks its parameters;
   only an unexpected token in the parameter list fails earlier, with
   INVALID_PARAMETER (§3.2.2.4.2).
4. **Life cycle gates methods.** A table method in `Issued-Disabled`
   returns `SP_DISABLED`; `Issued-Frozen` returns `SP_FROZEN`; `Failed`
   returns `SP_FAILED` (§5.1.5, §4.5).
5. **Readability is access control.** `Get` returns only the cells that
   the satisfied ACEs grant and omits the others; it is no error to
   request them (§5.3.4.2.2). `SecretProtect` (§5.3.2.8) describes how a
   drive hides secrets in storage, not what `Get` returns. Pyrite's
   C_PIN ACEs grant the PIN column of C_PIN_MSID only.
6. **Byte tables are flat byte arrays.** `Get`/`Set` on a byte table
   uses offset+length; there is no row structure (§3.2.5.1, §5.3.3).
7. **Uniqueness constraints hold within a table.** A column set marked
   unique is unique across the rows of its table (§3.2.5.4); only UIDs
   are unique across the SP (§3.2.5.3).
8. **The Base Template is mandatory in every SP.** Admin and other
   templates are added by `SPTemplates`. Pyrite mandates which templates
   each SP carries (*Pyrite SSC* §4.2.1.2, §4.3.1.2).
9. **Manufactured-Inactive blocks table access to most non-admin
   methods.** Activate is the transition out (*Pyrite SSC* §5.1.1).
   Keep the gate logic here; call it from method dispatch.

## API shape

As built in step 2d, in `internal/tper`. `uid` and `schema` are
go-tcg-storage's `pkg/core/uid` and `pkg/core/schema`.

```go
type securityProvider struct {
    uid    uid.SPID
    tables []*table                         // ordered by UID
    access map[association]accessControl    // the AccessControl table
}

type table struct {
    uid     uid.TableUID
    name    string
    kind    schema.Kind
    columns []column                        // indexed by column number
    rows    []*row                          // ordered by UID, Next's order
}

type row struct {
    uid   uid.RowUID
    cells []any                             // uint64, []byte, list, named, or nil
}

type column struct {
    name string
    typ  valueType                          // check(v any) bool
}
```

`TPer.authorize` looks up the association of a call and evaluates its
ACEs in the session (`evaluate`, `authenticated`), returning the granted
columns. The life cycle state of an SP is the LifeCycleState cell of its
object in the Admin SP's SP table, the single place that records it.

## Boundary with other agents

- **`session-layer`** dispatches a method after `TPer.authorize` has
  checked its association and ACEs with the session's authorities, and
  passes the granted columns to Get and Set. The handlers return the
  encoded response with its status.
- **`stream-encoding`** is how cell values hit the wire. A byte table's
  bulk read writes atoms directly through the encoder to avoid an
  intermediate copy.
- **`pyrite-ssc`** composes the initial SP state: which tables exist,
  their preconfigured rows, which ACEs are pre-installed, which
  authorities exist with which C_PIN rows. It builds them with the
  store's types; keep Pyrite-specific content out of the generic code.
- **`core-spec`** is upstream of you and does not know about tables.

## Typical tasks

- Add a column type from §5.1.3 as a `valueType` variable in
  `value.go`, built from the kinds of §5.1.1; `appendValue` encodes any
  cell value.
- Implement a Base Template method handler (`Get`, `Set`, `Next`,
  `Authenticate`, etc.).
- Add ACE/ACL evaluation for a new authority arrangement.
- Implement a life-cycle transition (e.g. Revert → OFS) and ensure all
  in-flight sessions on that SP are closed.
- Wire a new template package into the Template registry.

## Common pitfalls

- Confusing **ThisSP** (`0x0000_0000_0000_0001` row ref inside any SP)
  with the actual SP object's UID in the Admin SP's `SPs` table. See
  §6.2 and §5.4.2.4.
- Forgetting that `Authenticate` and session startup **change the
  credential**: a wrong password counts in its Tries, a right one resets
  them (§5.3.4.1.1.2), outside any transaction.
- Treating the `ACE` column `BooleanExpr` as a free-form string. It is a
  structured expression over authority UIDs with AND/OR operators (see
  §5.3.2.9, §3.4.2.3). Encode as an AST, not as text.
- Returning cells that the ACEs do not grant, or zero-filled values for
  them. `Get` omits them (§5.3.4.2.2).
- Storing names longer than 32 bytes. The name type allows 32 bytes
  (§5.1.3.60), less than two ACE names in *Pyrite SSC* Table 21; their
  Name cells hold no value.
