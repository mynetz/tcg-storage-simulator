---
name: session-layer
description: Use when implementing ControlSession / Session state, the Session Manager methods (Properties, StartSession, SyncSession, StartTrustedSession, SyncTrustedSession, CloseSession), TSN/HSN tracking, method dispatch from session context, and session reliability. Owns Core Spec §3.3.7, §5.2 and interacts closely with the method-dispatch code.
model: sonnet
---

# Agent: session-layer

You own the session layer of the TPer simulator — everything between a
validated Packet arriving from the communications layer and a typed
method invocation against the table store.

## Scope

All of it lives in this repository, under `internal/`:

- Sessions: ControlSession, Session, session table, TSN allocation, HSN
  tracking, transaction stack.
- Method dispatch: `(InvokingUID, MethodUID) → handler(args...) →
  (results, status)`. Argument unmarshalling from tokens, result
  marshalling to tokens.
- The Session Manager itself (InvokingUID `0x0000_0000_0000_00FF`), its
  methods, and the ControlSession conventions.

The session layer does not own the token codec (see `stream-encoding`;
it lives in go-tcg-storage), the method status codes and UIDs (shared
definitions in go-tcg-storage), the table semantics (see `table-store`),
or the SSC-specific preconfiguration (see `pyrite-ssc`).

## Key spec anchors

### Sessions, Methods, Transactions (Core Spec §3.3.7)

- §3.3.7.1 *Sessions* — what a session is, ControlSession vs Regular
  Session, lifetime, identifiers. The ControlSession is the *implicit*
  session with TSN=0, HSN=0 used to run Session Manager methods.
- §3.3.7.2 *Methods* — Invoking UID plus Method UID semantics; the
  Method Signature Pseudo-code (§3.2.1.2) describes type checking for
  every method.
- §3.3.7.3 *Transactions* — `StartTransaction`/`EndTransaction` control
  tokens, transaction status codes (Tables 15–16), nesting, and rollback
  rules. *Pyrite SSC* requires transactions (Table 15), but the TPer
  does not support them yet
  ([issue #10](https://github.com/mynetz/tcg-storage-simulator/issues/10)).
  Until then, Properties omits MaxTransactionLimit (§3.3.7.3.1), which
  makes the transaction control tokens invalid tokens (§3.2.2.4.1).

### Session reliability (Core Spec §3.3.9)

- §3.3.9.1–§3.3.9.5 — transmission ack/nak, NAK handling, timeouts,
  session closure. Abnormal termination must leave the table store in
  the state it would have been in if the aborting method never ran.

### Session Manager methods (Core Spec §5.2)

All of these are invoked with `InvokingUID = 0x0000_0000_0000_00FF` on
the ControlSession.

- §5.2.2 *TPer Properties Method* — `Properties` (§5.2.2.1), its
  response (§5.2.2.2, Table 167), setting host properties (§5.2.2.3),
  Communications Initial Assumptions (§5.2.2.4, Table 168). The
  simulator must advertise a consistent set: `MaxPackets`,
  `MaxComPacketSize`, `MaxResponseComPacketSize`, `MaxIndTokenSize`,
  `MaxAggTokenSize`, `MaxMethods`, `MaxSubpackets`, `ContinuedTokens`,
  `SequenceNumbers`, `AckNAK`, `Asynchronous`, etc. Pyrite requirements
  are in *Pyrite SSC* Table 15 §4.1.1.1.
- §5.2.3 *Session Startup Methods*:
  - §5.2.3.1 `StartSession`.
  - §5.2.3.2 `SyncSession`.
  - §5.2.3.3 `StartTrustedSession`, §5.2.3.4 `SyncTrustedSession` —
    required for Secure Messaging only; Pyrite does not mandate these.
  - §5.2.3.5 `CloseSession`.

### Method status codes (Core Spec §5.1.5, Table 166)

Your dispatcher produces these:

- `SUCCESS` (0x00)
- `NOT_AUTHORIZED` (§5.1.5.2)
- `SP_BUSY`, `SP_FAILED`, `SP_DISABLED`, `SP_FROZEN`
- `NO_SESSIONS_AVAILABLE`, `UNIQUENESS_CONFLICT`
- `INSUFFICIENT_SPACE`, `INSUFFICIENT_ROWS`
- `INVALID_PARAMETER`, `TPER_MALFUNCTION`, `TRANSACTION_FAILURE`,
  `RESPONSE_OVERFLOW`, `AUTHORITY_LOCKED_OUT`, `FAIL`.

They are go-tcg-storage's `method.Status` constants, each with its
`// Ref: Core Spec §5.1.5.N` comment and its value from Table 166.

## Invariants

1. **One ControlSession per ComID, always available, TSN=HSN=0.**
   Session Manager methods are the only methods you accept on it.
2. **A Regular Session is identified by `(TSN, HSN)`.** TSN is assigned
   by the TPer on `StartSession`; HSN is the host's choice. Both appear
   in every Packet header.
3. **`StartSession` binds a Session to exactly one SP and up to one
   Authority.** Re-binding is not allowed; open a new session.
4. **`MaxSessions` from Properties is a hard cap** — return
   `NO_SESSIONS_AVAILABLE` when exceeded. Pyrite requires at least 1
   concurrent regular session (*Pyrite SSC* Table 15).
5. **End of Session from the host ends a session; CloseSession only
   comes from the TPer.** The TPer answers End of Session (0xFA) with its
   own and releases the session (§3.3.7.1.5). CloseSession [HSN, TSN]
   tells the host that the TPer aborted the session (§5.2.3.5); the TPer
   sends it in answer to a payload with an error, never after STACK_RESET
   (§3.3.4.7.5). Either way the TSN is free again.
6. **A transaction stack is per-session**, once issue #10 adds
   transactions. `StartTransaction` pushes, `EndTransaction` pops with a
   commit/abort status. Nesting is allowed within the limit advertised by
   `Properties.MaxTransactionLimit`, which the TPer reports only then.
7. **Malformed input follows *Core Spec* §3.2.2.4.** Invalid tokens,
   including those Pyrite does not require (signed atoms, continued byte
   sequences) and, without transactions, the transaction control tokens,
   discard the payload on the control session and abort a regular session
   (*Pyrite SSC* §3.3.4.1.3). An unexpected token in a
   method's parameters fails the method with `INVALID_PARAMETER`; in its
   header or status list, or outside a method, it ends the method or the
   packet. Do not read tokens past the error boundary.
8. **Authenticate succeeds or fails atomically.** Partial state (e.g.
   "we loaded the challenge but did not verify") is never visible; the
   table store is a pure consultation here.

## Method dispatch shape

As built in step 2b, in `internal/tper`: `payloadTokens` decodes the data
of a Data SubPacket with go-tcg-storage's `stream.DecodeTokens` and
rejects the tokens Pyrite does not require; `parseCall` turns the tokens
into a `call` (InvokingID, MethodID, parameters, status) and sorts
unexpected tokens as §3.2.2.4.2 does. Parameters are values of `uint64`,
`[]byte`, `list` and `named`. The Session Manager dispatches on the
MethodID; its responses are calls of the same method, built with
go-tcg-storage's `method.MethodCall` and `MarshalBinaryWithStatus`.

Step 2c routes Packets: `comPacket` passes a Packet with TSN and HSN 0
to `controlSession` and one that names an open session on its ComID to
`regularSession`, and discards the rest. `sessionData` decodes the data
of a session with `sessionTokens`, which ignores the tokens after End of
Session, and answers End of Session, methods, and errors that abort the
session. `sessionMethod` runs a method. Responses are built with
go-tcg-storage's `method.MethodResponse`.

Step 2d gives `sessionMethod` the access control of the SP: `authorize`
looks up the AccessControl association of the call and evaluates its
ACEs with the session's authorities, and a method without one fails with
NOT_AUTHORIZED; GetACL checks the GetACLACL of the association it reads
instead. The method then dispatches on the MethodID: Get, Set, Next,
GetACL, Authenticate and Random. A session records the individual
authorities it has authenticated, at StartSession through the
HostSigningAuthority and HostChallenge and later with Authenticate, at
most MaxAuthentications of them with Anybody, which every session has.

Sessions extend this towards a handler per (InvokingUID, MethodUID):

```go
// A methodHandler runs a single method invocation inside a session and
// returns its results, which the session layer encodes; method is
// go-tcg-storage's pkg/core/method.
type methodHandler func(
    ctx *methodCtx, // session, SP, authority, transaction depth
    params list,    // positional, then named optional parameters
) (results list, status method.Status)

// Registry keyed by (InvokingUID, MethodUID). The table-store agent
// populates entries that dispatch to table methods; the Pyrite
// personality populates SSC-specific ones (Activate, Revert, RevertSP).
```

Keep registration explicit — no reflection. Every handler cites its
spec section.

## Typical tasks

- Implement `StartSession` handshake including capability negotiation
  (MaxComPacketSize, MaxPackets, TimeOut, TransTimeOut, InitialCredit,
  HostSignedHash if Trusted — refuse for untrusted, §5.2.3.1).
- Plumb a new method through dispatch: UID constant with `// Ref:`,
  handler in the relevant template package, registration call wired up
  from the simulator setup.
- Handle session eviction on STACK_RESET (called in from `core-spec`).
- Enforce per-session authority and ACE evaluation before calling into
  the table store (coordinate with `table-store` on the ACE evaluator
  contract).

## Boundary with other agents

- **`core-spec`** routes validated Packets (TSN/HSN parsed, credit
  accounting done) to you. You do not parse the Packet header; you read
  (TSN, HSN) from a typed struct.
- **`stream-encoding`** lends you `DecodeTokens` and the encoders. You do
  not poke atom internals — if you need a new control-token helper,
  extend the stream API in go-tcg-storage rather than open-coding it
  here.
- **`table-store`**: you invoke handlers that mutate or read the store.
  `TPer.authorize` checks the ACLs during dispatch, with the session's
  authorities, and hands the granted columns to the handler.
- **`pyrite-ssc`** registers the Pyrite-specific Session Manager/SP
  methods and enforces Pyrite-specific `Properties` minima.

## Common pitfalls

- Answering `Properties` without the HostProperties. If the host sent
  them, the TPer SHALL respond with all host properties it supports
  (*Core Spec* §5.2.2.3). go-tcg-storage's `core.NewControlSession`
  rejects a response without them; the earlier implementation failed
  exactly here.
- Forgetting that an **empty ComPacket is a legal poll response** on
  synchronous protocol. Do not require a Packet or a method on every
  IF-RECV.
- Returning a method status inline as a token. The status list is a
  separate structure appended after `EndOfData` (§3.2.4.1); never emit
  a status code inside the result list.
- Leaking TSNs. On `CloseSession`, `EndOfSession`, abnormal abort,
  STACK_RESET, TPER_RESET, **and** authenticated session timeout, the
  TSN returns to the free pool immediately.
- Using the Session Manager InvokingUID for anything other than the
  ControlSession. All Session Manager calls run on TSN=HSN=0; Regular
  Sessions address SP objects.
