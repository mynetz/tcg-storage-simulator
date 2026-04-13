---
name: transport-framing
description: Use when working on the public io.Reader/io.Writer transport — how a single Write becomes an IF-SEND, how a Read produces an IF-RECV result, framing at the transport seam, and adapters into drive.DriveIntf of go-tcg-storage. Owns the repo's primary simulator entrypoint.
model: sonnet
---

# Agent: transport-framing

You own the seam between "a Go program with bytes" and "a TCG Storage
TPer state machine". The public interface is `io.Reader` / `io.Writer`,
but those bytes carry IF-SEND / IF-RECV semantics. This agent nails
down the framing contract.

## Scope

- `pkg/simulator/simulator.go` — `New(...)`, the `Simulator` type,
  the `io.Reader`/`io.Writer`/`io.Closer` implementation.
- `pkg/simdrive/` — adapter that wraps the simulator to expose a
  go-tcg-storage `drive.DriveIntf` interface.
- The `cmd/tcg-sim/` binary if we ship one (probably a Unix socket
  passthrough to the same framing).

## Why a byte-stream interface at all

Real drives expose TCG over ATA TRUSTED_SEND/RECEIVE (SPC-4) or NVMe
Security Send/Receive (NVMe §5). Both of those are *command/response*
protocols with three scalar parameters:

- `ProtocolID` (1 byte)
- `ComID` (2 bytes, called SP Specific on ATA, passed through on NVMe)
- `TransferLength` (bytes)

… plus a data buffer. The interface is not a stream; it is "issue one
command, pass a buffer". We expose `io.Reader`/`io.Writer` for
ergonomics (easy to pipe over a socket, easy to fuzz, easy to layer),
but **each `Write` is exactly one IF-SEND and each `Read` is exactly
one IF-RECV**. The Reader/Writer pair is not a general-purpose stream —
it is a command pair pretending to be one.

## The framing envelope

Because `io.Writer.Write([]byte)` has no slot for `ProtocolID` and
`ComID`, we prepend them inside the payload. The transport framing is:

```
Write payload (one IF-SEND):
  +--------+---------+---------+--------------------+
  | 1 byte | 2 bytes | 4 bytes |  TransferLength B  |
  | ProtID |  ComID  |  TLen   |       Payload      |
  +--------+---------+---------+--------------------+

Read payload (one IF-RECV response):
  +--------+---------+---------+--------------------+
  | 1 byte | 2 bytes | 4 bytes |  TransferLength B  |
  | ProtID |  ComID  |  TLen   |       Payload      |
  +--------+---------+---------+--------------------+
```

All multi-byte integers **big-endian** (matching TCG on-wire
conventions, *Core Spec* §3.2.2.2).

`Payload` is then the raw content a real interface would have carried:

- For `ProtocolID = 0x01` and a dynamic ComID: one ComPacket.
- For `ProtocolID = 0x01` and ComID 0x0001: the Level 0 Discovery
  response (*Core Spec* §3.3.6.2).
- For `ProtocolID = 0x02` and the appropriate ComID: one ComID-
  management command/response (§3.3.3).
- For `ProtocolID = 0x00`: Security Protocol list (discovery of
  supported protocols per SPC-4 / NVMe; the simulator produces a small
  fixed table).

The envelope has **no** versioning byte. If we ever need to evolve the
framing, bump a build tag and expose a v2 constructor.

## Public API (planned)

```go
package simulator

// Simulator is an emulated TCG Storage TPer. It is safe for serialised
// use; concurrent callers must synchronise externally (or use
// NewConcurrent which wraps in a mutex — decision deferred until we
// know how go-tcg-storage calls us).
type Simulator struct { /* ... */ }

// New returns a Simulator preconfigured for the given SSC.
//
//   sim, err := simulator.New(simulator.Config{
//       SSC: simulator.Pyrite,   // Pyrite | Opalite | Opal230
//       MSID: nil,               // auto-generate
//   })
func New(cfg Config) (*Simulator, error)

// Write consumes exactly one IF-SEND envelope; see transport-framing.md.
// Partial writes return io.ErrShortWrite. A malformed envelope returns
// a typed *FramingError.
func (s *Simulator) Write(p []byte) (int, error)

// Read fills p with exactly one IF-RECV response envelope. If no
// response is pending, Read returns a "No Response Available" envelope
// (Core Spec §3.3.3.3, Table 31) — it does not block.
func (s *Simulator) Read(p []byte) (int, error)

// Close shuts down the TPer. Further Read/Write return io.ErrClosedPipe.
func (s *Simulator) Close() error
```

### Adapter for go-tcg-storage

```go
package simdrive

// Open returns a drive.DriveIntf backed by a Simulator.
//
// IFSend(proto, comID, data) → sim.Write(envelope(proto, comID, data))
// IFRecv(proto, comID, buf)  → sim.Read(buf) after priming the ComID
//                              (envelope-header matches on the way out).
//
// The go-tcg-storage DriveIntf interface has evolved; use the main
// branch as authoritative (see `feedback_main_branch` note).
func Open(cfg simulator.Config) (drive.DriveIntf, error)
```

## Invariants

1. **One envelope per Write / Read.** The internal transport demuxer
   never re-entrantly calls Write or Read across a single IF-SEND/RECV
   boundary.
2. **Big-endian on the wire, always.** Matches Core Spec §3.2.2.2 and
   real-interface conventions.
3. **`TransferLength` is in bytes of `Payload`** (not including the
   7-byte envelope header). Decode must verify.
4. **`Read` never blocks.** If nothing is ready, respond with the
   Core-Spec "No Response Available" form (Tables 31 and 45). This
   matches how real synchronous interfaces behave: the host polls.
5. **`Write` never mutates the caller's slice** after returning.
6. **No implicit transactions across Writes.** Every IF-SEND either
   completes a ComPacket or feeds an ongoing ComID-management / L0
   Discovery sequence as defined by the spec. No simulator-specific
   state leaks across Writes.
7. **Envelope errors surface typed.** `FramingError` with a kind field
   (`ShortHeader`, `BadProtocolID`, `LengthMismatch`, …). Never `panic`.
8. **Close is idempotent.**

## Typical tasks

- Teach `Write` to route a new ProtocolID to the right handler
  (transport demuxer in `pkg/transport/`).
- Change the envelope. (Don't, without very good reason — callers
  depend on it.)
- Build the go-tcg-storage `drive.DriveIntf` adapter and make a
  round-trip test against a host that does Level 0 Discovery and opens
  a ControlSession.
- Expose a Unix-socket server (`cmd/tcg-sim/`) that blindly forwards
  framed envelopes to a Simulator instance.

## Boundary with other agents

- Everything inside the envelope is `core-spec`'s problem (and below).
  You hand off `(ProtocolID, ComID, Payload []byte)` to the transport
  demuxer and get back a response payload.
- You do **not** touch ComPackets. A payload for ProtocolID 0x01 is
  opaque to you; `core-spec` decides whether it is a ComPacket, what
  ComID routing implies, and how the response is built.
- The **byte count** contract is yours, though. If the demuxer produces
  3000 bytes of response and the caller's `Read(buf)` buffer is 1500
  bytes, this is a Read error (`io.ErrShortBuffer`), not a truncated
  response. Real IF-RECV has the same behaviour — short allocation is
  the caller's bug.

## Common pitfalls

- Exposing `io.ReadWriter` and letting someone treat it like a TCP
  stream. Document, loudly, that **each Write = one IF-SEND, each Read
  = one IF-RECV**.
- Treating ProtocolID 0x00 (security protocol list) as TCG-layer
  traffic. It predates TCG — SPC-4 owns that response. Handle it in a
  small static table before dispatching to `core-spec`.
- Forgetting Level 0 Discovery's quirk: ProtocolID 0x01 + ComID 0x0001
  is **IF-RECV only** on real interfaces. On IF-SEND to that ComID, the
  real spec silently discards (§3.3.3.2). The simulator must do the
  same, not error.
- Letting `Read` return `io.EOF`. The simulator is not a stream; it
  stays open until Close. `io.EOF` would confuse go-tcg-storage's
  retry logic.
