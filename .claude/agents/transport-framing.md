---
name: transport-framing
description: Use when working on how hosts reach the TPer core — the in-process drive.DriveIntf adapter in pkg/simulator and, from step 2.0, the TPer socket protocol (server here, from stage 3 also the QEMU stand-in; message types and the host-side socket drive in go-tcg-storage). Owns the repository's public entry point.
model: sonnet
---

# Agent: transport-framing

You own the seam between a host and the TPer core. Hosts never call the
core directly: in-process they use go-tcg-storage's `drive.DriveIntf`,
and out of process (from step 2.0) they speak the socket protocol. Both carry
what a real interface carries: IF-SEND and IF-RECV commands with a
security protocol, a ComID and a buffer.

## Scope

- `pkg/simulator/` — the public entry point. `New(...)` returns a
  simulator that implements go-tcg-storage's `drive.DriveIntf`. It is the
  only simulator API that go-tcg-storage's tests use (see the
  [module boundary](../../docs/roadmap.md#module-boundary)), so keep it
  small and stable.
- `internal/server/` — the socket server, which `cmd/tper-emu` runs; from
  stage 3 also the QEMU stand-in in `cmd/`. The protocol's messages
  (`pkg/drive/tpersock`) and the host-side socket drive (`pkg/drive`,
  opened by `drive.Open`) live in go-tcg-storage (fork), because the host
  uses them too.

## Why drive.DriveIntf

Real drives expose TCG Storage over ATA TRUSTED SEND/RECEIVE or NVMe
Security Send/Receive. Both are command/response interfaces with three
scalar parameters — security protocol (1 byte), SP Specific/ComID
(2 bytes), transfer or allocation length — plus a data buffer.
`drive.DriveIntf` models exactly that:

```go
type SendReceive interface {
    IFRecv(proto SecurityProtocol, sps uint16, data *[]byte) error
    IFSend(proto SecurityProtocol, sps uint16, data []byte) error
}
```

Implementing it makes the simulator a drop-in replacement for a real
device, the way go-tpm's simulator stands in for a TPM behind
`transport.TPM`. It replaces the `io.Reader`/`io.Writer` envelope of the
earlier implementation, which needed extra writes and reads per command
and a "pending" flag to fake the command pairing.

## Invariants

1. **One call, one command.** One `IFSend` is one IF-SEND, one `IFRecv`
   is one IF-RECV. The adapter issues no hidden extra commands against
   the core.
2. **Fill the buffer in place.** `len(*data)` is the allocation length.
   `IFRecv` copies the response into `*data` and never replaces or
   resizes the slice: go-tcg-storage's `core.HandleComIDRequest` reads
   the array behind the slice it passed in.
3. **Short and long allocations follow the spec.** A response longer than
   the allocation length is handled as the spec prescribes for that
   protocol — truncation for Level 0 Discovery (*Core Spec* §3.3.6.2),
   OutstandingData and MinTransfer for ComPackets (§3.3.10) — not as an
   adapter error. A shorter response is padded.
4. **Fail like a real drive.** Map failures the way go-tcg-storage's
   drivers surface them from real hardware, e.g. `drive.ErrNotSupported`
   for an unsupported security protocol, so host error handling is
   exercised realistically. The core's interface errors are the TPer
   Error IDs of *SIIS*; each front end maps them as *SIIS* defines for its
   interface, and the socket carries each in a status of its own.
5. **Serialised access.** A command runs under the core's mutex from
   start to end; concurrent callers are safe but serialised.
6. **No goroutines, files or sockets below the adapter.** Transport
   concerns stay out of the core (see the
   [dependency rules](../../CONTRIBUTING.md#dependency-rules)).

## Socket protocol (from step 2.0)

The [design](../../docs/design.md#socket-protocol), derived from the QEMU
drafts, defines the framing: a 16-byte little-endian header (type, flags,
id, size), the requests HELLO, IF_SEND, IF_RECV, RESET and MBR_READ, and
the events SNAPSHOT, RANGE_UPDATE, MBR_UPDATE and ERASE. Two rules already
shape the core's API:

- Events caused by a request travel before that request's reply. The
  core therefore reports effects (range changed, MBR changed, erase) as
  results of IF-SEND and of resets, not through callbacks into the
  transport.
- The core is the single source of truth for TCG state; the front end
  only caches what it must enforce.

Step 2.0 built what connects and forwards commands: HELLO with its
SNAPSHOT event, IF_SEND and IF_RECV. Events for locking changes, RESET,
MBR_READ and ERASE follow in stage 3; do not build them earlier. The
package documentation of `tpersock` is the normative description of the
implemented part; the design's section "As built in step 2.0" records
what the drafts left open. Keep these invariants:

1. **0x00 stays with the front end.** Front ends behind the socket list
   security protocols 0x00 to 0x02 as fixed (*Pyrite SSC* §3.3.2) and
   forward only 0x01 and 0x02; the server never sees 0x00.
2. **Every reply has its request type's layout,** whatever its status. Only
   a request type the server does not implement gets the status alone.
3. **Events precede their reply** and carry generations that increase on
   a connection and across connections.
4. **Malformed payloads keep the connection, broken frames end it.** A
   payload that does not decode gets PROTOCOL_ERROR; an oversized message
   or a reply from the front end closes the connection.

## Typical tasks

- Extend the options of `simulator.New` (MSID, ComIDs, identity) as the
  stages need them.
- Route a new security protocol from the adapter into the core's
  interface layer.
- Stage 3: events, resets and the QEMU stand-in, on top of
  `internal/server` here and `tpersock` in go-tcg-storage.

## Boundary with other agents

- Everything inside the payload is `core-spec`'s problem (and below).
  You hand `(ProtocolID, ComID, payload)` to the interface layer and get
  back a response payload.
- `testing` owns the acceptance tests that open the simulator through
  go-tcg-storage.

## Common pitfalls

- Treating ProtocolID 0x00 (security protocol list) as TCG-layer
  traffic. It predates TCG — SPC-4 owns that response. Answer it before
  dispatching to `core-spec`.
- Forgetting Level 0 Discovery's quirk: ProtocolID 0x01 + ComID 0x0001
  has no IF-SEND command. The TPer transfers the data, discards it and
  reports good status (*Core Spec* §3.3.6.1); it must not fail.
- Replacing `*data` in `IFRecv` (`*data = resp`). It compiles and passes
  naive tests, but breaks hosts that keep the original array.
