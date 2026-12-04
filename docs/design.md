# Design

This document describes how the simulator is built. It is derived from two
drafts by the maintainer that are scoped to QEMU: the design and
implementation notes for a TPer emulator behind QEMU's emulated NVMe
controller, and `nvme-tper.rst`, a draft wire specification of the socket
protocol between QEMU and that emulator. The drafts are not part of this
repository.

This document adapts them to this repository. QEMU becomes one of several
front ends, the wire definitions live in go-tcg-storage, and the work
follows the stages of the [roadmap](roadmap.md). Where this document and
the drafts disagree, this document applies here.

## Principles

Kept from the drafts:

1. **The TPer core is the single source of truth.** All TCG state —
   authorities, PINs, locking ranges, the shadow MBR — lives in the core.
   Front ends keep at most a cache of what they enforce.
2. **Front ends stay ignorant of TCG semantics.** They forward security
   protocol payloads unchanged and enforce what the core reports: ranges
   with enable and locked bits, the shadow MBR state, erase orders.
3. **One ordered stream.** The effects of a command reach the front end
   before the command's reply, so a front end never completes a command
   before it enforces the consequences.
4. **Fail closed.** A front end that loses the core denies access to every
   lock-enabled range. It never grants access the core has not confirmed.
5. **A fixed personality.** The SSC and parameters of a drive are fixed
   when the drive is created, as `swtpm_setup` manufactures a TPM. Front
   ends only declare what they can enforce.

Added for this repository:

6. **One core, several front ends.** The same core serves go-tcg-storage's
   tests in-process and QEMU, a QEMU stand-in and go-tcg-storage's socket
   drive out of process. It cannot tell them apart.
7. **Shared wire definitions.** Every message format, from TCG structures
   to the socket protocol, is defined once in go-tcg-storage and used by
   both sides.
8. **A portable, deterministic core.** The core uses only the Go standard
   library and go-tcg-storage's wire packages; time and randomness are
   injected.

## Overview

```
  go-tcg-storage tests ───────► pkg/simulator ──────────────┐
                                (in-process front end)       │
                                                             ▼
  QEMU NVMe controller ─┐                          ┌──────────────────┐
  QEMU stand-in ────────┼── socket ──► tper-emu ──►│ TPer core        │
  go-tcg-storage        │              (server)    │ internal/tper    │
    socket drive ───────┘                          └──────────────────┘
```

The core is the back end: it implements the TCG Storage security protocols.
A front end plays the storage controller around it. It receives Security
Send and Security Receive commands (IF-SEND and IF-RECV), answers what the
controller owns, forwards the rest, and enforces the locking state on its
media, if it has any.

| Component | Lives in | Role | Stage |
| --- | --- | --- | --- |
| TPer core | simulator `internal/tper`, more `internal/` packages from stage 2 | All TCG behaviour of security protocols 0x01 and 0x02 | 1 |
| Profile | simulator `internal/tper` | The personality a TPer is created with | 1 |
| In-process front end | simulator `pkg/simulator` | `drive.DriveIntf` for go-tcg-storage's tests | 1 |
| Wire definitions | go-tcg-storage leaf packages | Level 0 Discovery, packets, tokens, UIDs, ComID management, socket messages | 1–3 |
| Socket server | simulator `internal/server`, behind `cmd/tper-emu` | Speaks the socket protocol on behalf of the core | 2.0 |
| Socket drive | go-tcg-storage `pkg/drive`, its messages in `pkg/drive/tpersock` | Front end for go-tcg-storage's tools and tests | 2.0 |
| QEMU stand-in | simulator `cmd/` | Front end for trying the emulator without QEMU | 3 |
| Persistence and provisioning | simulator, behind `cmd/tper-emu` and `cmd/tper-setup` | State directory and profiles on disk | later |
| QEMU front end | QEMU `hw/nvme` | The real controller | later, outside this repository |

## Front ends

| Duty | `pkg/simulator` | QEMU | QEMU stand-in | Socket drive |
| --- | --- | --- | --- | --- |
| Answer security protocol 0x00 | yes | yes | yes | yes |
| Forward security protocols 0x01 and 0x02 | direct call | IF_SEND, IF_RECV | IF_SEND, IF_RECV | IF_SEND, IF_RECV |
| Enforce locking | no media | yes | prints the state | no media |
| Report resets | test API | RESET | RESET on request | — |
| Serve shadow MBR reads | no media | MBR_READ | on request | — |

Security protocol 0x00 belongs to the interface standards, not to TCG: the
SECURITY PROTOCOL IN command of SPC-4 and the NVMe Security Receive command
define it (*SIIS* §4.6.1, §6.6.2), and there is no IF-SEND for it (*SIIS*
§4.3.1, Table 12 and §6.3.1, Table 23). In the drafts QEMU answers it, so
every front end does.

Every SSC requires IF-RECV on security protocols 0x00, 0x01 and 0x02, and
IF-SEND on 0x01 and 0x02 (*Pyrite SSC* §3.3.2, and the same section of
the Opalite and Opal SSCs). Front ends behind the socket therefore list
0x00 to 0x02 as fixed, as QEMU does, and HELLO carries no protocol list.
`pkg/simulator` lists 0x00 plus the protocols the core implements: 0x01
from stage 1, 0x02 from stage 2a. The lists differ only until step 2a;
until then the emulator answers IF_SEND and IF_RECV on 0x02 with
UNSUPPORTED. Should a profile ever use the protocols that *Core Spec*
Table 25 reserves for TCG (0x03 to 0x06), a protocol list can join HELLO
in a minor version of the protocol.

The core reports commands it rejects at the interface level as typed
errors, one for each TPer Error ID of *SIIS*: Invalid Security Protocol ID
parameter, Invalid Transfer Length parameter on IF-SEND, Other Invalid
Command Parameter and Synchronous Protocol Violation. Each front end maps
them as *SIIS* defines for its interface (Tables 14, 18, 19, 25, 33, 37
and 44), which is why the core needs to know nothing about the interface.
Interfaces differ in which errors they tell apart: NVMe reports the first
three as Invalid Field in Command and the last as Command Sequence Error,
NVDIMM-N tells all four apart, and e•MMC none.

`pkg/simulator` returns `drive.ErrNotSupported` for the first three, as
go-tcg-storage's drivers do when a real drive rejects a command with
"Invalid Field in Command", and the core's error for a Synchronous
Protocol Violation, as its NVMe driver returns an error of its own for a
Command Sequence Error. The socket server answers each with a status of
its own, so that every front end behind the socket can map them. Any
other failure is an internal error.

## TPer core

### API

Stage 1 needs only this, step 2.0 adds `SSC` for the HELLO reply of the
socket server, and step 2d the source of randomness that `New` takes:

```go
func New(p Profile, random io.Reader) (*TPer, error)                             // random: step 2d
func (t *TPer) Protocols() []uint8
func (t *TPer) SSC() feature.FeatureCode                                          // step 2.0
func (t *TPer) IFSend(proto uint8, comID uint16, data []byte) error
func (t *TPer) IFRecv(proto uint8, comID uint16, allocLen uint32) ([]byte, error)
```

Later stages extend it towards the core interface of the drafts:

```go
func (t *TPer) IFSend(proto uint8, comID uint16, data []byte) ([]Effect, error) // stage 3
func (t *TPer) Reset(r ResetType) ([]Effect, error)                             // stage 3
func (t *TPer) Snapshot() Snapshot                                              // stage 3
func (t *TPer) ReadMBR(offset uint64, n uint32) ([]byte, error)                 // shadow MBR
```

Differences from the drafts:

- There is no `Level0()` accessor. Level 0 Discovery is an IF-RECV on
  security protocol 0x01, ComID 0x0001, for every front end.
- Security protocol 0x00 is not part of the core (see
  [Front ends](#front-ends)).
- `IFRecv` returns at most `allocLen` bytes; the front end copies them into
  the host buffer and pads the rest.
- Effects arrive in stage 3, together with the first front end that
  consumes them. The core is internal, so its API can change then.
- The drafts name a package per concern (`internal/sp`, `internal/acl`,
  `internal/profile`, `internal/state`). Here packages are split off from
  `internal/tper` when a stage needs them, along the agent scopes.

### Effects

From stage 3, a command that changes what a front end must enforce returns
effects, as the drafts specify:

- `RangeChanged{Index}`: the front end reads the range from `Snapshot` and,
  over the socket, sends RANGE_UPDATE.
- `MBRChanged{}`: MBR_UPDATE.
- `Erase{SLBA, NLB, Mechanism}`: ERASE.

The core decides the semantics; the transport decides the encoding and
numbers the events. A range carries four raw bits — read lock enabled,
write lock enabled, read locked, write locked — and front ends combine
them: an access is denied when both bits for its direction are set.

### TCG behaviour

Notes from the drafts, with the stage that implements them:

- Methods execute on IF-SEND. The response is queued per ComID and returned
  by the next IF-RECV, so the effects of a method travel with its IF-SEND
  (stage 2).
- An IF-RECV whose allocation length is smaller than the queued response
  returns a ComPacket with OutstandingData and MinTransfer set and no
  payload; with nothing queued, it returns an empty ComPacket (*Core Spec*
  §3.3.10; stage 2b).
- Level 0 Discovery is built from the profile and the current state and
  truncated to the allocation length (*Core Spec* §3.3.6.2). An IF-SEND to
  ComID 0x0001 is discarded (§3.3.6.1). Stage 1.
- Security protocol 0x02 carries ComID management, TPER_RESET and Block SID.
  TPER_RESET is a programmatic reset handled entirely inside the core, and
  through LockOnReset it may produce effects (stage 2).
- Sessions first support StartSession and SyncSession, Authenticate, Get,
  Set, Next, Activate, Revert, RevertSP, Random and EndOfSession. Session
  timeouts wait until Pyrite requires them. Pyrite requires transactions,
  through a MaxTransactionLimit of at least 1 (*Pyrite SSC* Table 15).
  They are [issue #10](https://github.com/mynetz/tcg-storage-simulator/issues/10);
  until then, Properties omits MaxTransactionLimit, as *Core Spec*
  §3.3.7.3.1 requires of a TPer without transactions.
- Revert and other data removal compute the LBA extents to remove and emit
  Erase effects. Without media encryption, this is what makes data
  unrecoverable (stage 3 and later).

In stage 1, everything except Level 0 Discovery is rejected. Step 2a adds
ComID management on the statically allocated ComIDs: VERIFY_COMID_VALID
and STACK_RESET, whose responses GET_COMID_RESPONSE returns (*Core Spec*
§3.3.4.7). The TPer has no dynamic ComIDs
([issue #5](https://github.com/mynetz/tcg-storage-simulator/issues/5)), so
it rejects GET_COMID, and it reports "Other Invalid Command Parameter" for
inactive and unsupported ComIDs, as *Pyrite SSC* §3.3.3 allows.

Step 2b adds the control session of each statically allocated ComID. The
communication layer runs the synchronous protocol (*Core Spec* §3.3.10)
per ComID: an IF-SEND on security protocol 0x01 is processed before it
completes, so a ComID either awaits an IF-SEND or holds a pending
response for the next IF-RECV, and an IF-SEND to a ComID with a pending
response is a Synchronous Protocol Violation. STACK_RESET drops the
pending response and the host's properties (§3.3.4.7.5). The
communication layer discards what it cannot resolve to the control
session, such as Packets of other sessions, and hands the data of the
control session to the Session Manager, which answers Properties and
ignores the methods it does not recognize yet (§3.2.4.2). The parser of
method calls sorts unexpected tokens as §3.2.2.4.2 does: in the header or
status list the call is ignored, in the parameters it fails with
INVALID_PARAMETER. Payloads with tokens that Pyrite does not require,
signed integers and continued byte sequences, are discarded (*Pyrite SSC*
§3.3.4.1), and so are payloads with transaction control tokens, which are
invalid tokens while the TPer does not support transactions (*Core Spec*
§3.2.2.4.1).

Step 2c adds regular sessions. StartSession on the control session opens
a read-write session, one at a time across all ComIDs, and SyncSession
returns its TSN; TSNs count up from 4096 (*Core Spec* §3.3.7.1.1). The
TPer knows the SPs of a Pyrite TPer in its Original Factory State: the
Admin SP Manufactured and the Locking SP Manufactured-Inactive, so
sessions open to the Admin SP, as Anybody until step 2d adds
authorities. The communication layer passes a Packet that names a
session's TSN and HSN on its ComID to the session and discards Packets of
no session (§3.3.10.7). Within a session, End of Session ends it, and
every method fails with NOT_AUTHORIZED until the SPs get tables and
methods in steps 2d and 2e. An error in a payload aborts the session; the
TPer answers with CloseSession on the control session, or with the
response of a method that completed before the error (§3.2.2.4). STACK_RESET
aborts the sessions of its ComID without CloseSession, and
VERIFY_COMID_VALID reports a ComID with an open session as Associated
(§3.3.3, §3.3.4.7.5).

Step 2d adds the Admin SP in its Original Factory State (*Pyrite SSC*
§4.2). An SP holds typed tables: a table has the columns of its
description, each with a type from *Core Spec* §5.1.3, and its objects
hold values of those types; cells that Pyrite leaves undefined hold none.
The SP's AccessControl table maps a method on ThisSP, a table or an
object to the ACEs that permit it, and an ACE is a postfix Boolean
expression of authorities and the columns it grants (§5.3.4.3). A method
without an association, or whose ACEs the session does not satisfy,
fails with NOT_AUTHORIZED before the method checks its parameters, though
an unexpected token in the parameter list fails it with
INVALID_PARAMETER first (§3.2.2.4.2); Get returns the granted columns,
and Set changes columns only if all are granted. Sessions authenticate password authorities at StartSession and
with Authenticate; failed attempts count against the credential's
TryLimit (§5.3.4.1). Random draws from the source of randomness that the
front end passes to `New`. SID can enable TPER_RESET in TPerInfo; it then
aborts all sessions and resets the stacks of all ComIDs.

### Concurrency

One mutex guards all state, and the core starts no goroutines. Each
command runs to completion under the lock, matching the assumption that a
storage device processes one IF-SEND or IF-RECV at a time (*SIIS* §4.7.1).

### Interface constants

The protocol IDs (*Core Spec* Table 25) and reserved ComIDs (Table 26) live
in go-tcg-storage's host packages: `drive.SecurityProtocol` in `pkg/drive`
and `core.ComIDDiscoveryL0` in `pkg/core`. The core must not import either,
because `pkg/drive` contains OS-specific drivers and `pkg/core` is host
logic. Until go-tcg-storage offers these constants in a leaf package, the
core declares the few it needs, with spec citations.

The UIDs of tables, objects and ACEs come from go-tcg-storage's
`pkg/core/uid`, and the column numbers and the values of enumerated
types from its leaf package `pkg/core/schema`, which its host packages
use as well (step 2d).

## Profiles

In the drafts, a profile describes a drive's personality. `tper-setup`
provisions a state directory from a built-in or file-based profile and
generates the MSID and PSID, and the profile also lists the enforcement
features the handshake requires.

Here the profile starts as a Go type and grows with the stages:

- Stage 1: `tper.Profile` holds what Level 0 Discovery needs: the base
  ComID and number of ComIDs (*Pyrite SSC* Table 6) and the supported data
  removal mechanisms (*Pyrite SSC* Table 8). The default profile is Pyrite
  SSC 2.01 with base ComID 0x1000, the first non-reserved ComID (*Core
  Spec* Table 26), one ComID, and Overwrite Data Erase, which matches a
  front end that erases by writing zeroes.
- Step 2b: the size of the TPer's receive buffer, MaxComPacketSize, from
  which the Properties method derives the TPer's communication
  properties, and a limit for its responses, MaxResponseComPacketSize.
  The default buffer is 2048 bytes, the minimum of *Pyrite SSC* Table 15,
  which tests how hosts cope with a TPer that takes little at a time.
  Responses have no limit by default, because the core builds them in
  memory, so the TPer takes the host's properties as offered; Properties
  reports that as 2^32 − 1, the most one IF-RECV transfers. A limit makes it lower
  them to what the limit lets it send.
- Step 2d: the values of the Admin SP that Pyrite leaves to the vendor:
  the MSID, which C_PIN_SID starts with, the TryLimit of C_PIN_SID, and
  the GUDID of TPerInfo (*Pyrite SSC* Tables 23 and 25). The defaults are
  the MSID "TCG-STORAGE-SIMULATOR-MSID", no TryLimit, so that hosts that
  try passwords never lock SID out, and a GUDID with the company ID
  52-54-00, which QEMU uses for its emulated NVMe namespaces and the IEEE
  has not assigned.
- Validation enforces the profile-related SHALLs of the SSC: at least one
  ComID (*Pyrite SSC* Table 6), Overwrite Data Erase or Block Erase
  supported, Crypto Erase not set (§3.1.1.5.2), a receive buffer and a
  response limit, unless there is none, of at least 2048 bytes
  (Table 15), an MSID of at most 32 bytes, the size of the password type,
  and a GUDID in the format of *Core Spec* Table 212.
- Later stages add the PSID, shadow MBR support, ranges and authorities.
  Profile files, built-in profiles, `tper-setup` and the handshake
  requirements come with persistence.

## Socket protocol

The protocol of `nvme-tper.rst` arrives in two parts. Step 2.0 implements
what connects and forwards commands — HELLO with its SNAPSHOT event,
IF_SEND and IF_RECV — so that go-tcg-storage's command-line tools reach the
emulator and validate each step of stage 2. Stage 3 adds the rest. What
stays from the draft:

- A 16-byte little-endian header (type, flags, id, size) and a single
  outstanding request. A reply carries the request's id and the REPLY
  flag; events carry the id and the EVENT flag and precede the reply.
- The requests HELLO, IF_SEND, IF_RECV, RESET and MBR_READ; the events
  SNAPSHOT, RANGE_UPDATE, MBR_UPDATE and ERASE; the status codes SUCCESS,
  PROTOCOL_ERROR, UNSUPPORTED, INVALID, INCOMPATIBLE and INTERNAL_ERROR.
- Version negotiation in HELLO, the feature bits RANGES, MBR_SHADOW, ERASE
  and RESET_EVENTS, the erase mechanisms ZERO and DEALLOCATE, and
  generation numbers that increase with every event.
- Reset types as in *Core Spec* Table 128: Power Cycle 0, Hardware 1,
  HotPlug 2.

What changes:

- The message types and codec are a shared definition in go-tcg-storage,
  so the server here and the socket drive there use the same code. The
  normative description moves into that package's documentation, and later
  into QEMU's interop documentation.
- QEMU is one front end among three. The stand-in and go-tcg-storage's
  socket drive speak the same protocol. A front end without media, such as
  the socket drive, has nothing to enforce: it announces no enforcement
  features, and the emulator accepts that until profiles carry
  requirements.
- Two statuses join those of the draft in step 2b, SYNC_VIOLATION and
  INVALID_TRANSFER_LENGTH, so that every TPer Error ID of *SIIS* that the
  core reports has a status of its own and front ends of every interface
  can map them (see [Front ends](#front-ends)). Checks that *SIIS*
  defines for one interface only, such as the zero transfer lengths of
  SCSI and ATA (§4.3.1.2, §5.3.1.1), belong to that interface's front
  end.
- Everything inside QEMU is out of scope: the NVMe command handling, the
  range cache and access checks, the migration blocker and qtest.

The server follows the drafts: it listens on a UNIX socket, serves one
client at a time, and expects HELLO first. It answers HELLO with a SNAPSHOT
event and the reply, handles requests strictly in order, and keeps the
state when the client disconnects; restarting the process is a power
cycle. It logs every request and reply with type, id, status and duration.
Step 2.0 builds this server; feature negotiation and the events for
locking changes follow in stage 3.

### As built in step 2.0

The messages live in go-tcg-storage's `pkg/drive/tpersock`, whose package
documentation is the normative description of the implemented part. The
socket drive lives in `pkg/drive`, because `drive.Open` creates it when the
device path names a UNIX socket. The server is `internal/server` here, run
by `cmd/tper-emu`.

Settled while building it, where the draft leaves room:

- Every reply has the layout of its request type, whatever its status, so
  a receiver decodes every reply of a type the same way. A back end that
  does not implement a request type replies with the status alone.
- The server answers every request before a successful HELLO with
  PROTOCOL_ERROR, and RESET and MBR_READ with UNSUPPORTED. HELLO fails
  with INCOMPATIBLE for another major version or for a front end that
  cannot take the Global range. The server uses no features and no erase
  mechanisms, and takes the SSC of its reply from the core.
- The server maps the core's errors to the statuses of their TPer Error
  IDs (see [Front ends](#front-ends)): an unsupported security protocol to
  UNSUPPORTED, an unsupported ComID or another invalid command parameter
  to INVALID, an invalid transfer length to INVALID_TRANSFER_LENGTH and a
  Synchronous Protocol Violation to SYNC_VIOLATION, the last two from step
  2b on, and anything else to INTERNAL_ERROR. Data or an allocation length
  beyond the negotiated maximum transfer is INVALID.
- A malformed payload is answered with PROTOCOL_ERROR and the connection
  goes on. A broken frame, such as an oversized message or a reply from
  the front end, ends the connection. Generations increase across
  connections, so no two events of one emulator share one.
- The socket drive announces version 1.0, no features, no erase
  mechanisms, logical blocks of 512 bytes, a capacity of 0, room for one
  range and a maximum transfer of 16 MiB, well above the 1 MiB ComPacket
  buffers of go-tcg-storage. It rejects longer transfers with
  `drive.ErrNotSupported`, as an NVMe controller rejects a transfer beyond
  its maximum data transfer size.
- The socket drive maps UNSUPPORTED, INVALID and INVALID_TRANSFER_LENGTH
  to `drive.ErrNotSupported`, as QEMU completes them with Invalid Field in
  Command, and other statuses, SYNC_VIOLATION included, to a
  `tpersock.StatusError`. After a protocol violation or a lost
  connection it fails closed: commands on security protocols 0x01 and
  0x02 return that error, while security protocol 0x00 is still answered.
- The protocol carries no identity of the back end, so the socket drive
  reports a fixed one: protocol "Socket", model "TPer emulator" and an
  empty serial number. Tools that hash passwords with the serial number,
  as sedutil does, hash them alike for every emulator.

The QEMU stand-in plays QEMU's part when trying the emulator. It connects,
sends HELLO with QEMU's feature set, sends a TCG command as IF_SEND and
IF_RECV, applies the events to a range cache as QEMU would, and prints the
locking state and the reply.

## Persistence and provisioning

Not planned in detail yet. From the drafts:

- The emulator keeps a state directory with the TPer state, the MBR table
  as a sparse file, and the profile it was provisioned from, and locks it
  against a second emulator.
- Per request: apply in memory, write a temporary file, sync, rename, then
  send the events and the reply.
- `tper-setup` generates MSID and PSID, prints them like a drive label, and
  refuses to overwrite a state directory without `--force`.

Only the emulator persists; the in-process simulator stays in memory. The
constraint for the stages before: TPer state stays plain data that can be
serialised, and randomness, such as that of the Random method and of any
generated MSID or PSID, comes from the source that the front end injects.

## Resets

- The reset types are those of *Core Spec* Table 128: Power Cycle 0,
  Hardware 1, HotPlug 2.
- TPER_RESET, the programmatic reset, arrives on security protocol 0x02,
  ComID 0x0004 (*Pyrite SSC* §3.2.3, Table 11) and stays inside the core.
- Mapping interface events to reset types is a front end's job. For NVMe
  with one port, *SIIS* §6.2, Table 20 maps main power loss and PCIe cold
  reset to Power Cycle; PCIe warm reset and NVM subsystem reset to Hardware
  Reset; controller reset, function level reset and PCIe hot reset to no
  TCG reset. That answers the drafts' open question about controller resets.
- In-process tests trigger resets through `pkg/simulator` once LockOnReset
  exists.

## Testing

| Layer | Tool | What it covers | Stage |
| --- | --- | --- | --- |
| Core | unit tests, fuzzing | Interface layer, method semantics, access control, effects | 1 |
| In-process | go-tcg-storage's host API through `pkg/simulator`, in both repositories | Real host flows without a VM | 1 |
| Socket | go-tcg-storage's socket drive against the server, its command-line tools against `tper-emu` (`task gate`), codec and server fuzzing | Real tool flows, forwarding | 2.0 |
| Socket | QEMU stand-in | Ordering, events, handshake | 3 |
| Guest | QEMU with nvme-cli, sedutil-cli and go-tcg-storage's tools | The full stack | later |
| Reference | TCG test case specifications, independent test suites | Conformance | later |

## From the drafts' milestones to the stages

| Milestone in the drafts | Here |
| --- | --- |
| 1 Protocol skeleton | Step 2.0; the QEMU parts are out of scope. |
| 2 Level 0 Discovery | Stage 1. |
| 3 Sessions and Admin SP | Stage 2a–2d; persistence later. |
| 4 Locking SP and Global range | Stage 2e for the TCG side, stage 3 for the events. |
| 5 Shadow MBR | Stage 2g for the TCG side, MBR_READ later. |
| 6 Resets, erase, fail closed | Stage 2 and 3 for resets; erase and fail closed later. |
| 7 Test harness | Stage 1 for go-tcg-storage's test helper, step 2.0 for the socket drive and the command-line tools. |
| 8 Opal 2.x | Later. |

## Decisions

Settled, from the drafts' list of decisions and items to verify:

- The emulator lives in this repository and its wire definitions live in
  go-tcg-storage. Moving the core into go-tcg-storage stays possible.
- Reset types match *Core Spec* Table 128, and *SIIS* §6.2 defines the
  NVMe reset mapping.
- Pyrite's Level 0 descriptors are TPer (0x0001), Locking (0x0002, version
  0x2), Pyrite SSC V2.00 (0x0303, length 0x10) and Supported Data Removal
  Mechanism (0x0404, length 0x20) (*Pyrite SSC* Tables 4–7).
- Pyrite makes the Block SID Authentication and PSID feature sets (§2.10)
  and the DataStore table (§4.3.7.1) mandatory; MBR shadowing is optional
  (§2.9).

Settled for this repository:

- go-tcg-storage's command-line tools reach the emulator through the socket
  protocol from step 2.0, and front ends without media announce no
  enforcement features.
- Front ends behind the socket list security protocols 0x00 to 0x02 as
  fixed (*Pyrite SSC* §3.3.2), so HELLO carries no protocol list (step
  2.0).
- The TPer has statically allocated ComIDs only, which *Pyrite SSC* Table 4
  allows; dynamic ComID management is
  [issue #5](https://github.com/mynetz/tcg-storage-simulator/issues/5)
  (step 2a).

### Open questions

- How front ends without media fit strict profiles once profiles carry
  requirements (later).
- Whether the QEMU stand-in builds its commands with go-tcg-storage's host
  packages, which the dependency rules allow only in tests today, or
  replays raw payloads (stage 3).
- Moving the protocol IDs and reserved ComIDs into a go-tcg-storage leaf
  package.
- The shadow MBR's minimum size in Pyrite, and the status for writes into
  the shadow region (stage 2g and later).
- How Format NVM and Sanitize interact with locked ranges (*SIIS* §6.7.3,
  §6.7.4), for the QEMU front end.
- Who pads responses that are shorter than the allocation length behind
  QEMU. The core returns them unpadded and the front ends pad, but the
  QEMU draft leaves the rest of the host buffer as it is, while
  GET_COMID_RESPONSE requires zeros up to the transfer length (*Core
  Spec* §3.3.4.7.2) (stage 3).
- The questions that only concern QEMU stay with that work: the property
  name, reads that straddle the shadow region, migration, and namespace
  scope.
