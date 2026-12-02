# Roadmap

The rework proceeds in stages. Each stage ends with a gate that
go-tcg-storage can observe. A stage that touches both repositories uses the
same branch name in both (see [CONTRIBUTING.md](../CONTRIBUTING.md)). The
[design](design.md) describes the components the stages build.

| Stage | Branch | Gate |
| --- | --- | --- |
| 0 Groundwork | `wip/stage-0-groundwork` | Rules, roadmap and agent instructions describe the rework. |
| 1 Level 0 Discovery | `wip/stage-1-discovery` | go-tcg-storage discovers the simulator as a Pyrite SSC 2.01 drive. |
| 2 Pyrite SSC 2.01 | `wip/stage-2-<step>` | go-tcg-storage takes ownership of the simulator, locks, unlocks and reverts it. |
| 3 QEMU plumbing | `wip/stage-3-<step>` | A QEMU stand-in drives the emulator over a socket and sees locking state change before each reply. |

## Starting point

### The earlier implementation

`wip/phase-1-pyrite-ssc` holds about 9,300 lines in ten milestone commits.
Its own tests pass, but they use hand-built packets. Driven by
go-tcg-storage, it fails at the first session step: `core.NewControlSession`
rejects the Properties response because the simulator does not return the
HostProperties, which *Core Spec* §5.2.2.3 requires. It also accepts
TPER_RESET on security protocol 0x01 instead of 0x02 (*Pyrite SSC* Table 11).
An older attempt outside this repository fails one step earlier, at
STACK_RESET.

The branch stays as reference material:

| Package on the wip branch | What happens to it |
| --- | --- |
| `pkg/stream`, `pkg/compacket`, `pkg/uid`, `pkg/discovery` | Not ported. The ideas go into go-tcg-storage: a hardened decoder, exported packet headers, the UID catalogue, descriptor encoders. |
| `pkg/comid`, `pkg/session`, `pkg/method`, `pkg/tpertable`, `pkg/templates`, `pkg/ssc/pyrite` | Ported selectively into `internal/` in stage 2, with typed cell values instead of raw bytes. |
| `pkg/simulator`, `pkg/transport`, `pkg/simdrive`, `cmd/tcg-sim` | Dropped. `drive.DriveIntf` replaces the `io.Reader`/`io.Writer` envelope in-process, and the socket protocol replaces it out of process. |
| `.golangci.yml`, CI workflows | Ported in stage 1. |
| `Makefile` | Its targets become tasks of a Taskfile in stage 1. |

### go-tcg-storage findings

Found on upstream `main` (55fdf94). Each finding becomes a fork commit in
the stage that needs it.

1. `feature.PyriteV1` and `feature.PyriteV2` skip 4 reserved bytes, but
   *Pyrite SSC* v2.01 Table 6 reserves bytes 8–12 (5 bytes), so both
   C_PIN_SID fields are read one byte early. The wip branch copied this
   layout to match.
2. `feature.DataRemoval` is an empty placeholder, but Pyrite requires the
   Supported Data Removal Mechanism descriptor (*Pyrite SSC* §3.1.1.5,
   Table 7).
3. The `feature` package only decodes; there are no encoders. The Level 0
   header is parsed inline in `core.Discovery0`.
4. `stream.Decode` panics on truncated atoms and rejects medium and long
   integer atoms. `stream.UInt` silently truncates values above 32 bits.
5. The ComPacket, Packet and SubPacket headers are unexported in `pkg/core`.
6. `core.NewCore` accepts only a device path, so the high-level API cannot
   use any other `drive.DriveIntf`.
7. `core.HandleComIDRequest` relies on `IFRecv` filling the caller's buffer
   in place. The `drive.DriveIntf` documentation does not say so.

## Stage 0: Groundwork

This repository only.

- Remove the IDE project files from history (done).
- Contribution rules, this roadmap, the README, `CLAUDE.md` and the agent
  files describe the rework.

## Stage 1: Survive Level 0 Discovery

Gate: go-tcg-storage's `Discovery0` and `drive.SecurityProtocols` run
against the simulator. They report security protocols 0x00 and 0x01 and
the TPer, Locking, Pyrite SSC V2.00 and Supported Data Removal Mechanism
descriptors that *Pyrite SSC* v2.01 §3.1.1 requires. Security protocol
0x02 joins the list with ComID management in stage 2a.

go-tcg-storage, first part:

1. Fix the Pyrite descriptor layout (finding 1), pinned by a golden vector.
2. Decode the Supported Data Removal Mechanism descriptor (finding 2).
3. Pin `core.Discovery0` with Level 0 Discovery responses captured from
   real drives.
4. Add Level 0 header and descriptor framing types that encode and parse
   (*Core Spec* §3.3.6).
5. Let `core.Discovery0` parse through those types.
6. Add encoders for the TPer, Locking, Pyrite SSC V2.00 and Supported Data
   Removal Mechanism descriptors.
7. Encode and parse the supported security protocol list (security
   protocol 0x00).
8. Construct a `core.Core` from an existing `drive.DriveIntf` (finding 6),
   and document the `IFRecv` buffer contract (finding 7).

Simulator:

1. Initialise the Go module.
2. Port the lint configuration and CI from the wip branch, and turn the
   Makefile's targets into a Taskfile.
3. Add the TPer core with its profile: IF-SEND and IF-RECV dispatch by
   security protocol, with typed errors. From here, `go.mod` points
   go-tcg-storage at the fork with a `replace`.
4. Answer Level 0 Discovery for the default Pyrite SSC 2.01 profile.
5. Add `pkg/simulator`, whose `New` returns a simulator that implements
   `drive.DriveIntf`.
6. Answer the supported security protocol list in `pkg/simulator`, the
   front end (see the [design](design.md#front-ends)).
7. Add acceptance tests through go-tcg-storage, and fuzz IF-SEND and
   IF-RECV.

go-tcg-storage, second part, after the simulator branch is pushed:

9. Add `internal/testhelper` with a function that opens an in-process
   simulator as a `drive.DriveIntf`, and a `Discovery0` test that uses it.
   From here on, go-tcg-storage requires the simulator module (see
   [Module boundary](#module-boundary)).

## Stage 2: Pyrite SSC 2.01

Gate: go-tcg-storage's high-level flows run against the simulator. Each
step first adds the shared definitions it needs to go-tcg-storage, then the
TPer behaviour here. Steps may get their own `wip/stage-2-<step>` branches.

| Step | TPer behaviour | Shared definitions in go-tcg-storage | Gate |
| --- | --- | --- | --- |
| 2a ComID management | GET_COMID, VERIFY_COMID_VALID, STACK_RESET, TPER_RESET; ComID states; security protocol 0x02 in the supported list | ComID management payloads (*Core Spec* §3.3.4.3.1, §3.3.4.7) | `core.GetComID`, `core.StackReset` |
| 2b Control session | ComPacket handling, synchronous IF-RECV, Properties | Exported packet headers (finding 5), hardened token decoder (finding 4), status codes | `core.NewControlSession` |
| 2c Sessions | StartSession and SyncSession, EndOfSession, CloseSession | Session Manager arguments | `ControlSession.NewSession`, `Session.Close` |
| 2d Admin SP | Typed tables, C_PIN (MSID, SID), Get, Set, Next, Authenticate, access control | UIDs for tables, rows and columns | Read the MSID, authenticate as SID, take ownership |
| 2e Locking SP | Activate, life cycle, Locking table (global range), LockingInfo, Level 0 locking bits | — | `locking.Initialize`, lock and unlock the global range |
| 2f Mandatory feature sets | Revert, RevertSP, PSID revert, Block SID, DataStore, Random | Block SID descriptor | Revert flows, a `tcgsdiag`-style self test |
| 2g Shadow MBR | MBRControl and MBR tables | — | `LockingSP.SetMBRDone`, MBR reads and writes |

Facts already checked against the specifications:

- *Pyrite SSC* v2.01 §2.10 makes the Block SID Authentication and PSID
  feature sets mandatory. The Block SID command is an IF-SEND on security
  protocol 0x02, ComID 0x0005 (*Block SID* feature set).
- TPER_RESET is an IF-SEND on security protocol 0x02, ComID 0x0004, with
  no IF-RECV response (*Pyrite SSC* §3.2.3, Table 11).
- DataStore is mandatory (*Pyrite SSC* §4.3.7.1). MBR shadowing is
  optional (*Pyrite SSC* §2.9), so step 2g is optional too.
- The Locking descriptor has version 0x2, and its "MBR Shadowing Not
  Supported" bit is set when the TPer has no shadow MBR (*Pyrite SSC*
  Table 5).

## Stage 3: QEMU plumbing

Gate: the simulator runs as an external TPer emulator behind a socket, as
the QEMU design drafts describe (`nvme-tper.rst` and the design notes). A
QEMU stand-in runs a lock and unlock flow and sees each RANGE_UPDATE event
before the reply that caused it. go-tcg-storage's tests also pass against
the external emulator. QEMU itself is not modified.

go-tcg-storage:

- Message types and codec for the socket protocol: the HELLO, IF_SEND,
  IF_RECV, RESET and MBR_READ requests and the SNAPSHOT, RANGE_UPDATE,
  MBR_UPDATE and ERASE events. Fuzzed.
- A socket `drive.DriveIntf`, so tests and the command-line tools can talk
  to an external emulator. `internal/testhelper` switches between the
  in-process simulator and an external emulator, like go-tpm's
  `-tpm-sim-path`.

Simulator:

- The TPer core reports effects (range changed, MBR changed, erase) and
  handles resets. The reset types are those of *Core Spec* Table 128:
  Power Cycle 0, Hardware 1, HotPlug 2.
- `cmd/tper-emu`: socket server for one client at a time, with HELLO
  negotiation, and events strictly before the reply.
- A QEMU stand-in in `cmd/` that sends HELLO, IF_SEND, IF_RECV and RESET,
  and prints the locking state from the events and the reply.

## Later

Not planned in detail yet:

- Persistent state and provisioning (`tper-setup`).
- Shadow MBR reads over the socket, erase and fail-closed behaviour.
- The QEMU front end itself.
- Opalite and Opal 2.x.
- Moving the TPer core into go-tcg-storage, after discussion with its
  maintainers.

## Module boundary

This follows go-tpm, whose tests open a simulator instead of a device.
`testhelper.Open(t)` returns an in-process simulator from go-tpm-tools, a
separate module, or starts an external simulator binary when
`-tpm-sim-path` is set. go-tpm and go-tpm-tools require each other. That
module cycle stays cheap because the simulator uses only two frozen go-tpm
functions. Our simulator shares much more, so the
[dependency rules](../CONTRIBUTING.md#dependency-rules) keep the cycle
manageable.

| Piece | Lives in | Notes |
| --- | --- | --- |
| `drive.DriveIntf` | go-tcg-storage `pkg/drive` | The seam: real drives and the simulator look the same to the host (go-tpm: `transport.TPM`). |
| Constructor from a `drive.DriveIntf` | go-tcg-storage `pkg/core` | Lets the high-level API use any drive, not only device paths. |
| Wire definitions and codecs | go-tcg-storage leaf packages | Must not import `pkg/core` or any other host logic. |
| TPer core | simulator `internal/` | Device behaviour. A candidate for moving into go-tcg-storage later. |
| `simulator.New` | simulator `pkg/simulator` | The only simulator API go-tcg-storage needs (go-tpm-tools: `simulator.Get`). |
| `tper-emu`, QEMU stand-in | simulator `cmd/` | The device side of the socket protocol (stage 3). |
| Socket `drive.DriveIntf` | go-tcg-storage `pkg/drive` or a subpackage | The host side of the socket protocol (go-tpm: `transport/tcp`). |
| Test helper | go-tcg-storage `internal/testhelper` | The only go-tcg-storage package that imports the simulator (go-tpm: `transport/testhelper`). |

Consequences of the module cycle:

- go-tcg-storage builds its pinned simulator version against its own
  working tree. Shared APIs therefore change additively: expand, migrate
  the simulator, then contract.
- `go install` of a simulator command at a version fails while the
  simulator's `go.mod` contains a `replace`. Drop the `replace` once the
  go-tcg-storage changes are upstream.
