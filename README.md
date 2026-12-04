# tcg-storage-simulator

A pure-Go simulator of a TCG Storage device (TPer). It emulates the drive
side of the TCG Storage protocol stack, so that host software, first of all
[open-source-firmware/go-tcg-storage](https://github.com/open-source-firmware/go-tcg-storage),
can be developed and tested without real hardware. Later, the same TPer core
runs as an external emulator behind QEMU's emulated NVMe controller.

> **Status:** rework in progress. Stage 1 and steps 2.0 to 2d are done:
> go-tcg-storage discovers the simulator as a Pyrite SSC 2.01 drive, in
> its tests and, through `tper-emu`, with its command-line tools,
> verifies and resets its statically allocated ComIDs, opens control
> sessions on them, opens sessions to the Admin SP, reads its tables and
> takes ownership of the drive as SID. See
> [docs/roadmap.md](docs/roadmap.md) for the stages, and
> [CONTRIBUTING.md](CONTRIBUTING.md) for the rules every change follows.

## Goals

1. **A drive for go-tcg-storage's tests.** In-process, the simulator is a
   `drive.DriveIntf`. Tests open it instead of a device, the way go-tpm's
   tests open a TPM simulator.
2. **A TPer emulator for QEMU.** Out of process, the same core answers the
   Security Send and Security Receive commands that an emulated NVMe
   controller forwards over a socket, and reports the locking state the
   controller must enforce.
3. **One definition of the wire format.** Structures that cross the wire
   are defined once, in go-tcg-storage, and used by host and simulator
   alike.
4. **Pyrite SSC 2.01 first.** Opalite and Opal 2.x follow by adding tables,
   methods and feature descriptors to the same core.
5. **A spec-traceable codebase.** Every non-trivial type, constant, table
   and method names its source document and section (see
   [Spec reference conventions](#spec-reference-conventions)).

## Non-goals

- Cryptographic protection of user data. Pyrite SSC does not require media
  encryption (see *Pyrite SSC 2.01* §2.1); locking is enforced by access
  control.
- Performance engineering. Correctness, observability and spec traceability
  come first.
- Changes to QEMU, for now. A stand-in program plays QEMU's part of the
  socket protocol.

---

## Reference standards

All chapter numbers in the codebase refer to the exact revisions below. Pin
these on disk; do not silently upgrade.

| Short name          | Full title                                                     | Rev used            |
| ------------------- | -------------------------------------------------------------- | ------------------- |
| **Core Spec**       | TCG Storage Architecture Core Specification                    | v2.01 r1.00 (2015)  |
| **Pyrite SSC**      | TCG Storage Security Subsystem Class: Pyrite                   | v2.01 r1.00 (2020)  |
| **Opalite SSC**     | TCG Storage Security Subsystem Class: Opalite                  | v1.00 r1.00         |
| **Opal 2.30 SSC**   | TCG Storage Security Subsystem Class: Opal                     | v2.30               |
| **SIIS**            | TCG Storage Interface Interactions Specification               | v1.20 (referenced)  |
| **BlockSID**        | TCG Storage Feature Set: Block SID Authentication              | v1.01 r1.00         |
| **Opal App Note**   | TCG Storage Application Note: Encrypting Drives Compliant with Opal SSC | v1.00 r1.00 |
| **Opal Test Cases** | TCG Storage Opal Family Test Cases Specification               | v1.02 (2026)        |

The specs live locally under
`~/Documents/Standards & Datasheets/TCG/` and are **not** redistributed with
this repository.

---

## Architecture

The simulator depends on go-tcg-storage, never the other way round at the
package level. go-tcg-storage owns the wire definitions and the
`drive.DriveIntf` seam; the simulator owns the device behaviour.

```
           go-tcg-storage                        tcg-storage-simulator
 ┌──────────────────────────────────┐
 │ cmd/: gosedctl, tcgsdiag, …      │
 │ pkg/locking, pkg/core/table      │  host logic
 │ pkg/core: sessions, Discovery0   │
 ├──────────────────────────────────┤     ┌────────────────────────────┐
 │ pkg/drive: DriveIntf             │◄────┤ pkg/simulator              │
 │                                  │     │   in-process drive         │
 ├──────────────────────────────────┤     ├────────────────────────────┤
 │ wire definitions and codecs:     │◄────┤ internal/: TPer core       │
 │ stream, feature, uid, packets, … │     │                            │
 └──────────────────────────────────┘     ├────────────────────────────┤
 CLI tools, QEMU, stand-in ─── socket ───►│ cmd/tper-emu (step 2.0)    │
                                          └────────────────────────────┘
```

The arrows from the simulator point at the go-tcg-storage packages it
uses. go-tcg-storage's tests open the simulator through the same
`drive.DriveIntf` seam as a real drive; the
[module boundary](docs/roadmap.md#module-boundary) section of the roadmap
lists where each piece of glue lives.

### TPer core

The core is organised in layers that match the TPer side of *Core Spec*
§3.3.4 *Protocol Layers*:

```
    ┌──────────────────────────────────────────────────────────────┐
    │ Transports: drive.DriveIntf (in-process), socket (step 2.0)  │
    ├──────────────────────────────────────────────────────────────┤
    │ Interface layer:  IF-SEND / IF-RECV dispatch by ProtocolID,  │
    │   ComID validation, STACK_RESET, GET_COMID, L0 Discovery     │  Core Spec §3.3.2, §3.3.3, §3.3.6
    ├──────────────────────────────────────────────────────────────┤
    │ Communication layer:  ComPacket / Packet / SubPacket framing,│
    │   credit control, flow control, session reliability          │  Core Spec §3.2.3, §3.3.8, §3.3.9
    ├──────────────────────────────────────────────────────────────┤
    │ Session layer:  ControlSession + Session, TSN/HSN tracking,  │
    │   Session Manager (StartSession / SyncSession / CloseSession)│  Core Spec §3.3.7, §5.2
    ├──────────────────────────────────────────────────────────────┤
    │ Method dispatch:  Invoking UID × Method UID → handler,       │
    │   token stream decode/encode, argument/result marshalling    │  Core Spec §3.2.2, §3.2.4
    ├──────────────────────────────────────────────────────────────┤
    │ Table store:  SPs, Object / Byte tables, ACEs/ACLs, life     │
    │   cycle states, template bindings                            │  Core Spec §3.2.5, §4, §5.3–§5.8
    └──────────────────────────────────────────────────────────────┘
```

All state sits behind one mutex, and the core starts no goroutines.
Requests are serialised; responses are buffered and returned on the next
IF-RECV. The core uses only the Go standard library and go-tcg-storage's
wire packages, so it stays deterministic and could later move into
go-tcg-storage or onto drive firmware.

---

## Stages

| Stage | Outcome |
| --- | --- |
| 0 Groundwork | Rules, roadmap and agent instructions for the rework. |
| 1 Level 0 Discovery | go-tcg-storage discovers the simulator as a Pyrite SSC 2.01 drive. |
| 2 Pyrite SSC 2.01 | Ownership, Activate, lock and unlock, Revert and the mandatory feature sets. |
| 3 QEMU plumbing | The core runs behind a socket, and a QEMU stand-in drives it. |

The [roadmap](docs/roadmap.md) holds the details: acceptance gates, the
go-tcg-storage changes each stage needs, and what happens to the earlier
implementation on `wip/phase-1-pyrite-ssc`.

---

## Project layout

```
tcg-storage-simulator/
├── README.md, CONTRIBUTING.md, CLAUDE.md, LICENSE
├── docs/design.md          components, core API, front ends, socket protocol
├── docs/roadmap.md         stages, gates, module boundary
├── .claude/agents/         subagent instructions per layer
├── go.mod                  module github.com/mynetz/tcg-storage-simulator
├── pkg/simulator/          public entry point, New() → drive.DriveIntf
├── internal/tper/          the TPer core
├── internal/server/        the core behind the TPer socket protocol
├── cmd/tper-emu/           the emulator on a UNIX socket
└── scripts/gate.sh         go-tcg-storage's tools against tper-emu
```

Only the entry point is public. The reusable building blocks (codecs,
descriptors, UIDs, socket messages) live in go-tcg-storage, and an
internal core can change freely, or move into go-tcg-storage later. The
QEMU stand-in joins `cmd/` in stage 3.

## Trying it out

`tper-emu` serves a simulated drive on a UNIX socket, and
go-tcg-storage's command-line tools take the socket in place of a device:

```
go run ./cmd/tper-emu --socket /tmp/tper.sock &
tcgdiskstat /tmp/tper.sock
tcgsdiag /tmp/tper.sock
```

The drive lives in memory until `tper-emu` stops. The tools need the
go-tcg-storage changes on the fork for now; `task gate` builds them from
the version that `go.mod` selects and runs them against `tper-emu`.

---

## Spec reference conventions

Every Go file that implements a spec-defined construct must carry a doc comment
of the form:

```go
// ComPacket is the outermost framing unit exchanged between host and TPer.
//
// Reference: TCG Storage Architecture Core Spec v2.01 §3.2.3.2 "ComPacket
// Format", Table 17.
type ComPacket struct { … }
```

Rules:

- **Short name + chapter number + chapter title + table/figure number** when
  available.
- Cite the **lowest-level** section that fully defines the construct; do not
  cite the enclosing chapter.
- When an SSC overrides a Core Spec behaviour, cite both: Core Spec first, then
  the SSC delta.
- Status codes, UIDs, and feature codes get a one-line `// Ref:` comment on
  each constant, not a full doc block.
- Never paraphrase normative SHALL/SHOULD/MAY text — cite the section and let
  the spec speak for itself.

---

## Licensing & attribution

- Code: **BSD 3-Clause License** — see [`LICENSE`](LICENSE).
- TCG specifications referenced here are © Trusted Computing Group. They are
  not redistributed from this repository; obtain them from
  <https://trustedcomputinggroup.org/resources/>.
