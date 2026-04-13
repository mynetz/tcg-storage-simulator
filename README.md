# tcg-storage-simulator

A pure-Go simulator for TCG Storage devices (TPers). The simulator emulates the
drive side of the TCG Storage protocol stack so that host-side libraries and
applications — in particular
[open-source-firmware/go-tcg-storage](https://github.com/open-source-firmware/go-tcg-storage)
— can be developed, tested, and exercised without real hardware.

## Goals

1. **A drop-in TPer simulator** that speaks the TCG Storage wire protocol
   (ComPackets, Packets, SubPackets, token-stream method calls) over a plain
   byte stream.
2. **A Pyrite SSC 2.01 compliant device** as the first target — enough to run
   ownership-take, activate, lock/unlock, revert, and data-removal flows end to
   end against `go-tcg-storage`.
3. **A reusable TPer core** that can be specialised into other SSCs (Opalite
   1.00, Opal 2.30) by composing additional templates, tables, and features.
4. **A spec-traceable codebase.** Every non-trivial type, constant, table, and
   method carries a comment naming the source document and the chapter/section
   number (see [Spec Reference Conventions](#spec-reference-conventions)).

## Non-goals

- Real I/O against a storage device (ATA TRUSTED_SEND/RECEIVE, NVMe Security
  Send/Receive). The simulator sits below the interface layer; host code pushes
  IF-SEND payloads in and reads IF-RECV payloads out.
- Cryptographic protection of user data at rest. Media Encryption Keys are
  modelled as opaque values — Pyrite SSC does not require actual data
  encryption (see *Pyrite SSC 2.01* §2.1).
- Performance engineering. Correctness, observability, and spec traceability
  come first.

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

The specs live locally under
`~/Documents/Standards & Datasheets/TCG/` and are **not** redistributed with
this repository.

---

## Architecture overview

The simulator is organised as concentric layers that match the TPer side of
*Core Spec* §3.3.4 *Protocol Layers*:

```
    ┌──────────────────────────────────────────────────────────────┐
    │ Host application  (go-tcg-storage, test harness, fuzzer …)   │
    └──────────────────────────────────────────────────────────────┘
                              │  IF-SEND / IF-RECV payloads
                              ▼       (raw byte stream)
    ┌──────────────────────────────────────────────────────────────┐
    │ Transport:  io.Reader / io.Writer                            │  ← public API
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

### Public interface

The simulator exposes a plain byte-stream transport, mirroring the IF-SEND /
IF-RECV split that a host would see on a real interface:

```go
// A Simulator is an emulated TPer. It is safe for use from a single
// goroutine; internal state is guarded by a mutex.
type Simulator interface {
    io.Writer   // host → TPer  (one IF-SEND per Write, ProtocolID+ComID prefix)
    io.Reader   // TPer → host  (one IF-RECV per Read, fills the host buffer)
    io.Closer
}
```

A thin adapter implementing `drive.DriveIntf` from `go-tcg-storage` is provided
on top for applications that want the higher-level interface.

### Concurrency model

Single mutex around all state (framing buffers, session table, table store).
Requests are serialised; responses are buffered and returned on the next
IF-RECV. No goroutines, no channels — the state machine is trivially
deterministic, which keeps tests cheap.

---

## SSC roadmap

The simulator targets three SSCs in order. Each SSC is a thin layer of feature
descriptors, preconfigured tables, and method behaviour on top of the Core
Spec TPer.

### Phase 1 — Pyrite SSC 2.01 (primary target)

Minimum features to exit this phase:

- **L0 Discovery features** (*Pyrite SSC* §3.1.1): TPer Feature (0x0001),
  Locking Feature (0x0002), Pyrite SSC V2.00 Feature (0x0303), Supported Data
  Removal Mechanism (0x0404).
- **SPs** (*Pyrite SSC* §4.2, §4.3): Admin SP and Locking SP with their
  preconfigured Base, Admin, Crypto, and Locking template tables.
- **Session Manager methods** (*Pyrite SSC* §4.1.1): `Properties`,
  `StartSession`, `SyncSession`, `CloseSession`.
- **Pyrite-specific SP methods** (*Pyrite SSC* §5.1): `Activate`, `Revert`,
  `RevertSP`.
- **Base Table methods** used in Pyrite flows (*Core Spec* §5.3.3): `Get`,
  `Set`, `Next`, `GetACL`, `Authenticate`, `GenKey`, `Random`.
- **Locking Template**: global locking range behaviour only
  (*Pyrite SSC* §4.3.5). No multi-range support.
- **BlockSID** command (feature set spec, single command over ComID 0x0005).
- **STACK_RESET** and **TPER_RESET** (*Pyrite SSC* §3.2.2, §3.2.3).

### Phase 2 — Opalite SSC 1.00

Extends Phase 1 with the Opalite feature descriptor and any preconfiguration
deltas (TBD — see *Opalite SSC* §3, §4).

### Phase 3 — Opal SSC 2.30

Adds MBR Shadowing, multi-range Locking, DataStore table, additional authorities
and C_PIN rows, Geometry Reporting feature, and the Opal-specific L0 features
(*Opal 2.30 SSC* §3, §4).

---

## Planned project layout

All Go code lives under `cmd/` (entry-point binaries) and `pkg/` (library
packages). The packages under `pkg/` are intentionally public: the simulator
itself is a thin composition of smaller, individually reusable pieces
(framing, stream codec, session layer, table store, …) so that downstream
projects can build their own TPer simulators, fuzzers, or tooling on top.

```
tcg-storage-simulator/
├── README.md
├── CLAUDE.md
├── LICENSE
├── go.mod                         (module github.com/mynetz/tcg-storage-simulator)
├── .claude/
│   └── agents/                    ← specialised agent instructions
├── cmd/
│   └── tcg-sim/                   ← optional stand-alone binary over a Unix socket
└── pkg/
    ├── simulator/                 ← public entry point: New(), io.Reader/Writer
    ├── simdrive/                  ← adapter implementing go-tcg-storage drive.DriveIntf
    ├── transport/                 ← IF-SEND/IF-RECV framing, ProtocolID demux
    ├── comid/                     ← ComID allocation, STACK_RESET, GET_COMID
    ├── discovery/                 ← Level 0 Discovery response builder
    ├── compacket/                 ← ComPacket / Packet / SubPacket codec
    ├── stream/                    ← token-stream encoder/decoder (atoms, control)
    ├── session/                   ← ControlSession, Session, TSN/HSN
    ├── method/                    ← method dispatch, argument marshalling
    ├── uid/                       ← UID catalogue (Core Spec §6.3)
    ├── tpertable/                 ← in-memory table store, SPs, ACEs, life cycle
    ├── templates/
    │   ├── base/                  ← Core Spec §5.3
    │   ├── admin/                 ← Core Spec §5.4
    │   ├── clock/                 ← Core Spec §5.5  (Opal+; stubbed for Pyrite)
    │   ├── crypto/                ← Core Spec §5.6
    │   ├── locking/               ← Core Spec §5.7
    │   └── log/                   ← Core Spec §5.8  (Opal+; stubbed for Pyrite)
    └── ssc/
        ├── pyrite/                ← Pyrite SSC 2.01 preconfiguration + methods
        ├── opalite/               ← Phase 2
        └── opal230/               ← Phase 3
```

No file in this tree exists yet; the layout is a plan, not a claim.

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
