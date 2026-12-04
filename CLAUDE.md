# CLAUDE.md

Instructions for Claude Code and other AI agents working in this repository.
[`README.md`](README.md) defines *what the project is*,
[`CONTRIBUTING.md`](CONTRIBUTING.md) defines the rules every change follows,
and this file adds working notes for agents. Where they disagree,
CONTRIBUTING.md wins.

## Status

Rework in progress, stage by stage as laid out in
[`docs/roadmap.md`](docs/roadmap.md); [`docs/design.md`](docs/design.md)
describes the components. Stage 1 is done: the simulator answers Level 0
Discovery, and go-tcg-storage's tests open it through
`internal/testhelper`. Step 2.0 is done as well: `cmd/tper-emu` serves the
core on a UNIX socket, and go-tcg-storage's command-line tools reach it
through `drive.Open`; `task gate` runs them against it. Step 2a added
ComID management on the statically allocated ComIDs, step 2b their
control sessions: the synchronous protocol on security protocol 0x01 and
the Properties method, step 2c regular sessions: StartSession, End of
Session, and CloseSession when the TPer aborts a session, and step 2d
the Admin SP: typed tables under access control, password
authentication, Get, Set, Next, GetACL, Authenticate and Random, and
TPER_RESET. The earlier implementation on `wip/phase-1-pyrite-ssc` is
reference material: port from it selectively, never build on it.

## Design inspiration: google/go-tpm

The simulator pattern is modelled on
[google/go-tpm](https://github.com/google/go-tpm) and the simulator it uses
from go-tpm-tools:

- **The same seam for real and simulated devices.** go-tpm talks to a TPM
  through `transport.TPM`; go-tcg-storage talks to drives through
  `drive.DriveIntf`, and the simulator implements it.
- **In-process by default, external on request.** go-tpm's
  `testhelper.Open(t)` starts the simulator in-process, or an external
  simulator binary when `-tpm-sim-path` is set. We follow suit: the
  in-process simulator comes first, `tper-emu` behind a socket in step 2.0.
- **Mutex-protected state machine** rather than goroutines and channels.
  Requests serialise; responses are buffered and delivered on the next
  IF-RECV. This keeps the state machine deterministic and tests cheap.
- **Spec references in comments**, short-form, on every normative type and
  constant (`// Ref: Core Spec §X.Y …`), the way go-tpm cites the TPM 2.0
  Library parts.

## Spec reference conventions

Restated here because every contribution must obey them:

- Every Go file implementing a spec-defined construct gets a doc comment
  citing **short name + chapter + title + table/figure** (see the README's
  "Spec reference conventions" section for the exact form).
- Cite the **lowest-level** section that fully defines the construct.
- When an SSC overrides a Core Spec behaviour, cite both: Core Spec first,
  SSC delta second.
- Status codes, UIDs, and feature codes get a one-line `// Ref:` comment on
  each constant.
- Do not paraphrase normative SHALL/SHOULD/MAY text.

## Agent files

Detailed, subsystem-specific guidance lives in `.claude/agents/`. Each file is
a Claude Code subagent definition that extends this repo with chapter
citations, data structures, and invariants for one layer of the stack. Invoke
a subagent via the `Task` tool when a change clearly belongs to one layer —
the scopes are deliberately narrow so agents do not compete for ownership.

| Agent | Scope |
| --- | --- |
| [`core-spec`](.claude/agents/core-spec.md) | Interface layer: Level 0 Discovery, ComID management, ComPacket/Packet/SubPacket framing, synchronous communications. Wire definitions in go-tcg-storage, TPer behaviour here. |
| [`stream-encoding`](.claude/agents/stream-encoding.md) | The token stream codec in go-tcg-storage's `pkg/core/stream`, shared by host and simulator. |
| [`session-layer`](.claude/agents/session-layer.md) | Session Manager, ControlSession/Session state, TSN/HSN, session reliability, method dispatch. |
| [`table-store`](.claude/agents/table-store.md) | SPs, Object/Byte tables, ACE/ACL evaluation, life cycle states, Core Spec templates. |
| [`pyrite-ssc`](.claude/agents/pyrite-ssc.md) | Pyrite SSC 2.01 personality: preconfiguration, Activate/Revert/RevertSP, feature descriptors 0x0303 and 0x0404. |
| [`transport-framing`](.claude/agents/transport-framing.md) | How hosts reach the TPer core: the in-process `drive.DriveIntf` adapter, and from step 2.0 the socket protocol. |
| [`testing`](.claude/agents/testing.md) | Test strategy: acceptance tests through go-tcg-storage, golden vectors, fuzzing. |

When a change cuts across layers, coordinate: make the boundary contract
explicit in the code documentation and update both agents' invariants if
the seam moves.

## Standards on disk

Not checked into the repo. Local copies live under
`~/Documents/Standards & Datasheets/TCG/`. The agent files cite chapter
numbers against the pinned revisions listed in `README.md` → "Reference
standards"; do not upgrade silently. `pdftotext -layout <file>.pdf` turns a
spec into greppable text for checking a citation.

## go-tcg-storage checkout

Work on go-tcg-storage happens in a clone of the fork at
`~/Projects/mynetz/go-tcg-storage`, with the remotes `origin`
(github.com/mynetz/go-tcg-storage) and `upstream`
(github.com/open-source-firmware/go-tcg-storage). Branch from
`upstream/main`, with the same `wip/*` name as the linked branch here. To
build this repository against the checkout, create an uncommitted
workspace:

```
go work init . ../go-tcg-storage
```

## Working conventions

- **CONTRIBUTING.md is binding**: commits, code documentation, branches
  and pushing, the go-tcg-storage workflow, dependency rules, testing and
  verification.
- **Go module path**: `github.com/mynetz/tcg-storage-simulator`.
