# CLAUDE.md

Instructions for Claude Code and other AI agents working in this repository.
This file is the working companion to `README.md`. The README defines *what
the project is*; this file defines *how we build it*.

## Status

Phase 1 (Pyrite SSC 2.01) is complete on `wip/phase-1-pyrite-ssc`. The
simulator implements the full stack from envelope framing through L0 Discovery,
ComID management, the synchronous communications state machine, session
management (Properties / StartSession / SyncSession / CloseSession), Base and
Crypto Template methods (Get / Set / Next / Authenticate / Random), and the
Pyrite SSC composition (preconfigured Admin and Locking SPs, Activate / Revert /
RevertSP, feature descriptors 0x0303 and 0x0404).

Phase 2 (Opalite SSC 1.00) and Phase 3 (Opal SSC 2.30) are future work.

## Design inspiration: google/go-tpm

The simulator pattern is deliberately modelled on
[google/go-tpm](https://github.com/google/go-tpm):

- **Single-process, in-memory peripheral** behind a byte-stream transport.
  The TPer lives inside the host process; the transport boundary is an
  `io.Reader`/`io.Writer` pair with a well-defined envelope (see
  `transport-framing` agent).
- **Mutex-protected state machine** rather than goroutines and channels.
  Requests serialise; responses are buffered and delivered on the next
  IF-RECV. This matches how the go-tpm simulator wraps the Microsoft TPM
  reference implementation and keeps the state machine trivially
  deterministic for tests.
- **Spec references in comments**, short-form, on every normative type and
  constant (`// Ref: Core Spec §X.Y …`). Go-tpm cites TCG TPM 2.0 Library
  parts the same way; we cite Core Spec and the relevant SSC.
- **Test seam at the transport.** Go-tpm's `transport.TPM` is a single
  `Send([]byte) ([]byte, error)` call; our `io.Reader`/`io.Writer` pair is
  the same idea split across two methods so that it composes cleanly with
  Go's streaming I/O primitives.

These are implementation details; they stay out of the README to keep the
project-facing description clean.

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
| [`core-spec`](.claude/agents/core-spec.md) | ComPacket/Packet/SubPacket framing, L0 Discovery, ComID handling, protocol layers, sync comms state machine. |
| [`stream-encoding`](.claude/agents/stream-encoding.md) | Token/atom encoding, control tokens, method call serialisation. |
| [`session-layer`](.claude/agents/session-layer.md) | Session Manager, ControlSession/Session state, TSN/HSN, session reliability, method dispatch. |
| [`table-store`](.claude/agents/table-store.md) | SPs, Object/Byte tables, UIDs, ACE/ACL evaluation, life cycle states, Core Spec templates. |
| [`pyrite-ssc`](.claude/agents/pyrite-ssc.md) | Pyrite SSC 2.01 preconfiguration, Activate/Revert/RevertSP, required features (0x0303, 0x0404). |
| [`transport-framing`](.claude/agents/transport-framing.md) | The `io.Reader`/`io.Writer` envelope: one IF-SEND per Write, one IF-RECV per Read. Hosts the go-tcg-storage `drive.DriveIntf` adapter. |
| [`testing`](.claude/agents/testing.md) | Unit/fuzz/integration test strategy, golden vectors, integration with `go-tcg-storage`. |

When a change cuts across layers, coordinate: make the boundary contract
explicit in commit messages or PR descriptions and update both agents'
invariants if the seam moves.

## Standards on disk

Not checked into the repo. Local copies live under
`~/Documents/Standards & Datasheets/TCG/`. The agent files cite chapter
numbers against the pinned revisions listed in `README.md` → "Reference
standards"; do not upgrade silently.

## Commit conventions

This project uses [Conventional Commits](https://www.conventionalcommits.org/).
Every commit message follows the format:

```
<type>(<scope>): <subject>

<optional body>

Signed-off-by: <author name> <author email>
Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>
```

**Type** must be one of: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`,
`ci`, `perf`.

**Scope** is the subsystem or package affected, e.g. `pyrite`, `simdrive`,
`session`, `stream`, `compacket`, `transport`.

**Signed-off-by** is mandatory (DCO). Read the author name and email from
`git config user.name` / `git config user.email` at commit time — do not
hard-code. The `Signed-off-by` trailer goes **before** `Co-Authored-By`.

## Verification before committing

Every new feature or bugfix must pass the full verification cycle before
committing. Run:

```
make verify
```

This executes, in order: `tidy`, `fmt`, `vet`, `lint`, `test-race`, `cover`,
`fuzz`. All targets must succeed. If any step fails, fix the issue before
committing. Do not skip individual checks.

## CI

GitHub Actions runs two workflows:

- **CI** (`.github/workflows/ci.yml`) — on every push to `main` and on
  pull requests. Steps mirror `make verify` with individual Makefile targets
  for clear step-level feedback: `tidy-check`, `fmt-check`, `vet`,
  `golangci-lint` (via the official action for inline PR annotations),
  `test-race`, `cover`. The Go version is read from `go.mod`.
- **Fuzz** (`.github/workflows/fuzz.yml`) — weekly (Monday 04:00 UTC) and
  on manual dispatch. Runs `make fuzz` (10 s per target). Fuzz is excluded
  from the per-push CI because it is nondeterministic and slow; the seed
  corpus is still exercised by `go test` in the CI job.

CI-specific Makefile targets:

| Target | Purpose |
| --- | --- |
| `fmt-check` | Fails if `gofmt` would change any file (CI gate). |
| `tidy-check` | Fails if `go.mod` / `go.sum` are not tidy (CI gate). |

## Working conventions

- **No speculative code.** We are building a simulator for a published
  spec; the spec already provides requirements. Don't invent abstractions
  for requirements the spec does not express.
- **Prefer typed errors over log lines.** This is a library, and the
  simulator will be fuzzed — `panic` is never acceptable from decoders,
  and every error in the framing/stream path must be a typed value the
  caller can pattern-match on.
- **Tests cite specs.** A test whose doc comment cannot point to a spec
  section is probably testing something that should not be spec-observable
  in the first place.
- **Go module path**: `github.com/mynetz/tcg-storage-simulator`.
