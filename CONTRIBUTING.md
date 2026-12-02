# Contributing

These rules apply to every change in this repository, whether a human or an
AI agent makes it. They also apply to the changes we stage in go-tcg-storage
for this project (see [Changes to go-tcg-storage](#changes-to-go-tcg-storage)).
[`CLAUDE.md`](CLAUDE.md) adds working notes for agents but never overrides
these rules.

## Commits

- **Atomic.** One logical change per commit. Each commit builds and passes
  its checks on its own, so history stays bisectable. Keep refactoring,
  formatting and behaviour changes in separate commits.
- **Small increments.** Prefer a series of small commits over one large
  commit. A subject that needs "and" usually describes two commits.
- **Conventional Commits.** The subject line has the form
  `<type>(<scope>): <subject>`.
  - `type` is one of `feat`, `fix`, `refactor`, `test`, `docs`, `build`,
    `ci`, `chore` or `perf`.
  - `scope` names the package or area the commit touches, for example
    `tper`, `simulator`, `feature`, `stream` or `agents`. Leave it out if no
    single scope fits.
  - A breaking change gets a `!` before the colon and a `BREAKING CHANGE:`
    footer.
- **Short messages.** The subject states *what* changes: imperative mood,
  lower case, no trailing period, at most 72 characters. Add a body only
  when the subject cannot carry the *what*, and keep it to a few lines.
  Explanations and reasoning belong in the code documentation, not in the
  commit message.
- **Sign-off.** Every commit carries a `Signed-off-by:` trailer
  ([Developer Certificate of Origin](https://developercertificate.org/)).
  `git commit -s` adds it from `git config user.name` and `user.email`. An
  agent commits under the identity of the human it works for and adds a
  `Co-Authored-By:` trailer naming the model after the sign-off.

Example:

```
feat(feature): add encoder for the TPer descriptor

Signed-off-by: Jane Doe <jane@example.com>
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
```

## Code documentation

- **Every function and method**, exported or not, has a doc comment that
  1. opens with one sentence saying what the function does,
  2. documents the inputs (each parameter) and the outputs (each result,
     including which errors it returns and when), and
  3. carries the explanation and reasoning: why it works this way, which
     spec rule it follows, which alternative was rejected.

  Leave out the parameter or result part only when the function has none.
- **Types, constants and packages** are documented the same way: what it
  is first, then why.
- **Inline comments** explain larger code sections, such as a block or a
  phase of an algorithm, not single obvious statements.
- **Spec references** follow the
  [spec reference conventions](README.md#spec-reference-conventions).

Use Go doc comment syntax, so the documentation renders on pkg.go.dev:

```go
// recv copies the response for one IF-RECV command into the host buffer.
//
// Parameters:
//   - proto: security protocol from the command.
//   - comID: ComID from the SP Specific field.
//   - buf: host buffer; its length is the allocation length.
//
// Returns the number of bytes copied, or an *Error if proto is not
// supported.
//
// The buffer is filled in place and never replaced, because hosts such as
// go-tcg-storage keep reading the array behind it.
//
// Ref: Core Spec §3.3.10 "Synchronous Interface Communications".
func (t *TPer) recv(proto uint8, comID uint16, buf []byte) (int, error)
```

## Code

- **Typed errors, no panics.** Return error values that callers can match
  with `errors.Is` or `errors.As` instead of logging. Code that handles
  host input never panics; the simulator is fuzzed.
- **No speculative code.** Implement what the current stage of
  [docs/roadmap.md](docs/roadmap.md) needs, as the TCG specifications
  define it. Don't add abstractions for requirements the specs don't
  express.

## Branches and pushing

- Work happens on branches named `wip/<topic>`, for example
  `wip/stage-1-discovery`.
- When a change spans this repository and go-tcg-storage, the branches in
  both repositories have the same name.
- Agents push only `wip/*` branches. Pushing to `main` needs explicit
  approval from the maintainer.
- Rewrite a pushed `wip/*` branch only with `git push --force-with-lease`.

## Changes to go-tcg-storage

[go-tcg-storage](https://github.com/open-source-firmware/go-tcg-storage) is
the library and command-line tool set this simulator exists to test. We
share its code instead of duplicating it.

- **Shared definitions live in go-tcg-storage.** Struct definitions and
  codecs for everything that crosses the wire belong there: Level 0
  Discovery and feature descriptors, ComPacket/Packet/SubPacket headers,
  the token stream, UIDs, method status codes, ComID management payloads,
  and later the emulator socket protocol. This repository never copies
  them.
- **Stage changes in the fork.** Changes go to
  [mynetz/go-tcg-storage](https://github.com/mynetz/go-tcg-storage) on a
  `wip/*` branch based on upstream `main`. Every commit there follows these
  rules and must be upstreamable on its own, with its own tests.
- **Prefer additive changes.** Add types and functions; deprecate instead
  of removing or renaming. go-tcg-storage's tests pin a simulator version,
  and that version must keep compiling against go-tcg-storage's `main`. If
  a breaking change is unavoidable, expand (add the new API), migrate the
  simulator, then contract (remove the old API), in that order.
- **Consume fork commits explicitly.** This repository uses unmerged fork
  commits through a `replace` directive in `go.mod` that points at a
  pushed fork pseudo-version. For local work against a fork checkout, use
  a `go.work` file; git ignores it, and it is never committed.

## Dependency rules

These rules keep the two modules from importing each other in a cycle and
keep the simulator portable.

- **One-way package imports.** The simulator imports go-tcg-storage. No
  go-tcg-storage package that the simulator imports may import the
  simulator.
- **Only wire packages in production code.** Simulator code outside of
  tests imports only go-tcg-storage's wire-format packages and the
  `drive.DriveIntf` seam. Host-side packages (`pkg/core`, `pkg/core/table`,
  `pkg/locking`, `cmd/...`) appear only in tests, where they act as the
  reference host.
- **go-tcg-storage uses the simulator only from tests.** Its test helper
  and `_test.go` files may import the simulator, as go-tpm does with its
  simulator. Its library packages never do.
- **A portable TPer core.** Code below the transport adapters uses only the
  Go standard library and go-tcg-storage's wire packages: no files, no
  sockets, no goroutines, and time and randomness are injected. That keeps
  the core deterministic and lets it move into go-tcg-storage, or onto
  drive firmware, later.

## Testing

- **Acceptance through go-tcg-storage.** Each stage ends with tests that
  drive the simulator through go-tcg-storage's public host API (`core`,
  `table`, `locking`), not through hand-built packets.
- **Golden vectors for shared definitions.** Pin every shared wire
  structure with byte vectors taken from spec tables or from captures of
  real drives. A round trip through shared code proves nothing: a layout
  bug shows up identically on both sides.
- **Decoders never panic.** Every decoder of untrusted input returns typed
  errors and has a fuzz target.
- **Tests cite the spec.** A test's doc comment names the spec section it
  verifies.

## Verification

- [Task](https://taskfile.dev) is the task runner of this repository: the
  tasks live in `Taskfile.yml`. Don't add a Makefile.
- In this repository, every commit that changes Go code passes
  `task verify`.
- In go-tcg-storage, every commit passes the checks its CI runs:
  `gofmt -s -l .` reports nothing, and `go vet ./...`,
  `go test -race ./...` and `golangci-lint run` succeed.

## Scope limits

- **QEMU stays untouched for now.** A small stand-in program in this
  repository plays QEMU's part of the socket protocol (stage 3 of the
  roadmap).
