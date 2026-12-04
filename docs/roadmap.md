# Roadmap

The rework proceeds in stages. Each stage ends with a gate that
go-tcg-storage can observe. A stage that touches both repositories uses the
same branch name in both (see [CONTRIBUTING.md](../CONTRIBUTING.md)). The
[design](design.md) describes the components the stages build.

| Stage | Branch | Gate |
| --- | --- | --- |
| 0 Groundwork | `wip/stage-0-groundwork` | Rules, roadmap and agent instructions describe the rework. |
| 1 Level 0 Discovery | `wip/stage-1-discovery` | go-tcg-storage discovers the simulator as a Pyrite SSC 2.01 drive. |
| 2 Pyrite SSC 2.01 | `wip/stage-2-<step>` | go-tcg-storage takes ownership of the simulator, locks, unlocks and reverts it, through its Go API and its command-line tools. |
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

Gate: go-tcg-storage's high-level flows and its command-line tools run
against the simulator. Each step first adds the shared definitions it needs
to go-tcg-storage, then the TPer behaviour here. Steps may get their own
`wip/stage-2-<step>` branches.

Step 2.0 comes first. It makes the simulator reachable from the
command-line tools, so that every later step is validated with the tools
as well as with the Go tests; the Gate column names both.

| Step | TPer behaviour | Shared definitions in go-tcg-storage | Gate |
| --- | --- | --- | --- |
| 2.0 Simulation target | `cmd/tper-emu` serves the core on a UNIX socket | Socket messages for connecting and forwarding commands; a socket drive; `drive.Open` connects to a UNIX socket | `tcgdiskstat` and `tcgsdiag` show the simulator's Level 0 Discovery |
| 2a ComID management | VERIFY_COMID_VALID and STACK_RESET on the static ComIDs; GET_COMID and TPER_RESET rejected; security protocol 0x02 in `pkg/simulator`'s supported list | ComID management payloads (*Core Spec* §3.3.4.3.1, §3.3.4.7) | `core.IsComIDValid` and `core.StackReset` on the base ComID; `tcgsdiag` and `sedlockctl` reset its stack before their control session |
| 2b Control session | ComPacket handling, synchronous IF-RECV, Properties | Exported packet headers (finding 5), hardened token decoder (finding 4), status codes; socket statuses for the TPer Error IDs of SIIS | `core.NewControlSession`; the control session checks of `tcgsdiag` |
| 2c Sessions | StartSession and SyncSession, End of Session, CloseSession on aborts | Named optional parameters of the Session Manager methods, method responses | `ControlSession.NewSession`, `Session.Close`; the session checks of `tcgsdiag` |
| 2d Admin SP | Typed tables of the Admin SP; Get, Set, Next, GetACL, Authenticate and Random; access control; authentication at StartSession; TPER_RESET once TPerInfo enables it | UIDs of the Admin SP's tables and objects; column numbers and enumerations in a leaf package; the optional parameters of the table and SP methods | Read the MSID, authenticate as SID, take ownership; the Admin SP checks of `tcgsdiag`; `gosedctl initial-setup` up to Activate, `gosedctl reset-sid` |
| 2e Locking SP | Activate, life cycle, Locking table (global range), LockingInfo, Level 0 locking bits | — | `locking.Initialize`, lock and unlock the global range; `gosedctl initial-setup`, `sedlockctl list`, `lock-all` and `unlock-all` |
| 2f Mandatory feature sets | Revert, RevertSP, PSID revert, Block SID, DataStore | Block SID descriptor | Revert flows; `gosedctl revert-tper` and `revert-noerase`; a complete `tcgsdiag` run |
| 2g Shadow MBR | MBRControl and MBR tables | — | `LockingSP.SetMBRDone`, MBR reads and writes; `gosedctl load-pba`, `sedlockctl mbrdone` and `read-mbr` |

### Step 2.0: Simulation target

Every call of a command-line tool is a process of its own, but the drive
must outlive it. The tools therefore reach a running emulator over a UNIX
socket instead of linking the simulator. This keeps go-tcg-storage's
binaries free of simulator imports, and it is the transport QEMU uses in
stage 3, so the tools become a second front end. The
[design](design.md#socket-protocol) describes the protocol.

go-tcg-storage:

- Message types and codec for the HELLO, IF_SEND and IF_RECV requests and
  the SNAPSHOT event. Fuzzed.
- A socket `drive.DriveIntf`. It connects, answers security protocol 0x00
  itself, and forwards IF-SEND and IF-RECV.
- `drive.Open` connects to the emulator when the device path names a UNIX
  socket, so `gosedctl`, `sedlockctl` and `tcgsdiag` need no change.
  `tcgdiskstat` only scans `/sys/class/block` and gets an option to name a
  device.

Simulator:

- `cmd/tper-emu` serves the core on a UNIX socket to one client at a
  time. The drive's state lives in memory while the process runs.
- CI starts `tper-emu` and runs the tool commands of the current gate
  against it.

Decided for this step:

- A front end without media, such as the socket drive, announces no
  enforcement features, and the emulator accepts that until profiles carry
  requirements.
- Until the Locking SP exists in step 2e, the SNAPSHOT in the HELLO
  exchange reports an unlocked Global range. Locking changes reach front
  ends as events only in stage 3; before that, no front end enforces them.
- Front ends behind the socket list security protocols 0x00 to 0x02 as
  fixed, as QEMU does, because every SSC requires exactly these (*Pyrite
  SSC* §3.3.2). HELLO stays as drafted. Until step 2a, the emulator
  answers IF_SEND and IF_RECV on 0x02 with UNSUPPORTED. `pkg/simulator`
  keeps listing 0x00 and the protocols the core implements; from step 2a
  both lists match.

Open until the step is implemented:

- How to raise socket support in `drive.Open` with the maintainers of
  go-tcg-storage.

### Step 2a: ComID management

ComID management works on the statically allocated ComIDs that the Pyrite
SSC V2.00 descriptor reports. A host verifies such a ComID and resets its
synchronous protocol stack over security protocol 0x02 (*Core Spec*
§3.3.4.7).

go-tcg-storage:

- The ComID management payloads: the Extended ComID of GET_COMID, the
  HANDLE_COMID_REQUEST request, and the GET_COMID_RESPONSE answers for
  VERIFY_COMID_VALID and STACK_RESET, "No Response Available" and
  "Pending" (*Core Spec* §3.3.4.3.1, §3.3.4.7, Tables 28 and 31–37).
  Fuzzed.
- `core.HandleComIDRequest`, `IsComIDValid` and `StackReset` parse
  responses with them. Today a response that announces more data than the
  buffer holds, or that carries no data, panics the host.

Simulator:

- VERIFY_COMID_VALID and STACK_RESET on the static ComIDs, with the latest
  response kept per ComID for GET_COMID_RESPONSE.
- GET_COMID, TPER_RESET and every other ComID on security protocol 0x02
  are rejected at the interface level.

Decided for this step:

- Static ComIDs only. *Pyrite SSC* leaves dynamic ComID management to the
  vendor (Table 4), and drives such as the WD PC SN740 lack it. GET_COMID
  is rejected with "Other Invalid Command Parameter" (*Core Spec*
  §3.3.3.3), so `core.GetComID` fails and `tcgsdiag` falls back to the
  base ComID, as on those drives. Dynamic ComIDs are
  [issue #5](https://github.com/mynetz/tcg-storage-simulator/issues/5).
- Static ComIDs stay Active (*Pyrite SSC* §3.3.3). Without sessions,
  VERIFY_COMID_VALID reports them as Issued, and every other Extended
  ComID as Invalid.
- TPER_RESET is rejected with "Other Invalid Command Parameter": it is
  disabled while TPerInfo's ProgrammaticResetEnable is FALSE, as
  preconfigured (*Pyrite SSC* §3.2.3; §4.2.3.1, Table 25), and SID can set
  that only from step 2d.
- Commands on ComIDs that the TPer does not serve are rejected with "Other
  Invalid Command Parameter", which *Pyrite SSC* §3.3.3 allows.

### Step 2b: Control session

A host opens the control session of a ComID with the Properties method of
the Session Manager: it tells the TPer its communication properties and
learns those of the TPer (*Core Spec* §5.2.2). Session Manager methods
travel in ComPackets on security protocol 0x01, which host and TPer
exchange synchronously (*Core Spec* §3.3.10).

go-tcg-storage:

- A token-level decoder of the data stream, `stream.DecodeTokens`, and
  `stream.Decode` rebuilt on it: without panics, with medium and long
  integer atoms and with signed integers. `stream.UInt` encodes values
  above 32 bits (finding 4). Fuzzed.
- The ComPacket, Packet and SubPacket formats in the leaf package
  `pkg/core/packet` (finding 5). `core` sends and receives ComPackets
  with them, and its `Receive` no longer reads beyond the response.
  Fuzzed.
- The method status codes, and method calls marshalled with a status
  other than SUCCESS, which the TPer's answers to Session Manager methods
  carry (*Core Spec* §5.1.5, §5.2.1).
- A socket status for each TPer Error ID of *SIIS*: SYNC_VIOLATION and
  INVALID_TRANSFER_LENGTH join UNSUPPORTED and INVALID.

Simulator:

- The synchronous protocol on each static ComID: an IF-RECV without a
  pending response returns an empty ComPacket, one whose allocation
  length is too small for the response returns OutstandingData and
  MinTransfer, and an IF-SEND while a response is pending is a
  Synchronous Protocol Violation. STACK_RESET drops the pending response.
- The Session Manager of the control session, with Properties.

Decided for this step:

- The TPer's receive buffer is a profile parameter, MaxComPacketSize, at
  the Pyrite minimum of 2048 bytes by default. A second parameter,
  MaxResponseComPacketSize, limits the responses; by default there is no
  limit, because the TPer builds them in memory. Properties reports what
  *Pyrite SSC* Table 15 requires but MaxTransactionLimit: both
  parameters, MaxPacketSize and MaxIndTokenSize derived from the receive
  buffer (*Core Spec* Table 168), one packet, subpacket and method,
  MaxSessions 1, MaxAuthentications 2 and DefSessionTimeout 0, which
  means no limit (Table 167). Without a response limit, the TPer reports
  MaxResponseComPacketSize as 2^32 − 1, the most one IF-RECV transfers:
  Pyrite requires at least 2048 (Table 15), and the TCG test case UCT-02
  checks the value as a number, which 0 for no limit would fail.
- Properties omits the capabilities the TPer lacks (*Core Spec*
  §5.2.2.2): read-only sessions, continued tokens, sequence numbers,
  ACK/NAK and the asynchronous protocol
  ([issue #7](https://github.com/mynetz/tcg-storage-simulator/issues/7)).
  Hosts keep their initial assumptions for them.
- Properties omits MaxTransactionLimit as well, because the TPer does
  not support transactions, as *Core Spec* §3.3.7.3.1 requires of such a
  TPer. *Pyrite SSC* requires transactions (Table 15), so in this the
  TPer follows the Core Spec rather than Pyrite until
  [issue #10](https://github.com/mynetz/tcg-storage-simulator/issues/10)
  adds them. Without the property, Start Transaction and End Transaction
  are invalid tokens (*Core Spec* §3.2.2.4.1), and the TPer discards a
  payload of the control session that holds one.
- The TPer takes the host's properties as offered. A value of 0 means no
  limit, as *Core Spec* Table 167 defines it for each property the TPer
  supports. In place of values below the initial assumptions, the TPer
  uses and reports the initial assumptions (§5.2.2.3, §5.2.2.4). A
  profile with a response limit makes it lower the sizes beyond what
  that limit lets it send, no limit included; *Pyrite SSC* Table 15
  leaves these maximums to the vendor. The TPer reports the values it
  uses (*Core Spec* §5.2.2.1.2.2) and keeps them per ComID, and
  STACK_RESET restores the initial assumptions (§5.2.2.4.5). It ignores
  the host's MaxResponseComPacketSize, as Pyrite allows.
- HostProperties is accepted only as the optional parameter named 0
  (*Core Spec* §3.2.4.1), as go-tcg-storage and sedutil send it. String
  names, as the Enterprise SSC uses them, are
  [issue #8](https://github.com/mynetz/tcg-storage-simulator/issues/8).
- Session Manager methods other than Properties are ignored until step
  2c, as methods that the TPer does not recognize outside of regular
  sessions (*Core Spec* §3.2.4.2). A host that waits for their response
  times out; go-tcg-storage gives up after about a second.
- A payload error on the control session discards the payload, and the
  ComID awaits the next IF-SEND (*Pyrite SSC* §3.3.4.1.3).
- Commands rejected at the interface level are the TPer Error IDs of
  *SIIS*, which the core reports as typed errors. The socket protocol
  carries each of them in a status of its own, because interfaces differ
  in which of them they tell apart (*SIIS* Tables 14, 18, 19, 25, 33, 37
  and 44). Each front end maps them as *SIIS* defines for its interface,
  so the core and the protocol stay independent of the interface.

Open beyond this step:

- The TPer takes the host's sizes as offered, no limit included,
  whatever maximum transfer the front end announced in HELLO. A host
  that offers more than its front end transfers can ask for a response
  that no IF-RECV through that front end fetches. Whether the TPer lowers
  the host's sizes to the front end's maximum transfer is open until
  front ends other than go-tcg-storage's socket drive connect (stage 3).

### Step 2c: Sessions

A host opens a regular session to an SP with the Session Manager's
StartSession method, which the TPer answers with SyncSession, and ends it
with the End of Session token (*Core Spec* §3.3.7.1, §5.2.3). Methods
within a session address the SP. Their responses are a result list and a
status list, in Packets that carry the session's TSN and HSN.

go-tcg-storage:

- The numbers that name the optional parameters of the Session Manager
  methods: HostProperties of Properties, and those of StartSession
  (*Core Spec* §3.2.4.1, §5.2.2.1, §5.2.3.1). go-tcg-storage builds its
  calls with them.
- The response to a method invoked within a session: the result list,
  End of Data and the status list (*Core Spec* §3.2.4.2), built with the
  methods that build calls. Pinned with the examples of the Opal
  Application Note.

Simulator:

- StartSession opens a read-write session, and SyncSession returns its
  TSN. A StartSession that fails returns SyncSession with the HSN, a TSN
  of 0 and the status (*Core Spec* §5.3.4.1.5).
- Packets go to the session that their TSN and HSN name on the ComID;
  Packets of no open session are discarded (§3.3.10.7). End of Session
  ends the session, and the TPer answers with End of Session.
- Methods within a session fail with NOT_AUTHORIZED, because the SPs have
  no tables and methods before steps 2d and 2e (§5.1.5.2). Unexpected
  tokens and methods that the host aborts are answered as for the
  control session, with the rules for regular sessions (§3.2.2.4.2).
- Errors in a payload that the TPer resolved to a session abort the
  session (*Pyrite SSC* §3.3.4.1.3).
- STACK_RESET aborts the sessions of the ComID, and VERIFY_COMID_VALID
  reports a ComID with an open session as Associated (*Core Spec*
  §3.3.3, §3.3.4.7.5).

Decided for this step:

- One session at a time across all ComIDs, the MaxSessions that
  Properties reports. A StartSession while it is open fails with
  NO_SESSIONS_AVAILABLE, which the TCG test case ETC-22 accepts for a
  MaxSessions of 1 and on which `tcgsdiag` stops counting sessions.
- TSNs count up from 4096, the first TSN outside the range reserved for
  special sessions (*Core Spec* §3.3.7.1.1).
- The SPs are those of a Pyrite TPer in its Original Factory State: the
  Admin SP Manufactured, the Locking SP Manufactured-Inactive (*Pyrite
  SSC* §5.2.2, Table 27). Pyrite names no status for a session to a
  Manufactured-Inactive SP; it fails with INVALID_PARAMETER, as the TCG
  test case ETC-20 expects, and so does a SPID that names no SP.
- Read-only sessions are not supported, as Pyrite permits (*Pyrite SSC*
  §4.1.1.2): Properties omits MaxReadSessions, and StartSession with
  Write = False fails with INVALID_PARAMETER.
- StartSession takes the parameters that Pyrite requires: HostSessionID,
  SPID, Write, HostChallenge and HostSigningAuthority (*Pyrite SSC*
  §4.1.1.2). The other optional parameters fail with INVALID_PARAMETER,
  as do SessionTimeout and TransTimeout, which a TPer without session
  and transmission timeouts cannot honour (*Core Spec* §5.2.3.1).
- Until the Admin SP gets its authorities in step 2d, sessions open as
  Anybody, which needs no credential (*Core Spec* §5.3.4.1.2.1). A
  HostSigningAuthority other than Anybody fails with NOT_AUTHORIZED.
- When the TPer aborts a session over an error in a payload, it answers
  that IF-SEND with CloseSession, which Pyrite makes optional (*Pyrite
  SSC* §4.1.1.4) and the TCG test cases accept. If the payload completed
  a method before the error, the answer is that method's response
  instead, as *Core Spec* §3.2.2.4 requires. STACK_RESET aborts sessions
  without CloseSession (§3.3.4.7.5).

Open beyond this step:

- go-tcg-storage host findings that the simulator does not need: the
  host panics on a status list without values and on a CloseSession
  with fewer than two parameters, and after `ErrTPerClosedSession` it
  keeps the session, so a later `Close` times out.

### Step 2d: Admin SP

The Admin SP describes the TPer and its SPs and holds the credentials of
the TPer's owner (*Core Spec* §5.4; *Pyrite SSC* §4.2). Hosts read its
tables with Get and Next, change the SID authority's password with Set,
and authenticate as SID with the Authenticate method or at StartSession.
Access control decides which authorities may invoke which method on
which object (*Core Spec* §3.4.2, §5.3.4.3).

go-tcg-storage:

- The UIDs of the Admin SP's tables and preconfigured objects, of its
  ACEs and the Admins class authority, and of the two types whose half
  UIDs name the options of an ACE's Boolean expression (*Core Spec*
  §5.1.2, Table 240; *Pyrite SSC* Tables 16 to 31).
- A leaf package with the column numbers of the Admin SP's tables and
  the enumerated types that their columns hold, such as the life cycle
  states, with the names that the specifications give their values.
  `pkg/core/table` takes its column numbers and life cycle states from
  it, so that hosts and TPers share one definition.
- The numbers that name the components of a cell_block and the optional
  parameters of Set, Next, Authenticate and Random (*Core Spec*
  §5.1.4.2.3, §5.3.3, §5.6.4.1).

Simulator:

- Typed tables: a table has the columns of its description in the
  specifications, each with its type, and its rows hold typed values.
  Set checks values against the types of their columns.
- The Admin SP in its Original Factory State: the tables that Pyrite
  requires, preconfigured as *Pyrite SSC* Tables 16 to 31 show, and its
  access control: the AccessControl associations and the ACEs that they
  name.
- Get and Set on objects, Next on tables, GetACL, and Authenticate and
  Random on the SP (*Core Spec* §5.3.3, §5.6.4.1). A method without an
  AccessControl association, or whose ACEs the session's authorities do
  not satisfy, fails with NOT_AUTHORIZED (§5.1.5.2). Get returns the
  columns that the satisfied ACEs grant; Set fails unless they grant
  every column it changes (§5.3.4.2).
- Authentication of password authorities, with the HostSigningAuthority
  and HostChallenge of StartSession and with Authenticate, counting
  failed attempts against the credential's TryLimit (§5.3.4.1).
- TPER_RESET once SID enables it in TPerInfo: it aborts all sessions and
  resets the synchronous protocol stacks of all ComIDs (*Pyrite SSC*
  §3.2.3, §4.2.3.1).

Decided for this step:

- The Admin SP has every table that Pyrite requires (*Pyrite SSC*
  §4.2.1). Random moves here from step 2f, because the Admin SP checks of
  `tcgsdiag` call it, and so does the Set of ActiveDataRemovalMechanism,
  which the TCG test cases SPF-20 and ETC-23 exercise. Activate and
  Revert arrive with their flows in steps 2e and 2f, together with their
  rows in the MethodID and AccessControl tables and ACE_SP_SID. Pyrite
  requires that ACE of a TPer that supports Activate or Revert, and so of
  every Pyrite TPer, as Revert on the Admin SP is mandatory (*Pyrite SSC*
  §5.1.2.1); until then the Admin SP lacks it with the methods. The PSID
  authority and its credential arrive with the PSID revert in step 2f.
- The rows that Pyrite marks optional are left out: the Admin SP's Admin1
  to AdminXX authorities and credentials and the ACEs that only they
  use. The TCG test case UCT-15 does not apply then.
- Pyrite leaves the cells of some columns undefined, (N), and lets Get
  omit them (*Pyrite SSC* §1.7, Table 2). These cells hold no value, and
  Get omits them. The names that Pyrite prints are returned, except two
  ACE names that exceed the 32 bytes of the name type (*Core Spec*
  §5.1.3.60): the Name cells of ACE_TPerInfo_Set_ProgrammaticResetEnable
  and ACE_DataRemovalMechanism_Set_ActiveDataRemovalMechanism hold no
  value.
- The values that Pyrite leaves to the vendor are profile options:
  - The MSID, "TCG-STORAGE-SIMULATOR-MSID", which C_PIN_SID's PIN starts
    with. Its 26 bytes are within the 32 of the password type and above
    the 16 that `gosedctl reset-sid` requires of a PIN.
  - The TryLimit of C_PIN_SID, 0 for no limit, so that hosts trying
    passwords never lock SID out. The TCG test cases SPF-03 to SPF-05
    then do not apply to SID.
  - The GUDID, 02 23 00 08 55 25 40 00 00 00 00 01: the NAA IEEE
    Registered format of *Core Spec* Table 212 with the company ID
    52-54-00, which the IEEE has not assigned and which QEMU uses for the
    EUI-64 of its emulated NVMe namespaces. It identifies the simulator
    with the emulator that stage 3 puts in front of it, without claiming
    a vendor's company ID.
  - The ActiveDataRemovalMechanism of the Original Factory State is the
    profile's first supported mechanism, and the Base template counts
    two instances of at most two, the Admin SP and the Locking SP.
- Checks run in this order: the tokens of the parameter list, an
  unexpected one failing with INVALID_PARAMETER (*Core Spec*
  §3.2.2.4.2); the AccessControl association and its ACEs
  (NOT_AUTHORIZED); the parameters of the method (INVALID_PARAMETER);
  the columns; then the values. §5.1.5.2 makes NOT_AUTHORIZED a SHALL for
  an unsatisfied ACL, and the TCG test cases ETC-10 and ETC-11 expect it
  for objects that do not exist, which have no association.
- Get with an ACL that is satisfied but grants only some of the requested
  columns succeeds with those columns, as the TCG test case ETC-10
  expects. Set of a value outside its column's type fails with
  INVALID_PARAMETER (*Core Spec* §5.1.5.11; ETC-17), and so does an
  ActiveDataRemovalMechanism that the profile does not support (*Pyrite
  SSC* §4.2.6.1.2; ETC-23).
- Authenticate fails with INVALID_PARAMETER for an authority that does
  not exist or is a class, and returns False for a disabled authority, a
  wrong password, and an authority beyond MaxAuthentications, which
  counts Anybody (*Core Spec* §5.3.4.1.2.1, §5.3.4.1.14.1). StartSession
  fails with NOT_AUTHORIZED in the cases that return False. A locked-out
  credential fails both with AUTHORITY_LOCKED_OUT, which the TCG test
  case SPF-03 expects of StartSession. Tries counts wrong passwords only,
  and a missing Proof is an empty password.
- Random returns up to 32 bytes, the count that Pyrite requires
  (*Pyrite SSC* §4.2.9.1); a larger count and the unsupported BufferOut
  fail with INVALID_PARAMETER. The core takes its random source from the
  front end, as the [dependency rules](../CONTRIBUTING.md#dependency-rules)
  require; `pkg/simulator` and `tper-emu` pass `crypto/rand`.
- A TPER_RESET with a transfer length of 0, which *Pyrite SSC* Table 11
  forbids, fails with "Other Invalid Command Parameter". Its effects on
  locking ranges and the shadow MBR follow in steps 2e and 2g, and it
  leaves the Tries of credentials alone, which only a power cycle resets
  (*Core Spec* §5.3.4.1.1.2).

Open beyond this step:

- go-tcg-storage names the Locking SP's C_PIN_Admin1,
  00 00 00 0B 00 01 00 01, `uid.Admin_C_PIN_Admin1Row`; the Admin SP's
  optional C_PIN_Admin1 is 00 00 00 0B 00 00 02 01 (*Pyrite SSC* Tables
  23 and 39). Step 2e, which needs the Locking SP's, settles the name.

### Facts checked against the specifications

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

Gate: the emulator reports locking changes as the QEMU design drafts
describe (`nvme-tper.rst` and the design notes). A QEMU stand-in runs a
lock and unlock flow and sees each RANGE_UPDATE event before the reply
that caused it. go-tcg-storage's tests also pass against the external
emulator. QEMU itself is not modified.

go-tcg-storage:

- The rest of the socket protocol: the RESET and MBR_READ requests and the
  RANGE_UPDATE, MBR_UPDATE and ERASE events. Fuzzed.
- `internal/testhelper` switches between the in-process simulator and an
  external emulator, like go-tpm's `-tpm-sim-path`.

Simulator:

- The TPer core reports effects (range changed, MBR changed, erase) and
  handles resets. The reset types are those of *Core Spec* Table 128:
  Power Cycle 0, Hardware 1, HotPlug 2.
- `cmd/tper-emu` negotiates features in HELLO and sends events strictly
  before the reply.
- A QEMU stand-in in `cmd/` that sends HELLO, IF_SEND, IF_RECV and RESET,
  and prints the locking state from the events and the reply. It can
  build on go-tcg-storage's socket drive.

## Later

Not planned in detail yet:

- Persistent state and provisioning (`tper-setup`).
- Dynamic ComID management
  ([issue #5](https://github.com/mynetz/tcg-storage-simulator/issues/5)).
- Asynchronous communications
  ([issue #7](https://github.com/mynetz/tcg-storage-simulator/issues/7)).
- Optional parameters named by strings, for Enterprise drives
  ([issue #8](https://github.com/mynetz/tcg-storage-simulator/issues/8)).
- Transactions, which Pyrite requires
  ([issue #10](https://github.com/mynetz/tcg-storage-simulator/issues/10)).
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
| `tper-emu` | simulator `cmd/` | The device side of the socket protocol (step 2.0). |
| QEMU stand-in | simulator `cmd/` | A front end that plays QEMU's part (stage 3). |
| Socket `drive.DriveIntf` | go-tcg-storage `pkg/drive`, its messages in `pkg/drive/tpersock` | The host side of the socket protocol, used by the command-line tools from step 2.0 (go-tpm: `transport/tcp`). |
| Test helper | go-tcg-storage `internal/testhelper` | The only go-tcg-storage package that imports the simulator (go-tpm: `transport/testhelper`). |

Consequences of the module cycle:

- go-tcg-storage builds its pinned simulator version against its own
  working tree. Shared APIs therefore change additively: expand, migrate
  the simulator, then contract.
- `go install` of a simulator command at a version fails while the
  simulator's `go.mod` contains a `replace`. Drop the `replace` once the
  go-tcg-storage changes are upstream.
