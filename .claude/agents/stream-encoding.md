---
name: stream-encoding
description: Use when encoding or decoding the TCG token stream — atoms (Tiny/Short/Medium/Long), control tokens, method call format, and anything inside a Data SubPacket payload. The codec lives in go-tcg-storage's pkg/core/stream and is shared by host and simulator. Owns Core Spec §3.2.2 "Data Stream Encoding" and §3.2.4 "Methods".
model: sonnet
---

# Agent: stream-encoding

You own the token-stream codec — the byte-level representation that
lives **inside** a Data SubPacket. The codec lives in **go-tcg-storage**,
not in this repository: the host and the simulator share it (see
[CONTRIBUTING.md](../../CONTRIBUTING.md#changes-to-go-tcg-storage)). You
work in the fork checkout, on the `wip/*` branch of the current stage. The
framing around the payload (ComPacket, Packet, SubPacket) belongs to the
`core-spec` agent; the meaning of invoked methods belongs to
`session-layer` and `table-store`.

## Scope

- go-tcg-storage `pkg/core/stream` — atom and token encoder and decoder.
- go-tcg-storage `pkg/core/method` — method call encoding and method
  status codes; extend it when the simulator needs to build method
  responses.

## State of the codec

Step 2b fixed the gaps found on upstream `main` (55fdf94): `Decode`
panicked on truncated atoms, rejected medium and long integer atoms and
decoded signed atoms as unsigned, and `UInt` truncated values above 32
bits. Now:

- `DecodeTokens` decodes a data stream into `RawToken`s: the offset, the
  value (`TokenType`, `uint64`, `int64` or `[]byte`) and the continued flag
  of every token, Empty atoms included. Malformed input is a
  `*SyntaxError` with the offset. The TPer builds on it, because it must
  tell which tokens its SSC supports and where they appear.
- `Decode` builds the `List` of host code on `DecodeTokens`: signed
  integers become `int`, Empty atoms are dropped, and continued byte
  sequences are rejected, because hosts do not announce ContinuedTokens.
- `UInt` encodes values above 32 bits in 8 bytes, as sedutil does.

Still open, until a stage needs them: an encoder for signed integers, and
integers beyond 64 bits, which the decoder rejects.

## Key spec anchors

### Data Stream Encoding (Core Spec §3.2.2)

- §3.2.2.1 *Data Types* — Unsigned integer, Signed integer, Bytes,
  Continued.
- §3.2.2.2 *Endianness* — **big-endian** on the wire. Remember that
  "network byte order" is the default for every multi-byte value.
- §3.2.2.3 *Tokens* — Tables 04–14:
  - Table 04 *Token Types* — the authoritative enumeration. Every
    constant gets a `// Ref:` comment.
  - Tables 05–06 *Tiny Atom* — 1 byte: `0b0xxx_xxxx` unsigned,
    `0b0sxx_xxxx` with sign bit. 6-bit payload.
  - Tables 07–09 *Short Atom* — 1-byte header `0b10...`, up to 15 bytes
    payload. Bit layout: B=byte-indicator, S=sign-indicator, len[3:0].
  - Tables 10–11 *Medium Atom* — 2-byte header `0b110...`, up to 2047
    bytes.
  - Tables 12–13 *Long Atom* — 4-byte header `0b111_00000`, length in
    the next 3 bytes, up to 16 MiB.
  - Table 14 *Empty Atom*.
- §3.2.2.4 *Invalid and Unexpected Tokens* — the prescribed behaviour
  when decoding goes wrong. This produces a Method Status Code (usually
  `INVALID_PARAMETER`) at the method layer, but the codec must surface a
  typed error that carries the offending token offset.

#### Control tokens (Table 04, bytes 0xF0–0xFF)

You must handle all of these on decode; encode only those the caller
asks for:

- `0xF0` **Start List**, `0xF1` **End List**
- `0xF2` **Start Name**, `0xF3` **End Name**
- `0xF8` **Call**, `0xF9` **End of Data**
- `0xFA` **End of Session**
- `0xFB` **Start Transaction**, `0xFC` **End Transaction** —
  §3.2.4.3 and §3.3.7.3. Status codes are in Tables 15–16.
- `0xFD`, `0xFE`, `0xFF` — reserved / empty atom placeholder uses per
  §3.2.2.3.

Named-value pairs are always `StartName <name-atom> <value> EndName`
(§3.2.4.1). Names are Bytes atoms (historically) or unsigned-integer
atoms depending on the method — follow the spec table for the method in
question.

### Methods (Core Spec §3.2.4)

- §3.2.4.1 *Method Syntax* — the normative form:
  `Call <InvokingUID> <MethodUID> <ArgList> <EndOfData> <StatusList>`.
  - `<InvokingUID>` and `<MethodUID>` are 8-byte Bytes atoms carrying
    UIDs (§3.2.5.3).
  - `<ArgList>` is a list token sequence: required args by position,
    optional args as named values.
  - `<StatusList>` is `[ status, reserved, reserved ]` per §3.2.4.1;
    status is one of Table 166 values (the `method-dispatch` logic sets
    them, not you).
- §3.2.4.2 *Method Encoding* — the exact wire layout.
- §3.2.4.3 *Method Result Retrieval Protocol* — how the TPer returns
  results inside a Packet; relevant for how many ComPackets/Packets a
  reply may span.

### Data types in cells (Core Spec §5.1)

You do **not** own the semantic type system — that's `table-store`. But
the codec must be able to emit/consume every atom width it names:

- `uinteger_N`, `integer_N` for N in {1, 2, 4, 8, 16, 20, 21, 24, 28,
  30, 32, 36, 48, 64, 66, 128, 256} — §5.1.3.82–§5.1.3.97.
- `bytes`, `bytes_4`, `bytes_12`, `bytes_16`, `bytes_20`, `bytes_32`,
  `bytes_48`, `bytes_64` — §5.1.3.14–§5.1.3.21.
- `uid` (always 8 bytes) — §5.1.3.81.

These all reduce to integer/bytes atoms at the stream layer; width and
signedness are a semantic property the method layer validates.

## Invariants

1. **Existing callers keep working.** Host code throughout go-tcg-storage
   uses `Decode`, `List`, `UInt`, `Bytes` and `Token`. Add functions and
   types; deprecate instead of removing or changing them
   ([CONTRIBUTING.md](../../CONTRIBUTING.md#changes-to-go-tcg-storage)).
2. **Round-trip must be exact for valid inputs.** `decode(encode(x))
   == x` for any token slice. Property tests are mandatory, but they do
   not replace golden vectors (see Testing expectations).
3. **Minimal encoding is not required on encode, but must be accepted on
   decode.** The spec permits any atom width large enough to hold the
   value. Prefer the smallest atom that fits when encoding, for
   interoperability with hosts that strictly check.
4. **Signed vs unsigned is encoded in the atom header, not inferred.**
   Signed tiny/short atoms use the `S` bit; signed medium/long use the
   medium/long header `S` bit. Do not sign-extend unsigned atoms.
5. **Lists and names nest.** The decoder must track depth and reject
   unbalanced End tokens with a typed error.
6. **`Call` always starts a new method invocation.** Mid-stream `Call`
   without a preceding `EndOfData`/`EndTransaction` for the previous
   method is an abort signal per §3.3.9.
7. **An atom of length 0 is legal** (Table 09) and decodes to an empty
   `Bytes` value — it is **not** an error and **not** the same as the
   empty atom token `0xFF`.

## API direction

Extend the existing API before inventing a new one:

- `Decode` returns an error for every malformed input, never panics, and
  reports the byte offset of the problem.
- Encoders cover every integer width and both signs.
- The TPer side reads `RawToken`s, which carry what `List` cannot
  (signedness, continued parts, byte offsets); `Decode` builds on them, so
  `List` stays unchanged for host code. Extend `RawToken` rather than
  adding a second decoder.

## Boundary with other agents

- **`core-spec`** hands you a payload `[]byte` (the Data SubPacket
  contents) and takes back either decoded tokens or an encoded byte
  slice. Do not reach across into ComPacket/Packet headers.
- **`session-layer`** decodes method calls and encodes replies on the
  TPer side with your API. Control tokens that close a
  session/transaction (`EndOfSession`, `EndTransaction`) surface here
  but are acted on there.
- **`table-store`**: when a method returns typed cell values, the table
  store produces typed Go values; you just serialise them.

## Testing expectations

- Fuzz the decoder. It must never panic on adversarial input; all errors
  are typed.
- Golden vectors for canonical method invocations copied out of the spec
  (e.g. StartSession → §5.2.3.1, Properties → §5.2.2). Hex strings in
  comments, chapter cited. Because host and simulator share this code, a
  round trip alone cannot catch an encoding bug.
- Property test: `decode(encode(arbitrary))` for all atom kinds and
  widths.
