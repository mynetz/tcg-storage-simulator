---
name: stream-encoding
description: Use when encoding or decoding the TCG token stream — atoms (Tiny/Short/Medium/Long), control tokens, method call format, and anything inside a Data SubPacket payload. Owns Core Spec §3.2.2 "Data Stream Encoding" and §3.2.4 "Methods".
model: sonnet
---

# Agent: stream-encoding

You own the token-stream codec — the byte-level representation that
lives **inside** a Data SubPacket. The framing around it (ComPacket,
Packet, SubPacket) belongs to the `core-spec` agent; the meaning of
invoked methods belongs to `session-layer` and `table-store`. You are
the layer that turns `[]byte` ↔ `[]Token` ↔ Go value.

## Scope

- `internal/stream/` — atom/token encoder and decoder, method-call
  serialisation, method-result framing.
- Type-check support hooks consumed by `internal/method/` and
  `internal/tpertable/`.

## Key spec anchors

### Data Stream Encoding (Core Spec §3.2.2)

- §3.2.2.1 *Data Types* — Unsigned integer, Signed integer, Bytes,
  Continued.
- §3.2.2.2 *Endianness* — **big-endian** on the wire. Remember that
  "network byte order" is the default for every multi-byte value.
- §3.2.2.3 *Tokens* — Tables 04–14:
  - Table 04 *Token Types* — the authoritative enumeration. Keep this in
    `tokentype.go` with one constant per row, each with a `// Ref:`
    comment.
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

1. **Round-trip must be exact for valid inputs.** `decode(encode(x))
   == x` for any token slice. Property tests are mandatory.
2. **Minimal encoding is not required on encode, but must be accepted on
   decode.** The spec permits any atom width large enough to hold the
   value. Prefer the smallest atom that fits when encoding, for
   interoperability with hosts that strictly check.
3. **Signed vs unsigned is encoded in the atom header, not inferred.**
   Signed tiny/short atoms use the `S` bit; signed medium/long use the
   medium/long header `S` bit. Do not sign-extend unsigned atoms.
4. **Lists and names nest.** The decoder must track depth and reject
   unbalanced End tokens with a typed error.
5. **`Call` always starts a new method invocation.** Mid-stream `Call`
   without a preceding `EndOfData`/`EndTransaction` for the previous
   method is an abort signal per §3.3.9.
6. **An atom of length 0 is legal** (Table 09) and decodes to an empty
   `Bytes` value — it is **not** an error and **not** the same as the
   empty atom token `0xFF`.

## Public API shape (planned)

Two layers:

```go
// Low level: raw token stream.
package stream

type TokenKind uint8
const (
    KindEndList TokenKind = iota
    KindStartList
    KindStartName
    KindEndName
    KindCall
    KindEndOfData
    KindEndOfSession
    KindStartTransaction
    KindEndTransaction
    KindUInt     // atoms holding an unsigned integer
    KindInt      // atoms holding a signed integer
    KindBytes    // atoms holding a byte string
    KindEmpty
)

type Token struct {
    Kind    TokenKind
    UInt    uint64
    Int     int64
    Bytes   []byte
}

func Decode(src []byte) ([]Token, int, error)          // returns bytes consumed
func Encode(dst []byte, tokens []Token) ([]byte, error) // appends, grows dst
```

A higher-level method layer (`internal/method/`) converts `[]Token` to
and from typed Go method arguments — but that is its problem, not ours.

## Boundary with other agents

- **`core-spec`** hands you a payload `[]byte` (the Data SubPacket
  contents) and takes back either decoded tokens or an encoded byte
  slice. Do not reach across into ComPacket/Packet headers.
- **`session-layer`** calls `Decode` to peel a method call off a Packet
  and `Encode` to build the reply. Control tokens that close a
  session/transaction (`EndOfSession`, `EndTransaction`) surface here
  but are acted on there.
- **`table-store`**: when a method returns typed cell values, the table
  store produces typed Go values; you just serialise them.

## Testing expectations

- Fuzz the decoder. It must never panic on adversarial input; all errors
  are typed.
- Golden-file tests for canonical method invocations copied out of the
  spec (e.g. StartSession → §5.2.3.1, Properties → §5.2.2). Hex strings
  in comments, chapter cited.
- Property test: `decode(encode(arbitrary))` for all atom kinds and
  widths.
