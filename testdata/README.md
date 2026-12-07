# Value conformance corpus

`value-conformance.json` contains the shared vectors that Rust and Node check in this repository.
The Go codec and WASM encryption guest have been removed.
The Go SDK's codecs are now maintained in `cipherstash/stack`.

`vitaminc-aead`'s scalar tag table and leaf codec define the payload bytes (ADR 0001 section 3).
Fixed-width integers and float bits are little-endian.
Dates count days from CE, and timestamps contain seconds plus nanoseconds.
Decimals retain their flags and 96-bit coefficient.
A logical type with no tag of its own uses the `0xF3` envelope (id, one-byte parameter, physical scalar).

## Sections

| Section                | Rust | Node | What it pins                                                     |
| ---------------------- | ---- | ---- | ---------------------------------------------------------------- |
| `vectors`              | yes  | yes  | A valid value: decodes to the host value, encodes back to the bytes |
| `normalized`           | yes  | yes  | A valid value that reads back as a different canonical value       |
| `malformed`            | yes  | yes  | Bytes every decoder must refuse                                  |
| `ciphertext_malformed` | yes  | no   | Ciphertext transport bytes the codec must refuse                  |
| `leaf_type_aad`        | yes  | no   | The `LeafTypeAad` context bytes for a (base, kind, logical) triple  |

Node has no ciphertext transport codec or `LeafTypeAad` API, so Rust alone checks those two sections here.
Every language that has the code a new section describes must consume that section.
Keep the table current: it records which consumers in this repository check each section.

## Fields

Every row has a `name`. A row that follows an ADR 0001 rule states it in a
`rule` field, so a failing vector says which rule it pins.

`vectors`: `kind`, `value` and the hexadecimal `transport` bytes. Integer and
decimal values are strings to avoid JSON number rounding. Bytes are
hexadecimal. A timestamp row may carry a `unit` (`seconds`, `millis`,
`micros`; nanoseconds is the shorthand tag); `js_date` selects a native
JavaScript Date, and other timestamps keep their nanoseconds in a wrapper,
spelled RFC 3339. Dates and timestamps cover jiff's range, years -9999 to
9999, in every binding, and a negative year is a sign and six digits
(`-000005-03-01`), as jiff and JavaScript write it. An `unknown` kind
carries `{id, param, kind, value}` for the envelope's physical scalar.

`normalized`: as `vectors`, plus `reencode` (the canonical bytes every
language writes back) and `reencode_value` (the host value it reads as).

`ciphertext_malformed`: `transport` bytes of a ciphertext tree.

`leaf_type_aad`: `base`, `kind` (the physical kind), an optional `logical`
`{id, param}`, and the `context` bytes; its `rule` spells out the encoding so
another language can build the bytes from the corpus alone.

## Host projections

Rust re-encodes every valid vector byte for byte. A host language whose
value model cannot hold a vector as it is says so in an explicit field rather
than skipping the row:

- `js_reencode`: Node has two projections.
  A Float32 becomes a Number and re-encodes as Float64.
  A timestamp that is a whole number of milliseconds is read as a `Date` and re-encodes as the `Timestamp(Millis)` envelope.
  A finer timestamp is read as a `VcTimestamp` and re-encodes in the nanosecond shorthand.
  Changing the timestamp unit is safe because `LeafTypeAad` binds the kind and logical id but not the unit.
  Equality terms put every unit in one timestamp domain.
- `go_reencode`: retained metadata for the removed Go consumer, with no test consumer in this repository.
  The field records two projections: `undefined` to null, and timestamp envelopes to the nanosecond shorthand.
  The Go decoder read `undefined` as nil and timestamps in seconds, milliseconds, or microseconds as `time.Time`.
  Changing the timestamp unit is safe for the same reason as Node's timestamp projection.
- `js: "refused"`: Node has no value for this row and refuses it.
  The `unknown-logical` envelope is a Node limitation tracked in #446, not a rule of the format.
  Rust reads and re-encodes it unchanged.

New vectors state any additional projection the same way.

## How each language checks a vector

Rust and Node each build the expected host value from `kind` and `value` without their transport decoder.
Both check that decoding the bytes gives that value, and encoding that value gives the bytes.
A bug that decodes and encodes symmetrically wrong therefore still fails.
Adding a kind means teaching each language's `expected` helper to build it.

The Go differential fuzz targets were removed with the bindings; no fuzz targets remain in this repository.
The port to the stack Go guest is tracked in [cipherstash/stack#2004](https://github.com/cipherstash/stack/issues/2004).

These are the scalar/value-level vectors needed by #375 and #414. The wider
#332 cross-language ciphertext, guest-object and SDK corpus remains separate
work.
