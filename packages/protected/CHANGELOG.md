
## [0.10.1] - 2026-12-09

## [0.10.0] - 2026-11-19

### Breaking

- **Breaking:** `str`, `Cow<str>`, and `[u8; N]` no longer implement `AsProtectedRef`.
  These types do not wipe their values.
  So a `ProtectedRef` borrowed from one of them broke the promise of `ProtectedRef`, that the owner wipes the value.
  The 0.9.1 changelog listed this as a bug, and issue #600 tracked it.
  To lend text, put it in a `Protected<String>`.
  Then narrow the borrow to `str` with `as_deref`, or to `[u8]` with `as_ref_of`.
  To lend an array, put it in a `Protected<[u8; N]>`.
  Now only these types lend a `ProtectedRef`:

  - `Protected`, and the `Equatable` and `Exportable` wrappers around it
  - `Locked`
  - `Buffer`

### Features

- You can now compare two `Equatable<Protected<Vec<u8>>>` values with `==`.
  In 0.9.1, the comparison did not compile, because `Vec<u8>` did not implement `ConstantTimeEq`.
  The comparison runs in constant time for vectors of the same length.
  Two vectors of different lengths compare as unequal straight away, so the comparison does not hide the length.

### Fixes

- The constant-time comparison of byte slices and arrays now goes through the optimisation barriers of the `subtle` crate.
  The barriers make it less likely that the compiler adds an early exit.
  As in `subtle`, this is a best effort, not a guarantee.

## [0.9.1] - 2026-11-06

### Features

- A `Buffer` now lends its bytes as a `ProtectedRef<[u8]>`, through `AsProtectedRef`.
  A function that takes a `ProtectedRef<[u8]>` accepts a `Buffer` directly.
  You no longer need to call `risky_ref` to pass the bytes on.
  The `Buffer` still wipes its bytes when it is dropped.
- A finished `Buffer` now moves into a `Protected<Vec<u8>>`, through `From`.
  Call `.into()` on the `Buffer`.
  The bytes move without a copy. You do not need to call `risky_unwrap`.
  The `Protected` wipes the bytes when it is dropped, one byte per store.
  A `Buffer` wipes 16 bytes per store, and wipes each allocation that it outgrows.
  A `Protected<Vec<u8>>` that grows later does not wipe the allocation it leaves.
  So move the bytes only when they are finished.
- The new `ProtectedRef::as_deref` method narrows a protected borrow through `Deref`.
  A `ProtectedRef<Vec<u8>>` becomes a `ProtectedRef<[u8]>`.
  A `ProtectedRef<String>` becomes a `ProtectedRef<str>`.
  Nothing is copied. The owner of the value still wipes it.
- The new `ProtectedRef::as_ref_of` method narrows a protected borrow through `AsRef`.
  A `ProtectedRef<[u8; N]>` becomes a `ProtectedRef<[u8]>`.
  An array does not implement `Deref`, so `as_deref` cannot narrow it.
  Name the target type when nothing else in your code names it.
  With both methods, a `Protected`, `Equatable`, or `Locked` value of any byte type reaches a function that takes a `ProtectedRef<[u8]>`, without a copy.

### Documentation

- The `ProtectedRef` documentation now states what the type guarantees.
  The type that lends a `ProtectedRef` stores the value.
  When that type is dropped, it runs the value's `Zeroize` implementation.
  The borrow is wiped as far as that implementation reaches.
  For `Vec`, `String`, `Box`, and arrays, that is the whole value.
  The 0.9.0 changelog said that a `ProtectedRef` does not guarantee a wipe.
  That statement described a bug, not the design.

### What is not guaranteed

- A `str`, `[u8; N]`, or `Cow<str>` can still lend a `ProtectedRef`.
  Those types still do not wipe their values.
  That behaviour is a bug. Issue #600 tracks its fix.
  A later release will remove those three implementations.
  To prepare, put the value in a `Protected` first, and lend from that.

## [0.9.0] - 2026-11-04

### Breaking

- **Breaking:** `Usage<T, S>` no longer implements `AsProtectedRef`.
  A scoped value can no longer reach code that ignores its scope by mistake.
  Code that ignores scope includes `zip_ref`, `update_with_ref`, and encryption.
  To reach the value on purpose, call `Controlled::risky_ref`.
  `Protected` still lends a `ProtectedRef`.
  `Equatable` and `Exportable` also lend a `ProtectedRef` when the type they wrap lends one.
- **Breaking:** `str` and `Cow<str>` now lend both `ProtectedRef<'_, str>` and `ProtectedRef<'_, [u8]>`.
  If nothing else in your code fixes the type, `s.as_protected_ref()` needs a type annotation.
  Choose `str` to seal the string as text.
  Text decrypts as a `String`.
  Choose `[u8]` to seal the string as bytes.
- **Breaking:** the crate now needs Rust 1.89 or later.
  Version 0.8.1 needed Rust 1.88.

### Features

- The new `Buffer` type contains secret output bytes.
  A `Buffer` wipes each allocation that it outgrows.
  A `Buffer` also wipes its bytes when it is dropped.
  `Buffer` is a `Controlled` type, so you use it like this:

  - To read the bytes, call `risky_ref`.
  - To take the `Vec<u8>` out of the `Buffer`, call `risky_unwrap`.
  - To change bytes in place, call `overwrite`.

  `Buffer` does not implement `Clone`, `PartialEq`, or `Deref`.
  The `Debug` output of a `Buffer` is redacted.
  The frame and blob writers in `vitaminc-aead` and `vitaminc-aead-frame` return a `Buffer`.
- The new `ProtectedRef::risky_ref` method reads a value through a protected borrow, on purpose.
  The method gives the same access as `Controlled::risky_ref` gives on the owner of the value.

### Performance

- `Locked` regions and `Buffer` are now wiped 16 bytes per volatile store, not 1 byte.
  The wiping guarantee is unchanged.

### What is not guaranteed

- A `ProtectedRef` does not guarantee that its value is wiped.
  A `str`, `[u8; N]`, or `Cow<str>` can lend a `ProtectedRef`.
  Those types do not wipe their values.
  The documentation in 0.8.1 said otherwise.
- If you pass a borrow of a `Locked` value to a function, the function can read the value outside locked memory.

## [0.8.1] - 2026-10-26

## [0.8.0] - 2026-10-21

## [0.7.0] - 2026-10-20

## [0.6.1] - 2026-10-18

## [0.6.0] - 2026-10-17

### Breaking

- **Breaking:** `TimingSafeEq` now has a blanket `impl<T: TimingSafeEq + ?Sized> TimingSafeEq for &T`, which replaces the old `&str` impl. If your crate has its own `impl TimingSafeEq for &YourType` where `YourType: TimingSafeEq`, it now conflicts with the blanket impl and fails to compile. Delete it; the blanket impl provides the same comparison. There is no `&mut T` impl.
- **Breaking:** the crate now declares a minimum supported Rust version of 1.88. 0.5.1 declared none.

### Features

- `TimingSafeEq` is implemented for `bool`, `f32`, `f64` and `str`, and for any `&T` where `T: TimingSafeEq` (so `&[u8]`, `&str` and `&[T; N]` work). `#[derive(TimingSafeEq)]` now accepts borrowed fields such as `&'a [u8]` and fields of these types. Floats compare by bit pattern, not IEEE `==`: a `NaN` equals a `NaN` with the same bits, and `-0.0` does not equal `0.0`. Do not derive std's `PartialOrd` or `Ord` beside `TimingSafeEq` on a type with float fields, since the two disagree on `NaN` and signed zero; nothing warns about this.
- The re-exported `OpaqueDebug` and `TimingSafeEq` derives no longer need a `use` of the trait, work through the `vitaminc` umbrella crate or a renamed dependency, and accept a `crate = "..."` attribute. They also fix several inputs that failed to compile in 0.5.1. See the `vitaminc-protected-derive` 0.6.0 changelog, including one case that now fails to compile.

## [0.5.1] - 2026-10-05

## [0.5.0] - 2026-09-20

### Documentation

- `Locked` says what each backend gives, and `new` what a move can leave behind

### Features

- `Locked<T>`, mlock-backed storage for secrets that outlive a call

### Fixes

- a `Locked` region is wiped on every release and holds a `T` before it is one
- `Locked` applies each protection independently and wipes storage as bytes
- a `Locked` value knows which process holds its lock
- `Locked` relocks every protection, zeroizes `T` before dropping it, and survives a local review
- a process that cannot track forks says so on every `Locked` value

## [0.4.0] - 2026-09-12

## [0.3.0] - 2026-09-07

### Breaking

- **Breaking:** rename `IsEmpty` to `MaybeEmpty`

### Documentation

- scope the Usage wipe claim to fields that carry drop glue
- stop describing map as an escape hatch
- spell out what `NonEmpty::with` does not do for the tail

### Features

- `NonEmpty::with` and `From<integer>` for `NonEmpty`
- keep `IsEmpty` as a deprecated alias for `MaybeEmpty`

### Fixes

- bound `NonEmpty::with` on `MaybeEmpty` and document its shape
- lift the `MaybeEmpty` bound from `with`'s tail; mark constructors `#[must_use]`

## [0.2.0] - 2026-09-03

### Breaking

- **Breaking:** Controlled types (`Protected`, `Equatable`, `Exportable`) now zeroize their contents on drop, and `Controlled` requires `Zeroize` ([#181](https://github.com/cipherstash/vitaminc/pull/181)). Payload types and custom `Controlled` impls must implement `Zeroize`.

### Features

- `NonEmpty` wrapper proves a context non-empty once, at construction; the `nonempty!` macro accepts byte strings and wider inputs, and `Cow` emptiness is judged generically.

### Fixes

- `ProtectedDigest` secret lifecycle hardened: digest state must implement `ZeroizeOnDrop`, and outputs write directly into protected or explicitly public destinations.

### Documentation

- READMEs and rustdoc corrected (fabricated APIs, stale claims); SECURITY.md added.

### Security

- require `ProtectedDigest` state to implement `ZeroizeOnDrop`
- write digest outputs directly into protected or explicitly public destinations

### Breaking changes

- remove return-by-value `ProtectedDigest` finalization helpers
- add explicit public input and output methods to `ProtectedDigest`



### Miscellaneous

- bump digest to 0.11 and sha2 to 0.11

### Style

- apply rustfmt to long array literal in conversions test


### Documentation

- update doctests to show vitaminc::* import paths


### Fixes

- replace bincode with rmp-serde in tests

### Miscellaneous

- bump serde_json from 1.0.145 to 1.0.149
- bump bincode from 1.3.3 to 3.0.0
- bump quickcheck from 1.0.3 to 1.1.0
- bump opaque-debug from 0.3.1 to 0.4.0
- release v0.1.0-pre4.1


### Fixes

- replace bincode with rmp-serde in tests

### Miscellaneous

- bump serde_json from 1.0.145 to 1.0.149
- bump bincode from 1.3.3 to 3.0.0
- bump quickcheck from 1.0.3 to 1.1.0
- bump opaque-debug from 0.3.1 to 0.4.0
