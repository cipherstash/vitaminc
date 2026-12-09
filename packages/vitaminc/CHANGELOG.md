
## [0.10.1] - 2026-12-09

## [0.10.0] - 2026-11-19

### Breaking

- **Breaking:** this crate re-exports crates that have breaking changes in 0.10.0.
  Those crates are `aead`, `normalize`, `ore`, and `protected`.
  Before you upgrade, read the 0.10.0 changelog of each crate you use.

### Features

- With both the `prf` and `ore` features, `vitaminc::ore::SchemeVisitor` is now available.
  The `prf` feature now enables the `prf` feature of `vitaminc-ore`.

## [0.9.1] - 2026-11-06

## [0.9.0] - 2026-11-04

### Breaking

- **Breaking:** the crate now needs Rust 1.89 or later.
  Version 0.8.1 needed Rust 1.88.
  The `aws-kms` feature still needs Rust 1.94.1 or later.
- **Breaking:** this crate re-exports crates that have breaking changes in 0.9.0.
  Those crates include `protected`, `aead`, `permutation`, and `password`.
  Before you upgrade, read the 0.9.0 changelog of each crate you use.

### Features

- The new `password` feature exposes `vitaminc-password` as `vitaminc::password`.
  The feature also enables the `protected` and `random` features.

### Documentation

- The README is rewritten in plain language.
  The README helps you choose a crate and install it.
  The README has examples for protecting secrets, generating passwords, and encrypting a value in its context.
  Another example keeps a long-lived key in locked memory.
  Continuous integration compiles and runs every example.

## [0.8.1] - 2026-10-26

## [0.8.0] - 2026-10-21

## [0.7.0] - 2026-10-20

## [0.6.1] - 2026-10-18

## [0.6.0] - 2026-10-17

### Breaking

- **Breaking:** the crate now declares a minimum supported Rust version of 1.88. 0.5.1 declared none. The `aws-kms` feature needs Rust 1.94.1, because `vitaminc-kms` carries the AWS SDK's floor.

### Features

- New `normalize` feature, which re-exports `vitaminc-normalize` as `vitaminc::normalize` (normalized equality terms for the plaintext data model). It also turns on the `aead` feature. With `prf` enabled as well, it turns on `vitaminc-prf`'s `normalize` feature, so `vitaminc::prf::EqualityTerm` is available and `vitaminc::normalize::Normalized` implements `vitaminc::prf::PrfValue`.
- New `ore` feature, which re-exports `vitaminc-ore` as `vitaminc::ore` (order terms for the plaintext data model). It turns on `normalize`.

## [0.5.1] - 2026-10-05

## [0.5.0] - 2026-09-20

### Breaking

- **Breaking:** one canonical context encoding shared by AAD and PRF derivations

### Documentation

- show the typed context in the Element example, not the raw-byte escape hatch

## [0.4.0] - 2026-09-12

## [0.3.0] - 2026-09-07

## [0.2.0] - 2026-09-03

### Features

- Structured PRF support: the `prf` feature exposes `vitaminc-prf` and the `vitaminc-hmac` HMAC-SHA256 backend, and works standalone without other features.

### Fixes

- PRF keys must be full strength — keys shorter than 32 bytes are rejected.

### Documentation

- READMEs and rustdoc corrected (fabricated APIs, stale claims); SECURITY.md added.




### Refactoring

- normalize vitaminc re-exports to module aliases


### Fixes

- suppress unused_results lint in OpaqueDebug generated code

### Miscellaneous

- release v0.1.0-pre4.1


### Fixes

- suppress unused_results lint in OpaqueDebug generated code
