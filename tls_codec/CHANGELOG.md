# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- BREAKING: The `tls_codec_derive` macros now reject enums whose `#[repr(...)]` is not `u8`, `u16`, `u32` or `u64` with a compile error. Other reprs could already not derive `TlsSerialize`/`TlsDeserialize` (`tls_codec` has no impls for them), but deriving only `TlsSize` used to be accepted.
- BREAKING: `U24`'s `TryFrom<usize>` implementation now has the new error type `U24OverflowError` instead of `Error`, and no longer returns `Error::LibraryError` for values that don't fit into 24 bits.
- `U24` implements `Eq` and `Hash`.
- `tls_codec_derive`: a path discriminant (`#[tls_codec(discriminant = "path")]`) no longer requires every later variant to have an explicit discriminant. Only the variant directly after it does; after an integer literal discriminant, implicit discriminants continue from that literal.

### Fixed
- Sums of serialized lengths (`Size` of composed types, including derived impls) now saturate at `usize::MAX` on 64-bit targets too. `Size` counts aliased data once per reference, so such a sum can overflow; it used to panic in debug builds and give a wrong length in release builds. An oversized length is then rejected by the length-field checks.
- With the `mls` feature, `DeserializeBytes` of variable-length vectors now rejects length prefixes of 2^30 or more (RFC 9420, 2.1.2), as `Deserialize` already did.
- Serializing a `TlsVecU*` / `TlsByteVecU*` whose content does not fit its length field now returns `Error::InvalidVectorLength` in debug builds too, instead of panicking on a `debug_assert!`.
- Serializing a `TlsVecU*` / `SecretTlsVecU*` / `TlsSliceU*` whose elements write a different number of bytes than their `tls_serialized_len` now returns `Error::EncodingError` in debug builds too, instead of panicking on a `debug_assert_eq!`.
- `tls_codec_derive`: derived `Serialize` / `SerializeBytes` check the serialized length on 64-bit targets too: a saturated `Size` (see above) is `Error::InvalidVectorLength`, and so is a struct's `SerializeBytes` length above `isize::MAX`, which used to panic in `Vec::with_capacity` ("capacity overflow").
- Deserializing a `TlsVarInt` (and the variable-length vectors) from a `std::io::Read` now retries a read of the first byte that fails with `ErrorKind::Interrupted`, instead of returning an error.
- I/O errors while writing the output of `Serialize::tls_serialize` are now reported as `Error::EncodingError` instead of `Error::DecodingError` (or `Error::EndOfStream`).
- Converting an `std::io::Error` into an `Error` no longer formats the I/O error with `Debug`, only its `ErrorKind`. The `Debug` impl of a custom error payload is foreign code, which could panic during the conversion.
- `tls_codec_derive`: an implicit enum discriminant following a variant whose discriminant is the largest value of the repr (e.g. `255` for `#[repr(u8)]`) is now a compile error pointing at that variant. Previously the counter could wrap around to 0, giving two variants the same discriminant.
- `tls_codec_derive`: raw identifiers (`r#type`) as enum variant names, or as field names with `TlsDeserializeBytes`, now give a compile error instead of panicking inside the macro.
- `tls_codec_derive`: literal and implicit discriminants that do not fit the enum's repr are now reported at the offending variant during macro expansion, instead of as a failed constant evaluation pointing at the derive.
- `tls_codec_derive`: path discriminants (`#[tls_codec(discriminant = "path")]`) that do not fit the repr still fail during constant evaluation, but the error now names the path and repr and points at the attribute's string literal instead of the derive.
- `tls_codec_derive`: with the `conditional_deserialization` feature, the derives no longer rewrite a struct's own generic parameters named or containing `IS_DESERIALIZABLE` (e.g. `IS_DESERIALIZABLE_T` became `true_T`). The const generic parameter added by `#[conditionally_deserializable]` is now named `__TLS_CODEC_IS_DESERIALIZABLE`.
- `tls_codec_derive`: enum variants with the same discriminant (explicit, implicit or via a path) are now a compile error. Previously deserialization always picked the first of them, so the others decoded as that variant.

## 0.5.0

- BREAKING: Rename `SerializeBytes::tls_serialize` to `SerializeBytes::tls_serialize_bytes` to resolve a method-name collision with `Serialize::tls_serialize` (this matches the existing `DeserializeBytes::tls_deserialize_bytes` convention). Any type using `#[tls_codec(with = "...")]` together with `TlsSerializeBytes` must rename its module's `tls_serialize` function to `tls_serialize_bytes` accordingly.
- [#2351](https://github.com/RustCrypto/formats/pull/2351): Implement `Size`, `SerializeBytes`, and `DeserializeBytes` for `String` (and `Size`/`SerializeBytes` for `str` / `&str`), encoding the UTF-8 bytes as a `VLByteVec`. Also implement `SerializeBytes` for `ContentLength` and `VLByteSlice`.
- [#2322](https://github.com/RustCrypto/formats/pull/2322): Add `VLByteVec` and `SecretVLByteVec`, which are `#[serde(transparent)]` wrappers serializing via `serde_bytes`. They produce a much more compact representation in `serde` formats that distinguish byte arrays from sequences of `u8` (e.g. CBOR, MessagePack, bincode). Their `serde` output is not compatible with `VLBytes` / `SecretVLBytes`, but their `Deserialize` impls are backwards-compatible: in self-describing `serde` formats they also accept the legacy `VLBytes` / `SecretVLBytes` encoding (a struct with a `vec` field containing a sequence of `u8`). `VLBytes` and `SecretVLBytes` will be deprecated in future in favour of `VLByteVec` and `SecretVLByteVec`.
- [#1656](https://github.com/RustCrypto/formats/pull/1656) Add `TlsVarInt` type for variable-length integers.

### Changed
- Bumped minimum dependency versions: `zeroize` 1.8 → 1.9, `serde` 1.0.184 → 1.0.228, `serde_bytes` 0.11.17 → 0.11.19.

### Fixed
- [#2348](https://github.com/RustCrypto/formats/pull/2348) Use `write_all` everywhere instead of write to prevent partial writes from going undetected. The `Error::InvalidWriteLength` variant is deprecated as it is no longer returned.
- [#2365](https://github.com/RustCrypto/formats/pull/2365) Element-vector deserialization (`Vec<T>`, `TlsVecU*<T>`, `SecretTlsVecU*<T>`), for both the `Deserialize` (`std::io::Read`) and `DeserializeBytes` implementations, now measures actual byte consumption instead of relying on `tls_serialized_len()` and enforces the declared length exactly. This makes the two implementations agree for non-canonical inner encodings (e.g. non-minimal varint lengths) and rejects input whose elements overshoot the declared vector boundary.
  - Element vectors now reject zero-length elements that would otherwise never advance the read cursor, preventing an infinite loop and unbounded allocation on malicious input.
  - `DeserializeBytes` for `TlsByteVecU*` now uses `checked_add` when computing the content range, returning `Error::InvalidVectorLength` instead of overflowing `usize` on targets where the length field is as wide as the pointer width. (The `VLBytes` / `VLByteVec` deserialization paths were unaffected: the byte-slice path slices via `get(..length)` and the `Read` path bounds allocation via `isize::MAX`, so neither computes an overflowing sum.)
  - Read-based byte-vector deserialization (`TlsByteVecU*`, `VLBytes`, `VLByteVec`) no longer eagerly allocates a buffer sized by the untrusted length field, avoiding large allocations from bogus length prefixes. The `serde` `Deserialize` for `VLByteVec` / `SecretVLByteVec` likewise caps the initial allocation derived from an untrusted `size_hint`.
  - Allocation sites now reject capacities exceeding `isize::MAX` (returning `Error::InvalidVectorLength`) instead of panicking in `Vec::with_capacity`; reachable on 32-bit targets.
  - Fixed swapped doc comments on the `Deserializable*` / `Undeserializable*` type aliases generated by `#[conditionally_deserializable]`.
  - Avoid potential overflows when summing serialized lengths. On 32-bit targets, serialization (including `tls_codec_derive`-generated `Size` impls) can now return `Error::InvalidVectorLength` where the length sum previously wrapped `usize` and produced a truncated, mismatched length prefix on the wire.

## 0.4.2

- [#1628](https://github.com/RustCrypto/formats/pull/1628) Bump MSRV to 1.74

## 0.4.1

- [#1284](https://github.com/RustCrypto/formats/pull/1284): implement `U24`. A `U24` integer type can be used for length encoding in three bytes.
- [#1159](https://github.com/RustCrypto/formats/pull/1159): Read and write all available data in `VLBytes`. Before this change the read or write may have failed when it couldn't be read/written all at once.
- [#1330](https://github.com/RustCrypto/formats/pull/1330): Introduce helper macro for conditional deserialization. This change introduces the `#[tls_codec(cd_field)]` macro. It can be used alongside the `#[conditionally_deserializable]` macro to mark fields that are also conditionally deserializable and that internally need to have the const generic added.

## 0.4.0

### Changed

- [#1251](https://github.com/RustCrypto/formats/pull/1251): Add `_bytes` suffix to function names in the `DeserializeBytes` trait to avoid collisions with function names in the `Deserialize` trait
- [#1135](https://github.com/RustCrypto/formats/pull/1135): `no_std` support for the derive crate. This requires the `std` feature to be enabled when using derive with `Serialize` and `Deserialize`.

### Removed

- [#1251](https://github.com/RustCrypto/formats/pull/1251): Remove the `tls_deserialize_bytes` function from the `Deserialize` trait
