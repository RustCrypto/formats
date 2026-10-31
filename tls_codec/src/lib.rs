#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![warn(
    clippy::mod_module_files,
    clippy::unwrap_used,
    rust_2018_idioms,
    unused_lifetimes
)]

//! ## Usage
//!
//! ```
//! # #[cfg(feature = "std")]
//! # {
//! use tls_codec::{TlsVecU8, Serialize, Deserialize};
//! let mut b = &[1u8, 4, 77, 88, 1, 99] as &[u8];
//!
//! let a = u8::tls_deserialize(&mut b).expect("Unable to tls_deserialize");
//! assert_eq!(1, a);
//! println!("b: {:?}", b);
//! let v = TlsVecU8::<u8>::tls_deserialize(&mut b).expect("Unable to tls_deserialize");
//! assert_eq!(&[77, 88, 1, 99], v.as_slice());
//! # }
//! ```

#[macro_use]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::{string::String, vec::Vec};
use core::fmt::{self, Display};
#[cfg(feature = "std")]
use std::io::{Read, Write};

mod arrays;
mod primitives;
mod quic_vec;
#[cfg(hax)]
pub mod spec;
mod string;
mod tls_vec;
mod varint;

pub use tls_vec::{
    SecretTlsVecU8, SecretTlsVecU16, SecretTlsVecU24, SecretTlsVecU32, TlsByteSliceU8,
    TlsByteSliceU16, TlsByteSliceU24, TlsByteSliceU32, TlsByteVecU8, TlsByteVecU16, TlsByteVecU24,
    TlsByteVecU32, TlsSliceU8, TlsSliceU16, TlsSliceU24, TlsSliceU32, TlsVecU8, TlsVecU16,
    TlsVecU24, TlsVecU32,
};

#[cfg(feature = "std")]
#[cfg_attr(feature = "future_deprecations", allow(deprecated))]
pub use quic_vec::SecretVLBytes;
#[cfg_attr(feature = "future_deprecations", allow(deprecated))]
pub use quic_vec::VLBytes;
#[cfg(feature = "std")]
pub use quic_vec::{SecretVLByteVec, rw as vlen};
pub use quic_vec::{VLByteSlice, VLByteVec};

#[cfg(feature = "derive")]
pub use tls_codec_derive::{
    TlsDeserialize, TlsDeserializeBytes, TlsSerialize, TlsSerializeBytes, TlsSize,
};

#[cfg(feature = "conditional_deserialization")]
pub use tls_codec_derive::conditionally_deserializable;

pub use varint::TlsVarInt;

/// Errors that are thrown by this crate.
#[derive(Debug, Eq, PartialEq, Clone)]
pub enum Error {
    /// An error occurred during encoding.
    EncodingError(String),

    /// The length of a vector is invalid.
    InvalidVectorLength,

    /// Error writing everything out.
    ///
    /// **Deprecated:** This error variant is not returned anymore and only kept to avoid breaking
    /// existing code.
    InvalidWriteLength(String),

    /// Invalid input when trying to decode a primitive integer.
    InvalidInput,

    /// An error occurred during decoding.
    DecodingError(String),

    /// Reached the end of a byte stream.
    EndOfStream,

    /// Found unexpected data after deserializing.
    TrailingData,

    /// An unknown value in an enum.
    /// The application might not want to treat this as an error because it is
    /// only an unknown value, not an invalid value.
    UnknownValue(u64),

    /// An internal library error that indicates a bug.
    LibraryError,
}

impl core::error::Error for Error {}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_fmt(format_args!("{self:?}"))
    }
}

/// Converts an error from reading the input of a deserialization.
///
/// Errors from writing the output of a serialization are not converted with
/// this impl; this crate reports them as [`Error::EncodingError`].
///
/// Only the [`std::io::ErrorKind`] of `e` is formatted: the `Debug` impl of a
/// custom error payload is foreign code that may panic.
#[cfg(feature = "std")]
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::UnexpectedEof => Self::EndOfStream,
            kind => Self::DecodingError(format!("io error: {kind:?}")),
        }
    }
}

/// Writes all of `bytes` to `writer`, reporting a failure as
/// [`Error::EncodingError`].
///
/// Use this instead of `writer.write_all(bytes)?`, which would go through the
/// `From<std::io::Error>` impl meant for reading and report the failure as an
/// [`Error::DecodingError`] (or as [`Error::EndOfStream`]). As there, only the
/// [`std::io::ErrorKind`] of the failure is formatted.
#[cfg(feature = "std")]
pub(crate) fn write_all<W: std::io::Write + ?Sized>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), Error> {
    writer
        .write_all(bytes)
        .map_err(|e| Error::EncodingError(format!("io error: {:?}", e.kind())))
}

/// Upper bound on an up-front allocation sized from an untrusted length hint, so
/// that a bogus (large) length field can't trigger a huge allocation before any
/// data is read. Callers cap the initial capacity at this value and let the
/// vector grow as data actually arrives.
#[cfg(any(feature = "std", feature = "serde"))]
pub(crate) const MAX_PREALLOC: usize = 4096;

/// Read exactly `len` bytes from `reader` into a freshly allocated vector.
///
/// Unlike `vec![0u8; len]` followed by `read_exact`, this does **not** eagerly
/// allocate `len` bytes up front: the initial allocation is capped so that a
/// bogus (large) length field in untrusted input can't trigger a huge
/// allocation before any bytes are read. The vector grows as data actually
/// arrives.
///
/// Returns [`Error::EndOfStream`] if the reader is exhausted before `len` bytes
/// are read.
#[cfg(feature = "std")]
fn read_bytes_bounded<R: std::io::Read>(reader: &mut R, len: usize) -> Result<Vec<u8>, Error> {
    if len > isize::MAX as usize {
        return Err(Error::InvalidVectorLength);
    }

    // Cap the initial allocation. `read_to_end` grows the vector as data
    // actually arrives, and `Take` bounds the reader to `len` so growth can
    // never exceed the request.
    let mut result = Vec::with_capacity(core::cmp::min(len, MAX_PREALLOC));

    // `read_to_end` reads directly into the vector's spare capacity and retries
    // `ErrorKind::Interrupted` internally, unlike a bare `read` loop.
    reader.take(len as u64).read_to_end(&mut result)?;

    // `Take` caps output at `len`, so a short read means the stream was
    // exhausted early.
    if result.len() != len {
        return Err(Error::EndOfStream);
    }
    Ok(result)
}

/// Adds two serialized-length components, saturating at `usize::MAX`.
///
/// A sum of serialized lengths is not bounded by the addressable memory: `Size`
/// for `&[T]`, `Vec<&[u8]>`, ... counts aliased data once per reference, so a
/// structure of about 1 GiB can describe more than `usize::MAX` bytes even on
/// 64-bit targets. Saturating instead of wrapping keeps an oversized length
/// oversized, so it is subsequently rejected by the length-encoding bounds
/// checks instead of producing a truncated, mismatched length prefix on the
/// wire. One definition on every target.
///
/// Not public API: `pub` only because `tls_codec_derive`'s generated `Size`
/// impls call it, so that the crate's and the derived sums share one
/// definition.
#[doc(hidden)]
#[inline(always)]
pub const fn len_add(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

/// Like [`len_add`], but for contexts that can surface an error: an overflow
/// becomes [`Error::InvalidVectorLength`], so a wrapped, too-small length is
/// never written to the wire. One definition on every target.
#[inline(always)]
pub(crate) fn checked_len_add(a: usize, b: usize) -> Result<usize, Error> {
    a.checked_add(b).ok_or(Error::InvalidVectorLength)
}

/// The sum of the elements' serialized lengths, with the overflow check of
/// [`checked_len_add`]: the first overflow stops the sum.
// An index loop, not `iter().try_fold(..)`: aeneas translates neither
// `Iterator::try_fold` nor `?` / `return` inside a loop.
#[inline(always)]
pub(crate) fn checked_content_length<T: Size>(elements: &[T]) -> Result<usize, Error> {
    let mut sum = 0usize;
    let mut failure: Option<Error> = None;
    let mut i = 0usize;
    while i < elements.len() {
        match checked_len_add(sum, elements[i].tls_serialized_len()) {
            Ok(s) => sum = s,
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
        i += 1;
    }
    if let Some(e) = failure {
        return Err(e);
    }
    Ok(sum)
}

/// Validates `len` as a [`Vec`] capacity.
///
/// [`Vec::with_capacity`] *panics* when the requested capacity exceeds
/// `isize::MAX`, so anything larger becomes [`Error::InvalidVectorLength`]
/// instead of a panic. Call this at allocation sites — not in the per-element
/// length folds, which use the cheaper [`checked_len_add`].
#[cfg_attr(hax, hax_lib::ensures(|_| true))]
#[inline(always)]
pub(crate) fn checked_capacity(len: usize) -> Result<usize, Error> {
    if len > isize::MAX as usize {
        return Err(Error::InvalidVectorLength);
    }
    Ok(len)
}

/// Adds two length components and validates the result as a [`Vec`] capacity
/// (see [`checked_capacity`]).
///
/// The `saturating_add` collapses a `usize` wrap (possible on narrow targets)
/// into a value the `isize::MAX` check then rejects, so both failure modes are
/// covered by a single check.
#[cfg_attr(hax, hax_lib::ensures(|res| if a.saturating_add(b) <= isize::MAX as usize {
    res == Ok(a + b)
} else {
    res == Err(Error::InvalidVectorLength)
}))]
#[inline(always)]
pub(crate) fn checked_alloc_len(a: usize, b: usize) -> Result<usize, Error> {
    checked_capacity(a.saturating_add(b))
}

/// The `Size` trait needs to be implemented by any struct that should be
/// efficiently serialized.
/// This allows to collect the length of a serialized structure before allocating
/// memory.
#[cfg_attr(hax, hax_lib::attributes)]
pub trait Size {
    #[cfg_attr(hax, hax_lib::ensures(|_| true))]
    fn tls_serialized_len(&self) -> usize;
}

/// The `Serialize` trait provides functions to serialize a struct or enum.
///
/// The trait provides two functions:
/// * `tls_serialize` that takes a buffer to write the serialization to
/// * `tls_serialize_detached` that returns a byte vector
#[cfg_attr(hax, hax_lib::attributes)]
pub trait Serialize: Size {
    /// Serialize `self` and write it to the `writer`.
    /// The function returns the number of bytes written to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(all(hax, feature = "std"), hax_lib::requires(
        self.tls_serialized_len() <= isize::MAX as usize - crate::spec::io::sink(writer).len()))]
    #[cfg_attr(all(hax, feature = "std"), hax_lib::ensures(|res| match crate::spec::io::encode(self) {
        Ok(bytes) => bytes.len() == self.tls_serialized_len()
            && res.is_ok_and(|written| written == bytes.len())
            && crate::spec::io::is_concat(
                &crate::spec::io::sink(writer), &bytes, &crate::spec::io::sink(future(writer))),
        Err(_) => res.is_err(),
    }))]
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, Error>;

    /// Serialize `self` and return it as a byte vector.
    #[cfg(feature = "std")]
    #[cfg_attr(all(hax, feature = "std"), hax_lib::ensures(|res| res.is_err()
        || res.is_ok_and(|buffer| crate::spec::io::encode(self)
            .is_ok_and(|bytes| bytes.as_slice() == buffer.as_slice()))))]
    fn tls_serialize_detached(&self) -> Result<Vec<u8>, Error> {
        let mut buffer = Vec::with_capacity(checked_capacity(self.tls_serialized_len())?);
        let written = self.tls_serialize(&mut buffer)?;
        debug_assert_eq!(
            written,
            buffer.len(),
            "Expected that {} bytes were written but the output holds {} bytes",
            written,
            buffer.len()
        );
        if written != buffer.len() {
            Err(Error::EncodingError(format!(
                "Expected that {} bytes were written but the output holds {} bytes",
                written,
                buffer.len()
            )))
        } else {
            Ok(buffer)
        }
    }
}

/// The `SerializeBytes` trait provides a function to serialize a struct or enum.
///
/// The trait provides one function:
/// * `tls_serialize_bytes` that returns a byte vector
#[cfg_attr(hax, hax_lib::attributes)]
pub trait SerializeBytes: Size {
    /// Serialize `self` and return it as a byte vector.
    #[cfg_attr(hax, hax_lib::ensures(|res|
        res.is_err() || res.is_ok_and(|bytes| bytes.len() == self.tls_serialized_len())))]
    fn tls_serialize_bytes(&self) -> Result<Vec<u8>, Error>;
}

/// The `Deserialize` trait defines functions to deserialize a byte slice to a
/// struct or enum.
#[cfg_attr(hax, hax_lib::attributes)]
pub trait Deserialize: Size {
    /// This function deserializes the `bytes` from the provided a [`std::io::Read`]
    /// and returns the populated struct.
    ///
    /// In order to get the amount of bytes read, use [`Size::tls_serialized_len`]
    /// (with the `mls` feature; without it, non-minimal variable-length
    /// encodings are accepted, so more bytes may have been read).
    ///
    /// Returns an error if one occurs during deserialization.
    #[cfg(feature = "std")]
    #[cfg_attr(all(hax, feature = "std"), hax_lib::ensures(|res| res.is_err()
        || res.is_ok_and(|value| crate::spec::io::advanced(bytes, future(bytes))
            && (!cfg!(feature = "mls")
                || crate::spec::io::stream(bytes).len()
                    == crate::spec::io::stream(future(bytes)).len() + value.tls_serialized_len()))))]
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, Error>
    where
        Self: Sized;

    /// This function deserializes the provided `bytes` and returns the populated
    /// struct. All bytes must be consumed.
    ///
    /// Returns an error if not all bytes are read from the input, or if an error
    /// occurs during deserialization.
    #[cfg(feature = "std")]
    #[cfg_attr(all(hax, feature = "std", feature = "mls"), hax_lib::ensures(|res| res.is_err()
        || res.is_ok_and(|value| value.tls_serialized_len() == bytes.as_ref().len())))]
    fn tls_deserialize_exact(bytes: impl AsRef<[u8]>) -> Result<Self, Error>
    where
        Self: Sized,
    {
        let mut bytes = bytes.as_ref();
        let out = Self::tls_deserialize(&mut bytes)?;

        if !bytes.is_empty() {
            return Err(Error::TrailingData);
        }

        Ok(out)
    }
}

/// The `DeserializeBytes` trait defines functions to deserialize a byte slice
/// to a struct or enum. In contrast to [`Deserialize`], this trait operates
/// directly on byte slices and can return any remaining bytes.
#[cfg_attr(hax, hax_lib::attributes)]
pub trait DeserializeBytes: Size {
    /// This function deserializes the `bytes` from the provided a `&[u8]`
    /// and returns the populated struct, as well as the remaining slice.
    ///
    /// In order to get the amount of bytes read, use [`Size::tls_serialized_len`]
    /// (with the `mls` feature; without it, non-minimal variable-length
    /// encodings are accepted, so more bytes may have been read).
    ///
    /// Returns an error if one occurs during deserialization.
    #[cfg_attr(hax, hax_lib::ensures(|res| res.is_err()
        || res.is_ok_and(|(value, remainder)| remainder.len() <= bytes.len()
            && bytes.ends_with(remainder)
            && (!cfg!(feature = "mls")
                || remainder.len() + value.tls_serialized_len() == bytes.len()))))]
    fn tls_deserialize_bytes(bytes: &[u8]) -> Result<(Self, &[u8]), Error>
    where
        Self: Sized;

    /// This function deserializes the provided `bytes` and returns the populated
    /// struct. All bytes must be consumed.
    ///
    /// Returns an error if not all bytes are read from the input, or if an error
    /// occurs during deserialization.
    #[cfg_attr(all(hax, feature = "mls"), hax_lib::ensures(|res| res.is_err()
        || res.is_ok_and(|value| value.tls_serialized_len() == bytes.len())))]
    fn tls_deserialize_exact_bytes(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: Sized,
    {
        let (out, remainder) = Self::tls_deserialize_bytes(bytes)?;

        if !remainder.is_empty() {
            return Err(Error::TrailingData);
        }

        Ok(out)
    }
}

/// A 3 byte wide unsigned integer type as defined in [RFC 5246].
///
/// [RFC 5246]: https://www.rfc-editor.org/info/rfc5246#section-4.4
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct U24([u8; 3]);

#[cfg_attr(hax, hax_lib::attributes)]
impl U24 {
    /// The maximum value that [`U24`] can have.
    pub const MAX: Self = Self([255u8; 3]);

    /// The minimum value that [`U24`] can have.
    pub const MIN: Self = Self([0u8; 3]);

    /// Decodes big endian bytes into a [`U24`].
    #[cfg_attr(hax, hax_lib::ensures(|res| res.to_be_bytes() == bytes))]
    pub fn from_be_bytes(bytes: [u8; 3]) -> Self {
        U24(bytes)
    }

    /// Encodes a [`U24`] as big endian bytes.
    #[cfg_attr(hax, hax_lib::ensures(|res| U24::from_be_bytes(res) == self))]
    pub fn to_be_bytes(self) -> [u8; 3] {
        self.0
    }
}

#[cfg_attr(hax, hax_lib::attributes)]
impl From<U24> for usize {
    #[cfg_attr(hax, hax_lib::ensures(|res| {
        let [b0, b1, b2] = value.to_be_bytes();
        res == (b0 as usize) * 0x1_0000 + (b1 as usize) * 0x100 + (b2 as usize)
            && res <= 0x00ff_ffff
    }))]
    fn from(value: U24) -> usize {
        const LEN: usize = core::mem::size_of::<usize>();
        let mut usize_bytes = [0u8; LEN];
        usize_bytes[LEN - 3..].copy_from_slice(&value.0);
        usize::from_be_bytes(usize_bytes)
    }
}

/// The error returned when a value doesn't fit into a [`U24`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U24OverflowError;

impl Display for U24OverflowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("out of range conversion to U24 attempted")
    }
}

impl core::error::Error for U24OverflowError {}

/// Returns [`U24OverflowError`] if the value doesn't fit into 24 bits.
#[cfg_attr(hax, hax_lib::attributes)]
impl TryFrom<usize> for U24 {
    type Error = U24OverflowError;

    #[cfg_attr(hax, hax_lib::ensures(|res| res == if value <= 0x00ff_ffff {
        Ok(U24::from_be_bytes([(value >> 16) as u8, (value >> 8) as u8, value as u8]))
    } else {
        Err(U24OverflowError)
    }))]
    fn try_from(value: usize) -> Result<Self, Self::Error> {
        if value > (1 << 24) - 1 {
            return Err(U24OverflowError);
        }
        Ok(U24([(value >> 16) as u8, (value >> 8) as u8, value as u8]))
    }
}
