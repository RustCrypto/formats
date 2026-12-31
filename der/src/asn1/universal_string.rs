//! ASN.1 `UniversalString` support.

use crate::{
    BytesOwned, DecodeValue, EncodeValue, Error, FixedTag, Header, Length, Reader, Result, Tag,
    Writer, ord::OrdIsValueOrd,
};
use alloc::{boxed::Box, vec::Vec};
use core::{fmt, str::FromStr};

/// ASN.1 `UniversalString` type (ITU-T X.680 Section 41, Universal tag 28).
///
/// Encodes Unicode code points in ISO/IEC 10646 4-octet canonical form
/// (big-endian UCS-4 / UTF-32BE).
#[derive(Clone, Eq, PartialEq, PartialOrd, Ord)]
pub struct UniversalString {
    bytes: BytesOwned,
}

impl UniversalString {
    /// Create a new [`UniversalString`] from its big-endian 4-octet UCS-4 (UTF-32BE) encoding.
    ///
    /// # Errors
    /// Returns an error if `bytes.len()` is not a multiple of 4 or contains an invalid Unicode
    /// scalar value.
    pub fn from_ucs4(bytes: impl Into<Box<[u8]>>) -> Result<Self> {
        let bytes = bytes.into();

        if bytes.len() % 4 != 0 {
            return Err(Tag::UniversalString.length_error().into());
        }

        let ret = Self {
            bytes: bytes.try_into()?,
        };

        for cp in ret.codepoints() {
            if char::from_u32(cp).is_none() {
                return Err(Tag::UniversalString.value_error().into());
            }
        }

        Ok(ret)
    }

    /// Create a new [`UniversalString`] from a UTF-8 string.
    ///
    /// # Errors
    /// Returns an error if a length calculation overflowed or conversion failed.
    pub fn from_utf8(utf8: &str) -> Result<Self> {
        let capacity = utf8
            .chars()
            .count()
            .checked_mul(4)
            .ok_or_else(|| Tag::UniversalString.length_error())?;

        let mut bytes = Vec::with_capacity(capacity);

        for c in utf8.chars() {
            bytes.extend_from_slice(&(c as u32).to_be_bytes());
        }

        Self::from_ucs4(bytes)
    }

    /// Borrow the encoded UCS-4 (UTF-32BE) bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    /// Obtain the inner bytes.
    #[inline]
    #[must_use]
    pub fn into_bytes(self) -> Box<[u8]> {
        self.bytes.into()
    }

    /// Get an iterator over characters in the string.
    #[allow(clippy::missing_panics_doc)]
    pub fn chars(&self) -> impl Iterator<Item = char> + '_ {
        self.codepoints()
            .map(|cp| char::from_u32(cp).expect("Unicode scalar values checked in constructor"))
    }

    /// Get an iterator over the `u32` codepoints.
    pub fn codepoints(&self) -> impl Iterator<Item = u32> + '_ {
        self.as_bytes()
            .chunks_exact(4)
            .map(|chunk| u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
    }
}

impl_any_conversions!(UniversalString);

impl AsRef<[u8]> for UniversalString {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<'a> DecodeValue<'a> for UniversalString {
    type Error = Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> Result<Self> {
        Self::from_ucs4(reader.read_vec(header.length())?)
    }
}

impl EncodeValue for UniversalString {
    fn value_len(&self) -> Result<Length> {
        Ok(self.bytes.len())
    }

    fn encode_value(&self, writer: &mut impl Writer) -> Result<()> {
        writer.write(self.as_bytes())
    }
}

impl FixedTag for UniversalString {
    const TAG: Tag = Tag::UniversalString;
}

impl FromStr for UniversalString {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_utf8(s)
    }
}

impl OrdIsValueOrd for UniversalString {}

/// Hack for simplifying the custom derive use case,
/// as there is no `UniversalStringRef` yet.
impl From<&UniversalString> for UniversalString {
    fn from(value: &UniversalString) -> Self {
        UniversalString {
            bytes: value.bytes.clone(),
        }
    }
}

impl fmt::Debug for UniversalString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UniversalString(\"{self}\")")
    }
}

impl fmt::Display for UniversalString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.chars() {
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::UniversalString;
    use crate::{Decode, Encode};
    use alloc::string::ToString;
    use hex_literal::hex;

    const EXAMPLE_BYTES: &[u8] = &hex!(
        "1c 10"
        "00 00 00 55"
        "00 00 00 45"
        "00 00 00 46"
        "00 00 00 49"
    );

    const EXAMPLE_UTF8: &str = "UEFI";

    #[test]
    fn decode() {
        let s = UniversalString::from_der(EXAMPLE_BYTES).unwrap();
        assert_eq!(s.to_string(), EXAMPLE_UTF8);
    }

    #[test]
    fn encode() {
        let s = UniversalString::from_utf8(EXAMPLE_UTF8).unwrap();
        assert_eq!(s.to_der().unwrap(), EXAMPLE_BYTES);
    }

    #[test]
    fn reject_invalid_length_and_surrogate() {
        // Length not multiple of 4
        assert!(UniversalString::from_der(&hex!("1c 03 00 00 41")).is_err());
        // UTF-16 surrogate codepoint U+D800 is not a valid Unicode scalar value
        assert!(UniversalString::from_der(&hex!("1c 04 00 00 d8 00")).is_err());
    }
}
