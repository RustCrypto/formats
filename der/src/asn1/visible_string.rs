//! ASN.1 `VisibleString` support.

use crate::{FixedTag, Result, StringRef, Tag, asn1::AnyRef};
use core::{fmt, ops::Deref};

macro_rules! impl_visible_string {
    ($type: ty) => {
        impl_visible_string!($type,);
    };
    ($type: ty, $($li: lifetime)?) => {
        impl_string_type!($type, $($li),*);

        impl<$($li),*> FixedTag for $type {
            const TAG: Tag = Tag::VisibleString;
        }

        impl<$($li),*> fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "VisibleString({:?})", self.as_str())
            }
        }
    };
}

/// ASN.1 `VisibleString` type.
///
/// Supports the printable subset of the ASCII character set: the
/// graphic characters of ISO/IEC 646 IRV plus space, i.e. `0x20`
/// through `0x7E` inclusive. Control characters and `DEL` are not
/// permitted.
///
/// This is a wider set than [`PrintableStringRef`][`crate::asn1::PrintableStringRef`]
/// and a narrower one than [`Ia5StringRef`][`crate::asn1::Ia5StringRef`],
/// which admits the whole 7-bit range including controls.
///
/// For UTF-8, use [`Utf8StringRef`][`crate::asn1::Utf8StringRef`] instead.
///
/// This is a zero-copy reference type which borrows from the input data.
#[derive(Copy, Clone, Eq, PartialEq, PartialOrd, Ord)]
pub struct VisibleStringRef<'a> {
    /// Inner value
    inner: &'a StringRef,
}

impl<'a> VisibleStringRef<'a> {
    /// Create a new ASN.1 `VisibleString`.
    ///
    /// # Errors
    /// If `input` contains characters outside the allowed range.
    pub fn new<T>(input: &'a T) -> Result<Self>
    where
        T: AsRef<[u8]> + ?Sized,
    {
        let input = input.as_ref();

        // Validate all characters are within VisibleString's allowed set
        for &c in input.iter() {
            match c {
                0x20..=0x7E => (),
                _ => return Err(Self::TAG.value_error().into()),
            }
        }

        StringRef::from_bytes(input)
            .map(|inner| Self { inner })
            .map_err(|_| Self::TAG.value_error().into())
    }

    /// Borrow the inner `str`.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.inner.as_str()
    }
}

impl_visible_string!(VisibleStringRef<'a>, 'a);

impl<'a> Deref for VisibleStringRef<'a> {
    type Target = StringRef;

    fn deref(&self) -> &Self::Target {
        self.inner
    }
}

impl<'a> From<&VisibleStringRef<'a>> for VisibleStringRef<'a> {
    fn from(value: &VisibleStringRef<'a>) -> VisibleStringRef<'a> {
        *value
    }
}

impl<'a> From<VisibleStringRef<'a>> for AnyRef<'a> {
    fn from(visible_string: VisibleStringRef<'a>) -> AnyRef<'a> {
        AnyRef::from_tag_and_value(Tag::VisibleString, visible_string.inner.as_ref())
    }
}

#[cfg(feature = "alloc")]
pub use self::allocation::VisibleString;

#[cfg(feature = "alloc")]
mod allocation {
    use super::VisibleStringRef;

    use crate::{
        BytesRef, Error, FixedTag, Result, StringOwned, Tag,
        asn1::AnyRef,
        referenced::{OwnedToRef, RefToOwned},
    };
    use alloc::{borrow::ToOwned, string::String};
    use core::{fmt, ops::Deref};

    /// ASN.1 `VisibleString` type.
    ///
    /// Supports the printable subset of the ASCII character set: the
    /// graphic characters of ISO/IEC 646 IRV plus space, i.e. `0x20`
    /// through `0x7E` inclusive. Control characters and `DEL` are not
    /// permitted.
    ///
    /// This is a wider set than [`PrintableString`][`crate::asn1::PrintableString`]
    /// and a narrower one than [`Ia5String`][`crate::asn1::Ia5String`],
    /// which admits the whole 7-bit range including controls.
    ///
    /// For UTF-8, use [`Utf8StringRef`][`crate::asn1::Utf8StringRef`] instead.
    #[derive(Clone, Eq, PartialEq, PartialOrd, Ord)]
    pub struct VisibleString {
        /// Inner value
        inner: StringOwned,
    }

    impl VisibleString {
        /// Create a new ASN.1 `VisibleString`.
        ///
        /// # Errors
        /// If any characters are out-of-range.
        pub fn new<T>(input: &T) -> Result<Self>
        where
            T: AsRef<[u8]> + ?Sized,
        {
            let input = input.as_ref();
            VisibleStringRef::new(input)?;

            StringOwned::from_bytes(input)
                .map(|inner| Self { inner })
                .map_err(|_| Self::TAG.value_error().into())
        }
    }

    impl_visible_string!(VisibleString);

    impl Deref for VisibleString {
        type Target = StringOwned;

        fn deref(&self) -> &Self::Target {
            &self.inner
        }
    }

    impl<'a> From<VisibleStringRef<'a>> for VisibleString {
        fn from(value: VisibleStringRef<'a>) -> VisibleString {
            let inner =
                StringOwned::from_bytes(value.inner.as_bytes()).expect("Invalid VisibleString");
            Self { inner }
        }
    }

    impl<'a> From<&'a VisibleString> for AnyRef<'a> {
        fn from(visible_string: &'a VisibleString) -> AnyRef<'a> {
            AnyRef::from_tag_and_value(
                Tag::VisibleString,
                BytesRef::new(visible_string.inner.as_bytes()).expect("Invalid VisibleString"),
            )
        }
    }

    impl<'a> From<&'a VisibleString> for VisibleStringRef<'a> {
        fn from(visible_string: &'a VisibleString) -> VisibleStringRef<'a> {
            visible_string.owned_to_ref()
        }
    }

    impl<'a> RefToOwned<'a> for VisibleStringRef<'a> {
        type Owned = VisibleString;
        fn ref_to_owned(&self) -> Self::Owned {
            VisibleString {
                inner: self.inner.to_owned(),
            }
        }
    }

    impl OwnedToRef for VisibleString {
        type Borrowed<'a> = VisibleStringRef<'a>;
        fn owned_to_ref(&self) -> Self::Borrowed<'_> {
            VisibleStringRef {
                inner: self.inner.as_ref(),
            }
        }
    }

    impl TryFrom<String> for VisibleString {
        type Error = Error;

        fn try_from(input: String) -> Result<Self> {
            VisibleStringRef::new(&input)?;

            StringOwned::new(input)
                .map(|inner| Self { inner })
                .map_err(|_| Self::TAG.value_error().into())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::VisibleStringRef;
    use crate::Decode;

    #[test]
    fn parse_bytes() {
        // VisibleString, 11 bytes, "Test User 1"
        let example_bytes = &[
            0x1a, 0x0b, 0x54, 0x65, 0x73, 0x74, 0x20, 0x55, 0x73, 0x65, 0x72, 0x20, 0x31,
        ];

        let visible_string = VisibleStringRef::from_der(example_bytes).unwrap();
        assert_eq!(visible_string.as_str(), "Test User 1");
    }

    #[test]
    fn accepts_the_whole_printable_range() {
        // Characters PrintableString rejects but VisibleString admits:
        // `!`, `@`, `#`, `*`, `~` among them.
        let input = "!@#$%*~";
        assert_eq!(VisibleStringRef::new(input).unwrap().as_str(), input);
    }

    #[test]
    fn rejects_a_control_character() {
        // 0x1F is below SPACE, and DEL is above `~`.
        assert!(VisibleStringRef::new("a\u{1f}b").is_err());
        assert!(VisibleStringRef::new("a\u{7f}b").is_err());
    }
}
