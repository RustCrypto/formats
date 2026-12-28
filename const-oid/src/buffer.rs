//! Array-backed buffer for BER bytes.

use crate::{Error, ObjectIdentifierRef, Result};

/// Array-backed buffer for storing BER computed at compile-time.
#[derive(Copy, Clone, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct Buffer<const SIZE: usize> {
    /// Length in bytes
    length: u8,

    /// Array containing BER/DER-serialized bytes (no header)
    bytes: [u8; SIZE],
}

impl<const SIZE: usize> Buffer<SIZE> {
    /// Start an empty encoding.
    pub(crate) const fn new() -> Self {
        Self {
            length: 0,
            bytes: [0; SIZE],
        }
    }

    /// Copy a validated encoding. Both the array and its one-byte length
    /// must accommodate the contents, even for large custom capacities.
    pub(crate) fn from_oid(oid: &ObjectIdentifierRef) -> Result<Self> {
        let src = oid.as_bytes();
        let length = u8::try_from(src.len()).map_err(|_| Error::Length)?;
        let mut bytes = [0; SIZE];
        bytes
            .get_mut(..src.len())
            .ok_or(Error::Length)?
            .copy_from_slice(src);
        Ok(Self { length, bytes })
    }

    /// Append one octet if the new length fits both limits.
    pub(crate) const fn push(&mut self, byte: u8) -> Result<()> {
        let Some(length) = self.length.checked_add(1) else {
            return Err(Error::Length);
        };

        if length as usize > SIZE {
            return Err(Error::Length);
        }

        self.bytes[self.len()] = byte;
        self.length = length;
        Ok(())
    }

    /// Borrow the inner byte slice.
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes.split_at(self.length as usize).0
    }

    /// Get the length of the BER message.
    pub const fn len(&self) -> usize {
        self.length as usize
    }

    /// Const comparison of two buffers.
    pub const fn eq(&self, rhs: &Self) -> bool {
        if self.length != rhs.length {
            return false;
        }

        let mut i = 0usize;

        while i < self.len() {
            if self.bytes[i] != rhs.bytes[i] {
                return false;
            }

            // Won't overflow due to `i < self.len()` check above
            #[allow(clippy::arithmetic_side_effects)]
            {
                i += 1;
            }
        }

        true
    }
}

impl<const SIZE: usize> AsRef<[u8]> for Buffer<SIZE> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}
