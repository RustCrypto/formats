//! X.690, Section 8.19 encodes an OID as a sequence of base-128
//! subidentifiers. The first packs two arcs. Each later one holds one arc.

use crate::{Arc, Buffer, Error, Result};

/// A complete subidentifier before interpreting its position in the OID.
/// The packed value can reach `80 + u32::MAX`, so keep it wide until the
/// root offset has been removed.
pub(crate) struct Subidentifier(u64);

impl Subidentifier {
    /// Each octet holds seven bits of the value and one continuation bit.
    const DIGIT_BITS: u32 = 7;
    const CONTINUE: u8 = 0x80;

    /// Construct a subidentifier for an arc following the root pair.
    pub(crate) const fn from_arc(arc: Arc) -> Self {
        Self(arc as u64)
    }

    /// Decode one minimal base-128 value and return the unconsumed input.
    pub(crate) fn decode(mut bytes: &[u8]) -> Result<(Self, &[u8])> {
        // X.690, Section 8.19.2 forbids a redundant leading zero digit.
        // An interior zero digit is significant. Zero itself is one 0x00.
        match bytes {
            [] => return Err(Error::Empty),
            [Self::CONTINUE, ..] => return Err(Error::Base128),
            _ => (),
        }

        // Digits arrive most significant first. Multiplication by 128
        // leaves the low seven bits clear and detects overflow even when
        // the final digit is zero.
        let mut value = 0u64;
        while let [byte, rest @ ..] = bytes {
            let digit = byte & !Self::CONTINUE;
            value = value
                .checked_mul(1 << Self::DIGIT_BITS)
                .ok_or(Error::ArcTooBig)?
                | u64::from(digit);
            if byte & Self::CONTINUE == 0 {
                return Ok((Self(value), rest));
            }
            bytes = rest;
        }

        Err(Error::Base128)
    }

    /// Emit the shortest encoding, starting with the highest occupied group.
    pub(crate) const fn encode<const N: usize>(self, out: &mut Buffer<N>) -> Result<()> {
        // Bit i belongs to digit floor(i / 7), counting from the right.
        // Set bit zero for this calculation so zero takes one digit and
        // the highest set bit of every nonzero value stays the same.
        let highest_bit = (self.0 | 1).ilog2();
        let mut shift = checked_mul!(highest_bit / Self::DIGIT_BITS, Self::DIGIT_BITS);

        // Only the final digit has its continuation bit clear.
        loop {
            let [.., low] = (self.0 >> shift).to_be_bytes();
            let digit = low & !Self::CONTINUE;
            if shift == 0 {
                return out.push(digit);
            }
            if let Err(err) = out.push(digit | Self::CONTINUE) {
                return Err(err);
            }
            shift = checked_sub!(shift, Self::DIGIT_BITS);
        }
    }
}

impl TryFrom<Subidentifier> for Arc {
    type Error = Error;

    fn try_from(value: Subidentifier) -> Result<Self> {
        Self::try_from(value.0).map_err(|_| Error::ArcTooBig)
    }
}

/// The first two arcs share one subidentifier (X.690, Section 8.19.4).
pub(crate) struct RootArcs {
    pub(crate) first: Arc,
    pub(crate) second: Arc,
}

impl RootArcs {
    pub(crate) const MAX_FIRST: Arc = 2;

    /// Roots 0 and 1 each reserve 40 consecutive values, numbered 0 to 39.
    const MAX_SECOND: Arc = 39;
    const STRIDE: u64 = Self::MAX_SECOND as u64 + 1;

    /// Root 2 gets all remaining values, up to the library's arc limit.
    pub(crate) const fn max_second(first: Arc) -> Arc {
        if first == Self::MAX_FIRST {
            Arc::MAX
        } else {
            Self::MAX_SECOND
        }
    }

    /// Pack the pair as `40 * first + second`. Widen before adding the
    /// offset so that the entire range of the second arc fits.
    pub(crate) const fn encode(self) -> Result<Subidentifier> {
        if self.first > Self::MAX_FIRST {
            return Err(Error::ArcInvalid { arc: self.first });
        }
        if self.second > Self::max_second(self.first) {
            return Err(Error::ArcInvalid { arc: self.second });
        }

        let offset = checked_mul!(self.first as u64, Self::STRIDE);
        Ok(Subidentifier(checked_add!(offset, self.second as u64)))
    }
}

impl TryFrom<Subidentifier> for RootArcs {
    type Error = Error;

    fn try_from(value: Subidentifier) -> Result<Self> {
        // Once the quotient reaches 2, all further increments belong to
        // the second arc. Subtracting the capped offset preserves them.
        let first = (value.0 / Self::STRIDE).min(u64::from(Self::MAX_FIRST));
        let second = checked_sub!(value.0, checked_mul!(first, Self::STRIDE));
        Ok(Self {
            first: Arc::try_from(first).map_err(|_| Error::ArcTooBig)?,
            second: Arc::try_from(second).map_err(|_| Error::ArcTooBig)?,
        })
    }
}
