//! Read arcs from BER/DER OBJECT IDENTIFIER contents (X.690, Section 8.19).

use crate::{
    Arc, Error, Result,
    subidentifier::{RootArcs, Subidentifier},
};

/// Only the first subidentifier yields two arcs. Save the second arc so
/// validation and iteration consume each subidentifier exactly once.
pub(crate) struct Decoder<'a> {
    remaining: &'a [u8],
    state: State,
}

enum State {
    Initial,
    SecondArc(Arc),
    Body,
}

impl<'a> Decoder<'a> {
    /// Start after the ASN.1 tag and length.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            remaining: bytes,
            state: State::Initial,
        }
    }

    /// Check the entire input with the same decoder used by `Arcs`.
    pub(crate) fn validate(mut self) -> Result<()> {
        while self.read_arc()?.is_some() {}
        Ok(())
    }

    /// Read the next arc, returning `None` at the end of a complete OID.
    pub(crate) fn read_arc(&mut self) -> Result<Option<Arc>> {
        let arc = match self.state {
            State::Initial => {
                let root = self.read::<RootArcs>()?;
                self.state = State::SecondArc(root.second);
                root.first
            }
            State::SecondArc(second) => {
                self.state = State::Body;
                second
            }
            State::Body if self.remaining.is_empty() => return Ok(None),
            State::Body => self.read::<Arc>()?,
        };

        Ok(Some(arc))
    }

    /// Advance only after the subidentifier fits its destination type.
    fn read<T: TryFrom<Subidentifier, Error = Error>>(&mut self) -> Result<T> {
        let (value, rest) = Subidentifier::decode(self.remaining)?;
        let result = T::try_from(value)?;
        self.remaining = rest;
        Ok(result)
    }
}
