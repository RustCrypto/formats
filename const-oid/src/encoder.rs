//! OID encoder with `const` support.

use crate::{
    Arc, Buffer, Error, ObjectIdentifier, Result,
    subidentifier::{RootArcs, Subidentifier},
};

/// Combine the first two arcs and emit each complete subidentifier.
pub(crate) struct Encoder<const MAX_SIZE: usize> {
    state: State,
    ber: Buffer<MAX_SIZE>,
}

enum State {
    Initial,
    FirstArc(Arc),
    Body,
}

impl<const MAX_SIZE: usize> Encoder<MAX_SIZE> {
    /// Create a new encoder initialized to an empty default state.
    pub(crate) const fn new() -> Self {
        Self {
            state: State::Initial,
            ber: Buffer::new(),
        }
    }

    /// Extend an existing OID.
    pub(crate) const fn extend(oid: ObjectIdentifier<MAX_SIZE>) -> Self {
        Self {
            state: State::Body,
            ber: oid.ber,
        }
    }

    /// Accept one arc. The first arc must wait for the second before the
    /// encoder can write their shared subidentifier.
    pub(crate) const fn arc(mut self, arc: Arc) -> Result<Self> {
        let value = match self.state {
            State::Initial => {
                if arc > RootArcs::MAX_FIRST {
                    return Err(Error::ArcInvalid { arc });
                }

                self.state = State::FirstArc(arc);
                return Ok(self);
            }
            State::FirstArc(first) => {
                let root = RootArcs { first, second: arc };
                self.state = State::Body;
                match root.encode() {
                    Ok(value) => value,
                    Err(err) => return Err(err),
                }
            }
            State::Body => Subidentifier::from_arc(arc),
        };

        match value.encode(&mut self.ber) {
            Ok(()) => Ok(self),
            Err(err) => Err(err),
        }
    }

    /// An OID is complete once both root arcs have been encoded.
    pub(crate) const fn finish(self) -> Result<ObjectIdentifier<MAX_SIZE>> {
        match self.state {
            State::Body => Ok(ObjectIdentifier { ber: self.ber }),
            _ => Err(Error::Empty),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::Encoder;
    use hex_literal::hex;

    #[test]
    fn encode() {
        let encoder = Encoder::<7>::new();
        let encoder = encoder.arc(1).unwrap();
        let encoder = encoder.arc(2).unwrap();
        let encoder = encoder.arc(840).unwrap();
        let encoder = encoder.arc(10045).unwrap();
        let encoder = encoder.arc(2).unwrap();
        let encoder = encoder.arc(1).unwrap();
        let oid = encoder.finish().unwrap();
        assert_eq!(oid.as_bytes(), &hex!("2A8648CE3D0201"));
        assert_eq!(oid.push_arc(0), Err(crate::Error::Length));
    }
}
