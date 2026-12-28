//! Arcs are integer values which exist within an OID's hierarchy.

use crate::{ObjectIdentifierRef, decoder::Decoder};

#[cfg(doc)]
use crate::ObjectIdentifier;

/// Type alias used to represent an "arc", i.e. integer identifier value, where an OID comprises a
/// sequence of arcs.
///
/// X.660 does not define a maximum size of an arc. We instead follow Mozilla* conventions for
/// maximum values of an arc, with a maximum value of 2^32-1 (4294967295), a.k.a. [`u32::MAX`]
/// with [`Arc`] being a type alias for [`u32`].
///
/// Note that this means we deliberately do *NOT* support UUIDs used as OIDs.
///
/// *NOTE: please see this study for a survey of how various OID libraries handle maximum arcs:
/// <https://misc.daniel-marschall.de/asn.1/oid_facts.html>
pub type Arc = u32;

/// [`Iterator`] over [`Arc`] values (a.k.a. nodes) in an [`ObjectIdentifier`].
///
/// This iterates over all arcs in an OID, including the root.
pub struct Arcs<'a> {
    decoder: Decoder<'a>,
}

impl<'a> Arcs<'a> {
    /// Iterate over the arcs of an already validated OID.
    pub(crate) fn new(oid: &'a ObjectIdentifierRef) -> Self {
        Self {
            decoder: Decoder::new(oid.as_bytes()),
        }
    }
}

impl Iterator for Arcs<'_> {
    type Item = Arc;

    fn next(&mut self) -> Option<Arc> {
        // ObjectIdentifier constructors ensure the OID is well-formed.
        self.decoder.read_arc().expect("OID malformed")
    }
}
