#![cfg(feature = "signature-digest")]

use const_oid::{
    ObjectIdentifier,
    db::{
        rfc5912::{ID_RSASSA_PSS, ID_SHA_1, ID_SHA_256, ID_SHA_384, SHA_256_WITH_RSA_ENCRYPTION},
        rfc8410::{ID_ED_448, ID_ED_25519},
    },
};
use der::{Decode, asn1::AnyRef};
use hex_literal::hex;
use spki::{AlgorithmIdentifierRef, Error};
use x509_cert::{Certificate, signature_digest_oid};

#[test]
fn identifies_certificate_signature_digests() {
    let rsa = include_bytes!("examples/026EDA6FA1EDFA8C253936C75B5EEBD954BFF452.fake.der");
    let ecdsa = include_bytes!("examples/16ee54e48c76eaa1052e09010d8faefee95e5ebb.der");

    for (der, expected) in [(rsa.as_slice(), ID_SHA_256), (ecdsa.as_slice(), ID_SHA_384)] {
        let cert = Certificate::from_der(der).unwrap();
        assert_eq!(
            signature_digest_oid(cert.signature_algorithm()),
            Ok(Some(expected))
        );
    }
}

#[test]
fn recognizes_signatures_without_parameters() {
    let ecdsa_sha1 = AlgorithmIdentifierRef::from_der(&hex!("3009 0607 2A8648CE3D0401")).unwrap();
    assert_eq!(signature_digest_oid(&ecdsa_sha1), Ok(Some(ID_SHA_1)));

    for (oid, expected) in [
        (SHA_256_WITH_RSA_ENCRYPTION, Ok(Some(ID_SHA_256))),
        (ID_ED_25519, Ok(None)),
        (ID_ED_448, Ok(None)),
        (ID_SHA_256, Err(Error::OidUnknown { oid: ID_SHA_256 })),
    ] {
        let algorithm = AlgorithmIdentifierRef {
            oid,
            parameters: None,
        };
        assert_eq!(signature_digest_oid(&algorithm), expected);
    }
}

#[test]
fn pss_uses_the_message_hash_instead_of_the_mask_generation_hash() {
    let defaults = hex!("3000");
    let sha256 = hex!("3011 A00F 300D 0609 608648016503040201 0500");
    let unknown_hash = hex!("3009 A007 3005 0603 2A0304");

    for (der, expected) in [
        (defaults.as_slice(), ID_SHA_1),
        (sha256.as_slice(), ID_SHA_256),
        (
            unknown_hash.as_slice(),
            ObjectIdentifier::new_unwrap("1.2.3.4"),
        ),
    ] {
        let algorithm = AlgorithmIdentifierRef {
            oid: ID_RSASSA_PSS,
            parameters: Some(AnyRef::from_der(der).unwrap()),
        };
        assert_eq!(signature_digest_oid(&algorithm), Ok(Some(expected)));
    }
}

#[test]
fn pss_requires_decodable_parameters() {
    let mut algorithm = AlgorithmIdentifierRef {
        oid: ID_RSASSA_PSS,
        parameters: None,
    };
    assert_eq!(
        signature_digest_oid(&algorithm),
        Err(Error::AlgorithmParametersMissing)
    );

    algorithm.parameters = Some(AnyRef::NULL);
    assert!(matches!(
        signature_digest_oid(&algorithm),
        Err(Error::Asn1(_))
    ));
}
