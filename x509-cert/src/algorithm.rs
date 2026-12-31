use const_oid::{
    ObjectIdentifier,
    db::{
        rfc5912::{
            DSA_WITH_SHA_1, DSA_WITH_SHA_224, DSA_WITH_SHA_256, ECDSA_WITH_SHA_1,
            ECDSA_WITH_SHA_224, ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ECDSA_WITH_SHA_512,
            ID_MD_2, ID_MD_5, ID_RSASSA_PSS, ID_SHA_1, ID_SHA_224, ID_SHA_256, ID_SHA_384,
            ID_SHA_512, MD_2_WITH_RSA_ENCRYPTION, MD_5_WITH_RSA_ENCRYPTION,
            SHA_1_WITH_RSA_ENCRYPTION, SHA_224_WITH_RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION,
            SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
        },
        rfc8410::{ID_ED_448, ID_ED_25519},
    },
};
use der::asn1::Any;
use pkcs1::RsaPssParams;
use spki::AsAlgorithmIdentifierRef;

/// Returns the OID of the message digest specified by a signature algorithm.
///
/// Ed25519 and Ed448 do not specify a separate digest, so this function returns `Ok(None)`.
///
/// For RSASSA-PSS, this function returns the `hashAlgorithm` OID even if it is unrecognized.
/// If the parameters omit `hashAlgorithm`, the digest defaults to SHA-1.
/// The mask generation function can use a different hash.
///
/// For all other algorithms, this function uses only the signature OID.
///
/// # Errors
///
/// Returns an error if:
///
/// - The signature algorithm is unrecognized.
///   [`spki::Error::OidUnknown`] contains the signature algorithm's OID.
/// - The RSASSA-PSS parameters are missing.
/// - The RSASSA-PSS parameters cannot be decoded.
///   The decoder accepts salt lengths of at most 255 bytes.
pub fn signature_digest_oid(
    algorithm: &impl AsAlgorithmIdentifierRef,
) -> spki::Result<Option<ObjectIdentifier>> {
    let algorithm = algorithm.as_algo_ref();
    let digest = match algorithm.oid {
        MD_2_WITH_RSA_ENCRYPTION => ID_MD_2,
        MD_5_WITH_RSA_ENCRYPTION => ID_MD_5,
        SHA_1_WITH_RSA_ENCRYPTION | DSA_WITH_SHA_1 | ECDSA_WITH_SHA_1 => ID_SHA_1,
        SHA_224_WITH_RSA_ENCRYPTION | DSA_WITH_SHA_224 | ECDSA_WITH_SHA_224 => ID_SHA_224,
        SHA_256_WITH_RSA_ENCRYPTION | DSA_WITH_SHA_256 | ECDSA_WITH_SHA_256 => ID_SHA_256,
        SHA_384_WITH_RSA_ENCRYPTION | ECDSA_WITH_SHA_384 => ID_SHA_384,
        SHA_512_WITH_RSA_ENCRYPTION | ECDSA_WITH_SHA_512 => ID_SHA_512,
        ID_RSASSA_PSS => {
            let params = algorithm
                .parameters_any()?
                .decode_as::<RsaPssParams<Any>>()?;
            params.hash.oid
        }
        ID_ED_25519 | ID_ED_448 => return Ok(None),
        oid => return Err(spki::Error::OidUnknown { oid }),
    };

    Ok(Some(digest))
}
