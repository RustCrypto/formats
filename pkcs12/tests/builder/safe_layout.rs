//! Tests for PKCS #12 objects whose AuthenticatedSafe does not hold exactly one encryptedData safe
//! of certificates followed by one data safe holding the key.
//!
//! An AuthenticatedSafe is a SEQUENCE OF ContentInfo (RFC 7292 section 4.1), and the bags in it may
//! be spread across any number of safes of either type. OpenSSL emits two data safes when the
//! certificates are not encrypted (`-certpbe NONE`, and `-nomac`). OpenSSL does not emit two
//! encryptedData safes or two key bags, so those layouts are assembled here from builder output.

use std::process::Command;

use cms::content_info::ContentInfo;
use const_oid::db::rfc5911::{ID_DATA, ID_ENCRYPTED_DATA};
use der::{Any, Decode, Encode, asn1::OctetString};
use pkcs12::pfx::{Pfx, Version};
use tempfile::TempDir;
use x509_cert::Certificate;

use pkcs12::builder::{Pkcs12Builder, asn1_utils::get_auth_safes, parse_pkcs12};

const PASSWORD: &str = "test";

// ---------------------------------------------------------------------------
// OpenSSL-built objects
// ---------------------------------------------------------------------------

/// A leaf key and certificate plus two CA certificates, generated with OpenSSL.
struct OpensslCreds {
    dir: TempDir,
    key_der: Vec<u8>,
    leaf_der: Vec<u8>,
    chain_der: Vec<Vec<u8>>,
}

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("spawn openssl");
    assert!(
        out.status.success(),
        "openssl {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn self_signed(dir: &TempDir, name: &str, cn: &str) -> (String, String) {
    let key = dir.path().join(format!("{name}-key.pem"));
    let cert = dir.path().join(format!("{name}.pem"));
    let (key, cert) = (key.to_str().unwrap(), cert.to_str().unwrap());
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "3",
        "-subj",
        &format!("/CN={cn}"),
        "-keyout",
        key,
        "-out",
        cert,
    ]);
    (key.to_string(), cert.to_string())
}

fn pem_to_der(cert_pem: &str) -> Vec<u8> {
    openssl(&["x509", "-in", cert_pem, "-outform", "DER"])
}

fn openssl_creds() -> OpensslCreds {
    let dir = TempDir::new().expect("temp dir");
    let (leaf_key, leaf) = self_signed(&dir, "leaf", "leaf");
    let (_, ca1) = self_signed(&dir, "ca1", "ca one");
    let (_, ca2) = self_signed(&dir, "ca2", "ca two");

    let chain = dir.path().join("chain.pem");
    let mut chain_pem = std::fs::read_to_string(&ca1).unwrap();
    chain_pem.push_str(&std::fs::read_to_string(&ca2).unwrap());
    std::fs::write(&chain, chain_pem).unwrap();

    let key_der = openssl(&[
        "pkcs8", "-topk8", "-nocrypt", "-in", &leaf_key, "-outform", "DER",
    ]);
    std::fs::copy(&leaf_key, dir.path().join("key.pem")).unwrap();
    std::fs::copy(&leaf, dir.path().join("cert.pem")).unwrap();

    OpensslCreds {
        key_der,
        leaf_der: pem_to_der(&leaf),
        chain_der: vec![pem_to_der(&ca1), pem_to_der(&ca2)],
        dir,
    }
}

/// `openssl pkcs12 -export` of the leaf key and certificate, with `extra` appended.
/// `"CHAIN"` in `extra` is replaced by the path of the two-certificate chain file.
fn openssl_export(creds: &OpensslCreds, extra: &[&str]) -> Vec<u8> {
    let get_path = |f: &str| creds.dir.path().join(f).to_str().unwrap().to_string();
    let key = get_path("key.pem");
    let cert = get_path("cert.pem");
    let chain = get_path("chain.pem");
    let out = get_path("out.p12");
    let pass = format!("pass:{PASSWORD}");
    let mut args = vec![
        "pkcs12", "-export", "-inkey", &key, "-in", &cert, "-out", &out, "-passout", &pass,
    ];
    args.extend(
        extra
            .iter()
            .map(|a| if *a == "CHAIN" { chain.as_str() } else { a }),
    );
    openssl(&args);
    std::fs::read(&out).expect("read exported p12")
}

/// Content types of the safes in the object's AuthenticatedSafe, in order.
fn safe_types(der_p12: &[u8]) -> Vec<&'static str> {
    let pfx = Pfx::from_der(der_p12).unwrap();
    get_auth_safes(&pfx.auth_safe.content)
        .unwrap()
        .iter()
        .map(|ci| match ci.content_type {
            ID_DATA => "data",
            ID_ENCRYPTED_DATA => "encryptedData",
            _ => "other",
        })
        .collect()
}

/// Subject of a DER certificate, so mismatches read as names rather than bytes.
fn subject(cert_der: &[u8]) -> String {
    Certificate::from_der(cert_der)
        .unwrap()
        .tbs_certificate()
        .subject()
        .to_string()
}

/// Subjects of the additional certificates in parsed contents.
fn additional_subjects(contents: &pkcs12::builder::asn1_utils::Pkcs12Contents) -> Vec<String> {
    contents
        .additional_certificates
        .iter()
        .map(|c| subject(&c.der))
        .collect()
}

/// Control: one encryptedData safe holding the certificate, one data safe holding the key.
#[test]
fn openssl_plain_control() {
    let creds = openssl_creds();
    let p12 = openssl_export(&creds, &[]);
    assert_eq!(safe_types(&p12), ["encryptedData", "data"]);

    let contents = parse_pkcs12(&p12, PASSWORD).expect("parse plain");
    assert_eq!(*contents.key_der, creds.key_der);
    assert_eq!(subject(&contents.certificate.der), subject(&creds.leaf_der));
    assert!(contents.additional_certificates.is_empty());
    assert!(contents.mac_verified);
}

/// Control: as above, with the chain certificates in the same encryptedData safe.
#[test]
fn openssl_chain_control() {
    let creds = openssl_creds();
    let p12 = openssl_export(&creds, &["-certfile", "CHAIN"]);
    assert_eq!(safe_types(&p12), ["encryptedData", "data"]);

    let contents = parse_pkcs12(&p12, PASSWORD).expect("parse chain");
    assert_eq!(*contents.key_der, creds.key_der);
    assert_eq!(subject(&contents.certificate.der), subject(&creds.leaf_der));
    let chain: Vec<_> = creds.chain_der.iter().map(|c| subject(c)).collect();
    assert_eq!(additional_subjects(&contents), chain);
}

/// `-certpbe NONE` puts the certificates in a data safe, so the object has two data safes: the
/// first holds three certificate bags and the second holds the key.
#[test]
fn openssl_certpbe_none_two_data_safes() {
    let creds = openssl_creds();
    let p12 = openssl_export(&creds, &["-certfile", "CHAIN", "-certpbe", "NONE"]);
    assert_eq!(safe_types(&p12), ["data", "data"]);

    let contents = parse_pkcs12(&p12, PASSWORD).expect("parse -certpbe NONE");
    assert_eq!(*contents.key_der, creds.key_der);
    assert_eq!(subject(&contents.certificate.der), subject(&creds.leaf_der));
    let chain: Vec<_> = creds.chain_der.iter().map(|c| subject(c)).collect();
    assert_eq!(additional_subjects(&contents), chain);
    assert!(contents.mac_verified);
}

/// `-nomac` also leaves the certificate unencrypted, producing the same two-data-safe layout
/// without MacData.
#[test]
fn openssl_nomac_two_data_safes() {
    let creds = openssl_creds();
    let p12 = openssl_export(&creds, &["-nomac"]);
    assert_eq!(safe_types(&p12), ["data", "data"]);

    let contents = parse_pkcs12(&p12, PASSWORD).expect("parse -nomac");
    assert_eq!(*contents.key_der, creds.key_der);
    assert_eq!(subject(&contents.certificate.der), subject(&creds.leaf_der));
    assert!(!contents.mac_verified);
}

// ---------------------------------------------------------------------------
// Layouts OpenSSL does not emit, assembled from builder output
// ---------------------------------------------------------------------------

const KEY: &[u8] = include_bytes!("examples/key.der");
const CERT: &[u8] = include_bytes!("examples/cert.der");
const SECOND_CERT: &[u8] = include_bytes!("../examples/GoodCACert.der");

/// Safes of a builder-made object: `[encryptedData (certificate), data (key)]`.
fn builder_safes(cert_der: &[u8]) -> (ContentInfo, ContentInfo) {
    let cert = Certificate::from_der(cert_der).unwrap();
    let mut builder = Pkcs12Builder::new();
    builder.omit_mac().iterations(Some(2048)).unwrap();
    let p12 = builder
        .build_with_rng(&cert, KEY, PASSWORD, &mut rand::rng())
        .unwrap();

    let pfx = Pfx::from_der(&p12).unwrap();
    let mut safes = get_auth_safes(&pfx.auth_safe.content).unwrap();
    assert_eq!(safes.len(), 2);
    let key_safe = safes.pop().unwrap();
    let cert_safe = safes.pop().unwrap();
    assert_eq!(cert_safe.content_type, ID_ENCRYPTED_DATA);
    assert_eq!(key_safe.content_type, ID_DATA);
    (cert_safe, key_safe)
}

/// A PFX without MacData whose AuthenticatedSafe holds `safes` in the given order.
fn assemble(safes: Vec<ContentInfo>) -> Vec<u8> {
    let content = OctetString::new(safes.to_der().unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    Pfx {
        version: Version::V3,
        auth_safe: ContentInfo {
            content_type: ID_DATA,
            content: Any::from_der(&content).unwrap(),
        },
        mac_data: None,
    }
    .to_der()
    .unwrap()
}

/// Two encryptedData safes, each with one certificate: both certificates must be returned.
#[test]
fn two_encrypted_data_safes_keep_all_certs() {
    let (first_certs, key_safe) = builder_safes(CERT);
    let (second_certs, _) = builder_safes(SECOND_CERT);
    let p12 = assemble(vec![first_certs, second_certs, key_safe]);
    assert_eq!(safe_types(&p12), ["encryptedData", "encryptedData", "data"]);

    let contents = parse_pkcs12(&p12, PASSWORD).expect("parse two encryptedData safes");
    assert_eq!(*contents.key_der, KEY);
    assert_eq!(subject(&contents.certificate.der), subject(CERT));
    assert_eq!(additional_subjects(&contents), [subject(SECOND_CERT)]);
}

/// A second key bag must be reported, not silently used in place of the first.
#[test]
fn second_key_bag_is_an_error() {
    let (cert_safe, first_key) = builder_safes(CERT);
    let (_, second_key) = builder_safes(SECOND_CERT);
    let p12 = assemble(vec![cert_safe, first_key, second_key]);
    assert_eq!(safe_types(&p12), ["encryptedData", "data", "data"]);

    let err = match parse_pkcs12(&p12, PASSWORD) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("a second key bag was accepted"),
    };
    assert!(
        err.contains("more than one key bag"),
        "unexpected error: {err}"
    );
}
