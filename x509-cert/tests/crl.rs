use der::{Decode, Encode};
use x509_cert::{certificate::Rfc5280, crl::CertificateList};

#[test]
fn decode_crl() {
    // vanilla CRL from PKITS
    let der_encoded_cert = include_bytes!("examples/GoodCACRL.crl");
    let crl = CertificateList::<Rfc5280>::from_der(der_encoded_cert).unwrap();
    assert_eq!(2, crl.tbs_cert_list.crl_extensions.unwrap().len());
    assert_eq!(2, crl.tbs_cert_list.revoked_certificates.unwrap().len());

    // CRL with an entry with no entry extensions
    let der_encoded_cert = include_bytes!("examples/tscpbcasha256.crl");
    let crl = CertificateList::<Rfc5280>::from_der(der_encoded_cert).unwrap();
    assert_eq!(2, crl.tbs_cert_list.crl_extensions.unwrap().len());
    assert_eq!(4, crl.tbs_cert_list.revoked_certificates.unwrap().len());
}

#[test]
fn decode_v1_crl_without_version() {
    // v1 CRL: TBSCertList.version is OPTIONAL (absent means v1) per RFC 5280 §5.1.
    // Before the fix this failed with "unexpected ASN.1 DER tag: expected INTEGER,
    // got SEQUENCE" because `version` was a required field.
    let crl = hex_literal::hex!(
        "3044" "302f" "300d06092a864886f70d01010b0500"
        "300f310d300b06035504030c0474657374" "170d3236303130313030303030305a"
        "300d06092a864886f70d01010b0500" "03020000"
    );
    let crl = CertificateList::<Rfc5280>::from_der(&crl).unwrap();
    // Absent version decodes as the default (v1 => `Version` default = 0).
    assert_eq!(crl.tbs_cert_list.version, x509_cert::certificate::Version::V1);
    // And it round-trips back to identical DER.
    let reencoded = crl.to_der().unwrap();
    let orig = hex_literal::hex!(
        "3044" "302f" "300d06092a864886f70d01010b0500"
        "300f310d300b06035504030c0474657374" "170d3236303130313030303030305a"
        "300d06092a864886f70d01010b0500" "03020000"
    );
    assert_eq!(reencoded.as_slice(), orig.as_slice());
}
