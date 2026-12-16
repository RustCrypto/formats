//! PKIX Certificate Policies extension

use alloc::{string::String, vec::Vec};

use const_oid::AssociatedOid;
use const_oid::db::rfc5912::ID_CE_CERTIFICATE_POLICIES;
use der::asn1::{BmpString, Ia5String, ObjectIdentifier, Uint};
use der::{Any, Choice, Sequence, ValueOrd};

/// CertificatePolicies as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// CertificatePolicies ::= SEQUENCE SIZE (1..MAX) OF PolicyInformation
/// ```
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
//  If this extension is
//  critical, the path validation software MUST be able to interpret this
//  extension (including the optional qualifier), or MUST reject the
//  certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificatePolicies(pub Vec<PolicyInformation>);

impl AssociatedOid for CertificatePolicies {
    const OID: ObjectIdentifier = ID_CE_CERTIFICATE_POLICIES;
}

impl_newtype!(CertificatePolicies, Vec<PolicyInformation>);
impl_extension!(CertificatePolicies);

/// PolicyInformation as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// PolicyInformation ::= SEQUENCE {
///     policyIdentifier   CertPolicyId,
///     policyQualifiers   SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL
/// }
///
/// CertPolicyId ::= OBJECT IDENTIFIER
/// ```
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
#[allow(missing_docs)]
pub struct PolicyInformation {
    pub policy_identifier: ObjectIdentifier,
    pub policy_qualifiers: Option<Vec<PolicyQualifierInfo>>,
}

/// PolicyQualifierInfo as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// PolicyQualifierInfo ::= SEQUENCE {
///     policyQualifierId  PolicyQualifierId,
///     qualifier          ANY DEFINED BY policyQualifierId
/// }
/// ```
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
#[allow(missing_docs)]
pub struct PolicyQualifierInfo {
    pub policy_qualifier_id: ObjectIdentifier,
    pub qualifier: Option<Any>,
}

/// CpsUri as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// CPSuri ::= IA5String
/// ```
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
pub type CpsUri = Ia5String;

/// UserNotice as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// UserNotice ::= SEQUENCE {
///     noticeRef        NoticeReference OPTIONAL,
///     explicitText     DisplayText OPTIONAL
/// }
/// ```
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct UserNotice {
    pub notice_ref: Option<NoticeReference>,
    pub explicit_text: Option<DisplayText>,
}

/// NoticeReference as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// NoticeReference ::= SEQUENCE {
///      organization     DisplayText,
///      noticeNumbers    SEQUENCE OF INTEGER }
/// ```
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct NoticeReference {
    pub organization: DisplayText,
    pub notice_numbers: Option<Vec<Uint>>,
}

/// DisplayText as defined in [RFC 5280 Section 4.2.1.4].
///
/// ```text
/// DisplayText ::= CHOICE {
///     ia5String        IA5String      (SIZE (1..200)),
///     visibleString    VisibleString  (SIZE (1..200)),
///     bmpString        BMPString      (SIZE (1..200)),
///     utf8String       UTF8String     (SIZE (1..200))
/// }
/// ```
///
/// The `visibleString` option is not yet supported: [`der`] has
/// `Tag::VisibleString` but no corresponding `asn1` type to hold the
/// value.
///
/// Note that RFC 5280's guidance on which alternative to use was replaced
/// by [RFC 6818 Section 3]: `utf8String` remains preferred,
/// `visibleString` and `bmpString` became "acceptable but less preferred
/// alternatives" where RFC 5280 had forbidden them, and `ia5String`
/// became a MUST NOT where RFC 5280 had permitted it.
///
/// [RFC 5280 Section 4.2.1.4]: https://www.rfc-editor.org/info/rfc5280#section-4.2.1.4
/// [RFC 6818 Section 3]: https://www.rfc-editor.org/info/rfc6818#section-3
#[derive(Choice, Clone, Debug, Eq, PartialEq)]
#[allow(missing_docs)]
pub enum DisplayText {
    #[asn1(type = "IA5String")]
    Ia5String(Ia5String),

    #[asn1(type = "BMPString")]
    BmpString(BmpString),

    #[asn1(type = "UTF8String")]
    Utf8String(String),
}

#[cfg(test)]
mod tests {
    use super::{DisplayText, NoticeReference, UserNotice};
    use alloc::string::ToString;
    use der::{Decode, Encode};
    use hex_literal::hex;

    /// A `UserNotice` carrying a `noticeRef`, which could not be decoded
    /// while `notice_ref` was typed as a `GeneralizedTime`.
    ///
    /// ```text
    /// SEQUENCE {
    ///   SEQUENCE {                      -- NoticeReference
    ///     UTF8String "ACME",            -- organization
    ///     SEQUENCE { INTEGER 1 } },     -- noticeNumbers
    ///   UTF8String "Example notice" }   -- explicitText
    /// ```
    #[test]
    fn decode_user_notice_with_notice_ref() {
        let der = hex!(
            "301D"
            "300B"
            "0C0441434D45"
            "3003020101"
            "0C0E4578616D706C65206E6F74696365"
        );
        let notice = UserNotice::from_der(&der).expect("UserNotice with a noticeRef decodes");

        let notice_ref: &NoticeReference =
            notice.notice_ref.as_ref().expect("noticeRef is present");
        assert_eq!(
            notice_ref.organization,
            DisplayText::Utf8String("ACME".into())
        );
        assert_eq!(
            notice.explicit_text,
            Some(DisplayText::Utf8String("Example notice".into()))
        );
        assert_eq!(notice.to_der().expect("re-encodes"), der);
    }

    /// `explicitText` as a `BMPString`. RFC 5280 forbade this encoding and
    /// RFC 6818 Section 3 made it acceptable, so a conforming
    /// RFC 6818-era notice may use it.
    ///
    /// ```text
    /// SEQUENCE { BMPString "Hi" }
    /// ```
    #[test]
    fn decode_user_notice_with_bmp_string_explicit_text() {
        let der = hex!("3006" "1E0400480069");
        let notice = UserNotice::from_der(&der).expect("BMPString explicitText decodes");

        assert!(notice.notice_ref.is_none());
        match notice
            .explicit_text
            .as_ref()
            .expect("explicitText is present")
        {
            DisplayText::BmpString(s) => assert_eq!(s.to_string(), "Hi"),
            other => panic!("expected BmpString, got {other:?}"),
        }
        assert_eq!(notice.to_der().expect("re-encodes"), der);
    }

    /// The two alternatives that already worked, so the additions above
    /// are shown not to have disturbed them.
    #[test]
    fn decode_user_notice_with_ia5_and_utf8_explicit_text() {
        let ia5 = hex!("3004" "16024869");
        match UserNotice::from_der(&ia5)
            .expect("decodes")
            .explicit_text
            .expect("explicitText is present")
        {
            DisplayText::Ia5String(s) => assert_eq!(s.to_string(), "Hi"),
            other => panic!("expected Ia5String, got {other:?}"),
        }

        let utf8 = hex!("3004" "0C024869");
        assert_eq!(
            UserNotice::from_der(&utf8).expect("decodes").explicit_text,
            Some(DisplayText::Utf8String("Hi".into()))
        );
    }
}
