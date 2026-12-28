//! Tests for `ObjectIdentifier`.

// TODO(tarcieri): test full set of OID encoding constraints specified here:
// <https://misc.daniel-marschall.de/asn.1/oid_facts.html>

use const_oid::{Error, ObjectIdentifier, ObjectIdentifierRef};
use hex_literal::hex;
use std::string::ToString;

/// Example OID value with a root arc of `0` (and large arc).
const EXAMPLE_OID_0_STR: &str = "0.9.2342.19200300.100.1.1";
const EXAMPLE_OID_0_BER: &[u8] = &hex!("0992268993F22C640101");
const EXAMPLE_OID_0: ObjectIdentifier = ObjectIdentifier::new_unwrap(EXAMPLE_OID_0_STR);

/// Example OID value with a root arc of `1`.
const EXAMPLE_OID_1_STR: &str = "1.2.840.10045.2.1";
const EXAMPLE_OID_1_BER: &[u8] = &hex!("2A8648CE3D0201");
const EXAMPLE_OID_1: ObjectIdentifier = ObjectIdentifier::new_unwrap(EXAMPLE_OID_1_STR);

/// Example OID value with a root arc of `2`.
const EXAMPLE_OID_2_STR: &str = "2.16.840.1.101.3.4.1.42";
const EXAMPLE_OID_2_BER: &[u8] = &hex!("60864801650304012A");
const EXAMPLE_OID_2: ObjectIdentifier = ObjectIdentifier::new_unwrap(EXAMPLE_OID_2_STR);

/// Example OID value with a large arc
const EXAMPLE_OID_LARGE_ARC_0_STR: &str = "1.2.16384";
const EXAMPLE_OID_LARGE_ARC_0_BER: &[u8] = &hex!("2A818000");
const EXAMPLE_OID_LARGE_ARC_0: ObjectIdentifier =
    ObjectIdentifier::new_unwrap(crate::EXAMPLE_OID_LARGE_ARC_0_STR);

/// Example OID value with a large arc
const EXAMPLE_OID_LARGE_ARC_1_STR: &str = "1.1.1.60817410.1";
const EXAMPLE_OID_LARGE_ARC_1_BER: &[u8] = &hex!("29019D80800201");
const EXAMPLE_OID_LARGE_ARC_1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap(EXAMPLE_OID_LARGE_ARC_1_STR);

/// Example OID value with a large arc (namely `u32::MAX`, the edge case)
const EXAMPLE_OID_LARGE_ARC_2_STR: &str = "1.2.4294967295";
const EXAMPLE_OID_LARGE_ARC_2_BER: &[u8] = &hex!("2A8FFFFFFF7F");
const EXAMPLE_OID_LARGE_ARC_2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap(crate::EXAMPLE_OID_LARGE_ARC_2_STR);

/// Create an OID from a string.
pub fn oid(s: &str) -> ObjectIdentifier {
    ObjectIdentifier::new(s).unwrap()
}

/// 0.9.2342.19200300.100.1.1
#[test]
fn from_bytes_oid_0() {
    let oid = ObjectIdentifier::from_bytes(EXAMPLE_OID_0_BER).unwrap();
    assert_eq!(oid, EXAMPLE_OID_0);
    assert_eq!(oid.arc(0).unwrap(), 0);
    assert_eq!(oid.arc(1).unwrap(), 9);
    assert_eq!(oid.arc(2).unwrap(), 2342);
}

/// 1.2.840.10045.2.1
#[test]
fn from_bytes_oid_1() {
    let oid = ObjectIdentifier::from_bytes(EXAMPLE_OID_1_BER).unwrap();
    assert_eq!(oid, EXAMPLE_OID_1);
    assert_eq!(oid.arc(0).unwrap(), 1);
    assert_eq!(oid.arc(1).unwrap(), 2);
    assert_eq!(oid.arc(2).unwrap(), 840);
}

/// 2.16.840.1.101.3.4.1.42
#[test]
fn from_bytes_oid_2() {
    let oid = ObjectIdentifier::from_bytes(EXAMPLE_OID_2_BER).unwrap();
    assert_eq!(oid, EXAMPLE_OID_2);
    assert_eq!(oid.arc(0).unwrap(), 2);
    assert_eq!(oid.arc(1).unwrap(), 16);
    assert_eq!(oid.arc(2).unwrap(), 840);
}

/// X.690, Section 8.19 gives 2.999.3 as an example. For its parent the
/// decoder exhausts the input before the iterator yields the second arc.
#[test]
fn multi_byte_root() {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.999.3");
    assert_eq!(OID.as_bytes(), &hex!("883703"));
    assert_eq!(OID.to_string(), "2.999.3");

    let parent = OID.parent().unwrap();
    assert_eq!(parent.as_bytes(), &hex!("8837"));
    assert!(parent.arcs().eq([2, 999]));
    assert_eq!(parent.push_arc(3).unwrap(), OID);
    assert_eq!(parent.parent(), None);
}

#[test]
fn root_arc_boundaries() {
    // The first arc changes at 40 and 80. Under root 2 the second arc
    // can exceed 39, and 80 + 48 is the first value needing two octets.
    for (arcs, bytes) in [
        ([0, 39, 3], &hex!("2703")[..]),
        ([1, 0, 3], &hex!("2803")),
        ([1, 39, 3], &hex!("4F03")),
        ([2, 0, 3], &hex!("5003")),
        ([2, 39, 3], &hex!("7703")),
        ([2, 40, 3], &hex!("7803")),
        ([2, 47, 3], &hex!("7F03")),
        ([2, 48, 3], &hex!("810003")),
        // The 2^32 subidentifier from #2412 fits here after subtracting 80.
        ([2, 4_294_967_216, 3], &hex!("908080800003")),
        ([2, u32::MAX, 3], &hex!("908080804F03")),
    ] {
        let oid = ObjectIdentifier::from_arcs(arcs).unwrap();
        assert_eq!(oid.as_bytes(), bytes);
        assert_eq!(ObjectIdentifier::from_bytes(bytes).unwrap(), oid);
        let borrowed = ObjectIdentifierRef::from_bytes(bytes).unwrap();
        assert!(borrowed.arcs().eq(arcs));
    }

    for first in [0, 1] {
        assert_eq!(
            ObjectIdentifier::from_arcs([first, 40, 3]),
            Err(Error::ArcInvalid { arc: 40 })
        );
    }

    // Subtract the root offset before checking whether the second arc fits.
    assert_eq!(
        ObjectIdentifier::from_bytes(&hex!("908080805003")),
        Err(Error::ArcTooBig)
    );

    // A sixth base-128 digit exceeds both the packed and ordinary limits.
    for bytes in [&hex!("818080808000")[..], &hex!("2A818080808000")] {
        assert_eq!(ObjectIdentifier::from_bytes(bytes), Err(Error::ArcTooBig));
    }

    // A value of 2^64 must fail during accumulation, before the root split.
    assert_eq!(
        ObjectIdentifier::from_bytes(&hex!("82808080808080808000")),
        Err(Error::ArcTooBig)
    );
}

/// Check each seven-bit boundary against fixed bytes in both positions.
/// Values above 79 can encode either a root pair or an ordinary arc.
#[test]
fn subidentifier_widths() {
    for (value, bytes) in [
        (127, &hex!("7F")[..]),
        (128, &hex!("8100")),
        (16_383, &hex!("FF7F")),
        (16_384, &hex!("818000")),
        (2_097_151, &hex!("FFFF7F")),
        (2_097_152, &hex!("81808000")),
        (19_200_300, &hex!("8993F22C")), // #180
        (268_435_455, &hex!("FFFFFF7F")),
        (268_435_456, &hex!("8180808000")),
        (270_000_000, &hex!("8180DFBF00")),   // #1752
        (1_111_111_111, &hex!("8491E8EB47")), // #1585
        (0x44332211, &hex!("84A1CCC411")),
    ] {
        let arcs = [2, value - 80, value];
        let expected = [bytes, bytes].concat();
        let oid = ObjectIdentifier::from_bytes(&expected).unwrap();
        assert!(oid.arcs().eq(arcs));
        assert_eq!(
            ObjectIdentifier::from_arcs(arcs).unwrap().as_bytes(),
            expected
        );
    }
}

#[test]
fn owned_length_limits() {
    // A two-octet root fits exactly, but leaves no space for a child.
    let root = ObjectIdentifier::<2>::from_bytes_sized(&hex!("8837")).unwrap();
    assert_eq!(root.push_arc(0), Err(Error::Length));
    assert_eq!(
        ObjectIdentifier::<1>::from_bytes_sized(&hex!("8837")),
        Err(Error::Length)
    );

    // A larger array cannot extend the one-byte length field. The borrowed
    // representation has no such limit.
    type Large = ObjectIdentifier<256>;
    let full = Large::from_bytes_sized(&[0; 255]).unwrap();
    assert_eq!(full.as_bytes().len(), 255);
    assert_eq!(full.push_arc(0), Err(Error::Length));
    let borrowed = ObjectIdentifierRef::from_bytes(&[0; 256]).unwrap();
    assert_eq!(borrowed.arcs().count(), 257);
    assert_eq!(Large::try_from(borrowed), Err(Error::Length));
}

#[test]
fn reject_nonminimal_or_truncated_subidentifiers() {
    for bytes in [
        &hex!("802A03")[..],
        &hex!("2A8003"),
        &hex!("2A8000"),
        &hex!("80883703"),
        &hex!("2A808648"),
        &hex!("88"),
        &hex!("883781"),
    ] {
        assert_eq!(ObjectIdentifierRef::from_bytes(bytes), Err(Error::Base128));
        assert_eq!(ObjectIdentifier::from_bytes(bytes), Err(Error::Base128));
    }

    // An interior 0x80 contributes a zero digit in either position.
    let oid = ObjectIdentifier::from_bytes(&hex!("818000818000")).unwrap();
    assert!(oid.arcs().eq([2, 16304, 16384]));
}

/// 1.2.16384
#[test]
fn from_bytes_oid_largearc_0() {
    let oid = ObjectIdentifier::from_bytes(EXAMPLE_OID_LARGE_ARC_0_BER).unwrap();
    assert_eq!(oid, EXAMPLE_OID_LARGE_ARC_0);
    assert_eq!(oid.arc(0).unwrap(), 1);
    assert_eq!(oid.arc(1).unwrap(), 2);
    assert_eq!(oid.arc(2).unwrap(), 16384);
    assert_eq!(oid.arc(3), None);
}

/// 1.1.1.60817410.1
#[test]
fn from_bytes_oid_largearc_1() {
    let oid = ObjectIdentifier::from_bytes(EXAMPLE_OID_LARGE_ARC_1_BER).unwrap();
    assert_eq!(oid, EXAMPLE_OID_LARGE_ARC_1);
    assert_eq!(oid.arc(0).unwrap(), 1);
    assert_eq!(oid.arc(1).unwrap(), 1);
    assert_eq!(oid.arc(2).unwrap(), 1);
    assert_eq!(oid.arc(3).unwrap(), 60817410);
    assert_eq!(oid.arc(4).unwrap(), 1);
    assert_eq!(oid.arc(5), None);
}

/// 1.2.4294967295
#[test]
fn from_bytes_oid_largearc_2() {
    let oid = ObjectIdentifier::from_bytes(EXAMPLE_OID_LARGE_ARC_2_BER).unwrap();
    assert_eq!(oid, EXAMPLE_OID_LARGE_ARC_2);
    assert_eq!(oid.arc(0).unwrap(), 1);
    assert_eq!(oid.arc(1).unwrap(), 2);
    assert_eq!(oid.arc(2).unwrap(), 4294967295);
    assert_eq!(oid.arc(3), None);

    // Empty
    assert_eq!(ObjectIdentifier::from_bytes(&[]), Err(Error::Empty));
}

/// An arc whose base 128 encoding denotes a value greater than `u32::MAX` (the
/// `Arc` bound) must be rejected rather than silently truncated by the decoder.
///
/// `u32::MAX` (`2A 8F FF FF FF 7F`) is the largest valid arc; incrementing the
/// leading arc byte to `0x90` denotes `2^32` (and `... 05` denotes `2^32 + 5`),
/// both of which exceed `u32::MAX`.
#[test]
fn from_bytes_reject_arc_above_u32_max() {
    // Sanity check: the largest in-range arc (`u32::MAX`) still decodes.
    assert_eq!(
        ObjectIdentifier::from_bytes(&[0x2A, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F])
            .unwrap()
            .arc(2),
        Some(4294967295),
    );

    // `1.2.4294967296` (`2^32`) -- previously truncated to `1.2.0`.
    assert_eq!(
        ObjectIdentifier::from_bytes(&[0x2A, 0x90, 0x80, 0x80, 0x80, 0x00]),
        Err(Error::ArcTooBig),
    );

    // `1.2.4294967301` (`2^32 + 5`) -- previously truncated to `1.2.5`.
    assert_eq!(
        ObjectIdentifier::from_bytes(&[0x2A, 0x90, 0x80, 0x80, 0x80, 0x05]),
        Err(Error::ArcTooBig),
    );
}

#[test]
fn from_str() {
    let oid0 = EXAMPLE_OID_0_STR.parse::<ObjectIdentifier>().unwrap();
    assert_eq!(oid0.arc(0).unwrap(), 0);
    assert_eq!(oid0.arc(1).unwrap(), 9);
    assert_eq!(oid0, EXAMPLE_OID_0);

    let oid1 = EXAMPLE_OID_1_STR.parse::<ObjectIdentifier>().unwrap();
    assert_eq!(oid1.arc(0).unwrap(), 1);
    assert_eq!(oid1.arc(1).unwrap(), 2);
    assert_eq!(oid1, EXAMPLE_OID_1);

    let oid2 = EXAMPLE_OID_2_STR.parse::<ObjectIdentifier>().unwrap();
    assert_eq!(oid2.arc(0).unwrap(), 2);
    assert_eq!(oid2.arc(1).unwrap(), 16);
    assert_eq!(oid2, EXAMPLE_OID_2);

    let oid_largearc0 = EXAMPLE_OID_LARGE_ARC_0_STR
        .parse::<ObjectIdentifier>()
        .unwrap();
    assert_eq!(oid_largearc0.arc(0).unwrap(), 1);
    assert_eq!(oid_largearc0.arc(1).unwrap(), 2);
    assert_eq!(oid_largearc0.arc(2).unwrap(), 16384);
    assert_eq!(oid_largearc0, EXAMPLE_OID_LARGE_ARC_0);

    let oid_largearc1 = EXAMPLE_OID_LARGE_ARC_1_STR
        .parse::<ObjectIdentifier>()
        .unwrap();
    assert_eq!(oid_largearc1.arc(0).unwrap(), 1);
    assert_eq!(oid_largearc1.arc(1).unwrap(), 1);
    assert_eq!(oid_largearc1.arc(2).unwrap(), 1);
    assert_eq!(oid_largearc1.arc(3).unwrap(), 60817410);
    assert_eq!(oid_largearc1.arc(4).unwrap(), 1);
    assert_eq!(oid_largearc1, EXAMPLE_OID_LARGE_ARC_1);

    let oid_largearc2 = EXAMPLE_OID_LARGE_ARC_2_STR
        .parse::<ObjectIdentifier>()
        .unwrap();
    assert_eq!(oid_largearc2.arc(0).unwrap(), 1);
    assert_eq!(oid_largearc2.arc(1).unwrap(), 2);
    assert_eq!(oid_largearc2.arc(2).unwrap(), 4294967295);
    assert_eq!(oid_largearc2, EXAMPLE_OID_LARGE_ARC_2);

    // Truncated
    assert_eq!(
        "1.2.840.10045.2.".parse::<ObjectIdentifier>(),
        Err(Error::TrailingDot)
    );

    // Invalid first arc
    assert_eq!(
        "3.2.840.10045.2.1".parse::<ObjectIdentifier>(),
        Err(Error::ArcInvalid { arc: 3 })
    );

    // Invalid second arc
    assert_eq!(
        "1.40.840.10045.2.1".parse::<ObjectIdentifier>(),
        Err(Error::ArcInvalid { arc: 40 })
    );
}

#[test]
fn display() {
    assert_eq!(EXAMPLE_OID_0.to_string(), EXAMPLE_OID_0_STR);
    assert_eq!(EXAMPLE_OID_1.to_string(), EXAMPLE_OID_1_STR);
    assert_eq!(EXAMPLE_OID_2.to_string(), EXAMPLE_OID_2_STR);
    assert_eq!(
        EXAMPLE_OID_LARGE_ARC_0.to_string(),
        EXAMPLE_OID_LARGE_ARC_0_STR
    );
    assert_eq!(
        EXAMPLE_OID_LARGE_ARC_1.to_string(),
        EXAMPLE_OID_LARGE_ARC_1_STR
    );
    assert_eq!(
        EXAMPLE_OID_LARGE_ARC_2.to_string(),
        EXAMPLE_OID_LARGE_ARC_2_STR
    );
}

#[test]
fn try_from_u32_slice() {
    let oid1 = ObjectIdentifier::from_arcs([1, 2, 840, 10045, 2, 1]).unwrap();
    assert_eq!(oid1.arc(0).unwrap(), 1);
    assert_eq!(oid1.arc(1).unwrap(), 2);
    assert_eq!(EXAMPLE_OID_1, oid1);

    let oid2 = ObjectIdentifier::from_arcs([2, 16, 840, 1, 101, 3, 4, 1, 42]).unwrap();
    assert_eq!(oid2.arc(0).unwrap(), 2);
    assert_eq!(oid2.arc(1).unwrap(), 16);
    assert_eq!(EXAMPLE_OID_2, oid2);

    // Invalid first arc
    assert_eq!(
        ObjectIdentifier::from_arcs([3, 2, 840, 10045, 3, 1, 7]),
        Err(Error::ArcInvalid { arc: 3 })
    );

    // Invalid second arc
    assert_eq!(
        ObjectIdentifier::from_arcs([1, 40, 840, 10045, 3, 1, 7]),
        Err(Error::ArcInvalid { arc: 40 })
    );
}

#[test]
fn as_bytes() {
    assert_eq!(EXAMPLE_OID_1.as_bytes(), EXAMPLE_OID_1_BER);
    assert_eq!(EXAMPLE_OID_2.as_bytes(), EXAMPLE_OID_2_BER);
}

#[test]
fn as_oid_ref() {
    assert_eq!(
        EXAMPLE_OID_0.as_bytes(),
        EXAMPLE_OID_0.as_oid_ref().as_bytes()
    );
}

#[test]
fn parse_empty() {
    assert_eq!(ObjectIdentifier::new(""), Err(Error::Empty));
}

#[test]
fn parse_invalid_first_arc() {
    assert_eq!(
        ObjectIdentifier::new("3.2.840.10045.3.1.7"),
        Err(Error::ArcInvalid { arc: 3 })
    );
}

#[test]
fn parse_invalid_second_arc() {
    assert_eq!(
        ObjectIdentifier::new("1.40.840.10045.3.1.7"),
        Err(Error::ArcInvalid { arc: 40 })
    );
}

#[test]
fn parse_invalid_repeat_dots() {
    assert_eq!(ObjectIdentifier::new("1.2..3.4"), Err(Error::RepeatedDot))
}

#[test]
fn parent() {
    let child = oid("1.2.3.4");
    let parent = child.parent().unwrap();
    assert_eq!(parent, oid("1.2.3"));

    let parent = parent.parent().unwrap();
    assert_eq!(parent, oid("1.2"));
    assert_eq!(parent.parent(), None);
}

#[test]
fn push_arc() {
    let parent = oid("1.2.3");
    assert_eq!(parent.push_arc(4).unwrap(), oid("1.2.3.4"));
}

#[test]
fn starts_with() {
    let child = ObjectIdentifier::new("1.2.3.4.5").unwrap();
    assert!(child.starts_with(oid("1.2.3.4.5")));
    assert!(child.starts_with(oid("1.2.3.4")));
    assert!(child.starts_with(oid("1.2.3")));

    assert!(!child.starts_with(oid("1.2.4")));
    assert!(!child.starts_with(oid("2.2.3")));
    assert!(!child.starts_with(oid("1.2.3.4.5.6")));
}
