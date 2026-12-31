//! ASN.1 `REAL` support.

// TODO(tarcieri): checked arithmetic
#![allow(
    clippy::cast_lossless,
    clippy::cast_sign_loss,
    clippy::arithmetic_side_effects
)]

use crate::{
    BytesRef, DecodeValue, EncodeValue, Error, FixedTag, Header, Length, Reader, Result, StringRef,
    Tag, Writer,
};

use super::integer::uint::strip_leading_zeroes;

/// Number of bits in the fraction field of an IEEE 754 binary64 value.
const FRACTION_BITS: u32 = 52;

/// Mask selecting the fraction field of an IEEE 754 binary64 value.
const FRACTION_MASK: u64 = (1 << FRACTION_BITS) - 1;

/// Unbiased exponent of the least significant fraction bit of the smallest normal binary64 value.
const MIN_NORMAL_LSB_EXPONENT: i32 = -1074;

impl<'a> DecodeValue<'a> for f64 {
    type Error = Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> Result<Self> {
        let bytes = <&'a BytesRef>::decode_value(reader, header)?.as_slice();

        if header.length() == Length::ZERO {
            Ok(0.0)
        } else if is_nth_bit_one::<7>(bytes) {
            // Binary encoding from section 8.5.7 applies
            let sign: u64 = u64::from(is_nth_bit_one::<6>(bytes));

            // Section 8.5.7.2: Check the base -- the DER specs say that only base 2 should be supported in DER
            let base = mnth_bits_to_u8::<5, 4>(bytes);

            if base != 0 {
                // Real related error: base is not DER compliant (base encoded in enum)
                return Err(reader.error(Tag::Real.value_error()));
            }

            // Section 8.5.7.3
            let scaling_factor = mnth_bits_to_u8::<3, 2>(bytes);

            // Section 8.5.7.4: the exponent is a two's complement binary number
            let (exponent, mantissa_start) = match mnth_bits_to_u8::<1, 0>(bytes) {
                0 => match bytes.get(1) {
                    Some(&e) => (i16::from(i8::from_be_bytes([e])), 2),
                    // Section 8.5.7.4: the exponent octet must follow the control octet
                    None => return Err(reader.error(Tag::Real.value_error())),
                },
                1 => match bytes.get(1..3) {
                    Some(&[e0, e1]) => (i16::from_be_bytes([e0, e1]), 3),
                    // Section 8.5.7.4: both exponent octets must follow the control octet
                    _ => return Err(reader.error(Tag::Real.value_error())),
                },
                _ => {
                    // Real related error: encoded exponent cannot be represented on an IEEE-754 double
                    return Err(reader.error(Tag::Real.value_error()));
                }
            };

            // Section 8.5.7.5: Read the remaining bytes for the mantissa
            let mantissa_bytes = &bytes[mantissa_start..];
            if mantissa_bytes.len() > 8 {
                // Real related error: mantissa does not fit in a u64
                return Err(reader.error(Tag::Real.value_error()));
            }
            let mut n_bytes = [0x0; 8];
            for (pos, byte) in mantissa_bytes.iter().rev().enumerate() {
                n_bytes[7 - pos] = *byte;
            }
            let mantissa = u64::from_be_bytes(n_bytes);
            if mantissa == 0 {
                // Section 8.5.2: zero is encoded with no contents octets
                return Err(reader.error(Tag::Real.value_error()));
            }

            // Section 8.5.7: the value is `mantissa * 2^scaling_factor * 2^exponent`
            let exponent = i32::from(exponent) + i32::from(scaling_factor);
            binary_to_f64(sign, mantissa, exponent)
                .ok_or_else(|| reader.error(Tag::Real.value_error()))
        } else if is_nth_bit_one::<6>(bytes) {
            // This either a special value, or it's the value minus zero is encoded, section 8.5.9 applies
            match mnth_bits_to_u8::<1, 0>(bytes) {
                0 => Ok(f64::INFINITY),
                1 => Ok(f64::NEG_INFINITY),
                2 => Ok(f64::NAN),
                3 => Ok(-0.0_f64),
                _ => Err(reader.error(Tag::Real.value_error())),
            }
        } else {
            let astr = StringRef::from_bytes(&bytes[1..])?;
            match astr.as_str().parse::<f64>() {
                Ok(val) => Ok(val),
                // Real related error: encoding not supported or malformed
                Err(_) => Err(reader.error(Tag::Real.value_error())),
            }
        }
    }
}

impl EncodeValue for f64 {
    fn value_len(&self) -> Result<Length> {
        if *self == 0.0 && self.is_sign_positive() {
            // Section 8.5.2: plus zero is encoded with no contents octets
            Ok(Length::ZERO)
        } else if self.is_nan() || self.is_infinite() || *self == 0.0 {
            // NaN, infinite (positive or negative), or negative zero: section 8.5.9
            Ok(Length::ONE)
        } else {
            let (_negative, exponent, mantissa) = binary_parts(*self);
            let exponent_len = if i8::try_from(exponent).is_ok() {
                1u8
            } else {
                2
            };
            let mantissa_len =
                mantissa.to_be_bytes().len() - (mantissa.leading_zeros() / 8) as usize;
            Length::ONE + Length::from(exponent_len) + Length::try_from(mantissa_len)?
        }
    }

    fn encode_value(&self, writer: &mut impl Writer) -> Result<()> {
        if *self == 0.0 && self.is_sign_positive() {
            // Section 8.5.2: plus zero is encoded with no contents octets
            Ok(())
        } else if self.is_nan() {
            // Not a number
            writer.write_byte(0b0100_0010)
        } else if self.is_infinite() {
            if self.is_sign_negative() {
                // Negative infinity
                writer.write_byte(0b0100_0001)
            } else {
                // Plus infinity
                writer.write_byte(0b0100_0000)
            }
        } else if *self == 0.0 {
            // Minus zero
            writer.write_byte(0b0100_0011)
        } else {
            let (negative, exponent, mantissa) = binary_parts(*self);

            // Always use binary encoding, set bit 8 to 1
            let mut first_byte = 0b1000_0000;

            if negative {
                // Section 8.5.7.1: set bit 7 to 1 if negative
                first_byte |= 0b0100_0000;
            }

            // Bits 6 to 3 are 0: base 2 (section 11.3.1) and scaling factor 0.
            // Section 8.5.7.4: encode the exponent as a two's complement number in as few octets as
            // possible. The exponent of a binary64 value is in the range -1074..=971, so it always
            // fits in two octets.
            let exponent_bytes = exponent.to_be_bytes();
            let exponent_bytes = if i8::try_from(exponent).is_ok() {
                &exponent_bytes[1..]
            } else {
                first_byte |= 0b0000_0001;
                &exponent_bytes[..]
            };

            writer.write_byte(first_byte)?;
            writer.write(exponent_bytes)?;

            // Section 8.5.7.5: the mantissa is an unsigned binary number
            writer.write(strip_leading_zeroes(&mantissa.to_be_bytes()))
        }
    }
}

impl FixedTag for f64 {
    const TAG: Tag = Tag::Real;
}

/// Is the N-th bit 1 in the first octet?
/// NOTE: this function is zero indexed
pub(crate) fn is_nth_bit_one<const N: usize>(bytes: &[u8]) -> bool {
    if N < 8 {
        bytes.first().is_some_and(|byte| byte & (1 << N) != 0)
    } else {
        false
    }
}

/// Convert bits M, N into a u8, in the first octet only
pub(crate) fn mnth_bits_to_u8<const M: usize, const N: usize>(bytes: &[u8]) -> u8 {
    let bit_m = is_nth_bit_one::<M>(bytes);
    let bit_n = is_nth_bit_one::<N>(bytes);
    ((bit_m as u8) << 1) | bit_n as u8
}

/// Split a finite, non-zero `f64` into `(negative, exponent, mantissa)` such that
/// `|f| == mantissa * 2^exponent` and `mantissa` is odd, as required by the DER binary encoding
/// (X.690 section 11.3.1).
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
fn binary_parts(f: f64) -> (bool, i16, u64) {
    debug_assert!(f.is_finite() && f != 0.0);

    let bits = f.to_bits();
    let biased_exponent = ((bits >> FRACTION_BITS) & 0x7ff) as i32;
    let fraction = bits & FRACTION_MASK;

    let (mantissa, exponent) = if biased_exponent == 0 {
        // Subnormal: no implicit leading bit
        (fraction, MIN_NORMAL_LSB_EXPONENT)
    } else {
        (
            fraction | (1 << FRACTION_BITS),
            biased_exponent + MIN_NORMAL_LSB_EXPONENT - 1,
        )
    };

    // Section 11.3.1: the mantissa must be odd
    let trailing_zeros = mantissa.trailing_zeros();
    (
        f.is_sign_negative(),
        (exponent + trailing_zeros as i32) as i16,
        mantissa >> trailing_zeros,
    )
}

/// Convert `(-1)^sign * mantissa * 2^exponent` into an `f64`.
///
/// Returns `None` if the value cannot be represented exactly.
fn binary_to_f64(sign: u64, mantissa: u64, exponent: i32) -> Option<f64> {
    debug_assert!(mantissa != 0);

    // Normalize to an odd mantissa so the precision check below is exact
    let trailing_zeros = mantissa.trailing_zeros();
    let mantissa = mantissa >> trailing_zeros;
    let exponent = exponent.checked_add(i32::try_from(trailing_zeros).ok()?)?;

    // Number of significant bits in the mantissa, and the exponent of its most significant bit
    let precision = 64 - mantissa.leading_zeros();
    let msb_exponent = exponent.checked_add(i32::try_from(precision).ok()? - 1)?;

    let bits = if msb_exponent > 1023 {
        // Overflow
        return None;
    } else if msb_exponent >= -1022 {
        // Normal: the leading bit becomes implicit
        if precision > FRACTION_BITS + 1 {
            return None;
        }
        let fraction = (mantissa << (FRACTION_BITS + 1 - precision)) & FRACTION_MASK;
        let biased_exponent = (msb_exponent + 1023) as u64;
        (biased_exponent << FRACTION_BITS) | fraction
    } else {
        // Subnormal: every bit must be at or above the least significant bit of a binary64
        let shift = u32::try_from(exponent.checked_sub(MIN_NORMAL_LSB_EXPONENT)?).ok()?;
        mantissa.checked_shl(shift)?
    };

    Some(f64::from_bits((sign << 63) | bits))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::{Decode, Encode};

    #[test]
    fn decode_subnormal() {
        assert!(f64::from_der(&[0x09, 0x01, 0b0100_0010]).unwrap().is_nan());
        let plus_infty = f64::from_der(&[0x09, 0x01, 0b0100_0000]).unwrap();
        assert!(plus_infty.is_infinite() && plus_infty.is_sign_positive());
        let neg_infty = f64::from_der(&[0x09, 0x01, 0b0100_0001]).unwrap();
        assert!(neg_infty.is_infinite() && neg_infty.is_sign_negative());
        let neg_zero = f64::from_der(&[0x09, 0x01, 0b0100_0011]).unwrap();
        assert!(neg_zero.is_sign_negative() && neg_zero.abs() < f64::EPSILON);
    }

    #[test]
    fn encode_subnormal() {
        // All subnormal fit in three bytes
        let mut buffer = [0u8; 3];
        assert_eq!(
            &[0x09, 0x01, 0b0100_0010],
            f64::NAN.encode_to_slice(&mut buffer).unwrap()
        );
        assert_eq!(
            &[0x09, 0x01, 0b0100_0000],
            f64::INFINITY.encode_to_slice(&mut buffer).unwrap()
        );
        assert_eq!(
            &[0x09, 0x01, 0b0100_0001],
            f64::NEG_INFINITY.encode_to_slice(&mut buffer).unwrap()
        );
        assert_eq!(
            &[0x09, 0x01, 0b0100_0011],
            (-0.0_f64).encode_to_slice(&mut buffer).unwrap()
        );
    }

    #[test]
    fn encdec_normal() {
        // The comments correspond to the decoded value from the ASN.1 playground when the bytes are inputted.
        {
            // rec1value R ::= 0
            let val = 0.0;
            let expected = &[0x09, 0x00];
            let mut buffer = [0u8; 2];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 1, base 2, exponent 0 }
            let val = 1.0;
            let expected = &[0x09, 0x03, 0x80, 0x00, 0x01];
            let mut buffer = [0u8; 5];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -1, base 2, exponent 0 }
            let val = -1.0;
            let expected = &[0x09, 0x03, 0xc0, 0x00, 0x01];
            let mut buffer = [0u8; 5];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -4503599627370497, base 2, exponent -52 }
            let val = -1.0000000000000002;
            let expected = &[
                0x09, 0x09, 0xc0, 0xcc, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 1, base 2, exponent -1022 }
            // NOTE: f64::MIN_EXP == -1021 so the exponent decoded by ASN.1 is what we expect
            let val = f64::MIN_POSITIVE;
            let expected = &[0x09, 0x04, 0x81, 0xfc, 0x02, 0x01];
            let mut buffer = [0u8; 6];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec4value R ::= { mantissa 1, base 2, exponent 3 }
            // rec1value R ::= { mantissa 4503599627370503, base 2, exponent -52 }
            let val = 1.0000000000000016;
            let expected = &[
                0x09, 0x09, 0x80, 0xcc, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec5value R ::= { mantissa 4222124650659841, base 2, exponent 4 }
            // rec1value R ::= { mantissa 31, base 2, exponent 0 }
            let val = 31.0;
            let expected = &[0x09, 0x03, 0x80, 0x00, 0x1f];
            let mut buffer = [0u8; 5];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }
    }

    #[test]
    fn encdec_irrationals() {
        {
            // rec1value R ::= { mantissa 884279719003555, base 2, exponent -48 }
            let val = core::f64::consts::PI;
            let expected = &[
                0x09, 0x09, 0x80, 0xd0, 0x03, 0x24, 0x3f, 0x6a, 0x88, 0x85, 0xa3,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 6121026514868073, base 2, exponent -51 }
            let val = core::f64::consts::E;
            let expected = &[
                0x09, 0x09, 0x80, 0xcd, 0x15, 0xbf, 0x0a, 0x8b, 0x14, 0x57, 0x69,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }
        {
            // rec1value R ::= { mantissa 6243314768165359, base 2, exponent -53 }
            let val = core::f64::consts::LN_2;
            let expected = &[
                0x09, 0x09, 0x80, 0xcb, 0x16, 0x2e, 0x42, 0xfe, 0xfa, 0x39, 0xef,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }
    }

    #[test]
    fn encdec_reasonable_f64() {
        // Tests the encoding and decoding of reals with some arbitrary numbers
        {
            // rec1value R ::= { mantissa 3458970335542867, base 2, exponent -30 }
            let val = 3221417.1584163485;
            let expected = &[
                0x09, 0x09, 0x80, 0xe2, 0x0c, 0x49, 0xea, 0x4a, 0x23, 0x7e, 0x53,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 3587377437721605, base 2, exponent -28 }
            let val = 13364022.365665454;
            let expected = &[
                0x09, 0x09, 0x80, 0xe4, 0x0c, 0xbe, 0xb3, 0x65, 0xd9, 0xc4, 0x05,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -4445206294915391, base 2, exponent -37 }
            let val = -32343.132588105735;
            let expected = &[
                0x09, 0x09, 0xc0, 0xdb, 0x0f, 0xca, 0xe4, 0x3e, 0x29, 0x69, 0x3f,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -7445031482611017, base 2, exponent -38 }
            let val = -27084.866751869475;
            let expected = &[
                0x09, 0x09, 0xc0, 0xda, 0x1a, 0x73, 0x37, 0x78, 0xdc, 0xd5, 0x49,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -2219128190449661, base 2, exponent -43 }
            let val = -252.28566647111404;
            let expected = &[
                0x09, 0x09, 0xc0, 0xd5, 0x07, 0xe2, 0x49, 0x0b, 0x80, 0xb7, 0xfd,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -8106315855878545, base 2, exponent -49 }
            let val = -14.399709612928548;
            let expected = &[
                0x09, 0x09, 0xc0, 0xcf, 0x1c, 0xcc, 0xa6, 0xbd, 0x06, 0xd9, 0x91,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa -1502503564929935, base 2, exponent -54 }
            let val = -0.08340570261832964;
            let expected = &[
                0x09, 0x09, 0xc0, 0xca, 0x05, 0x56, 0x84, 0xdf, 0x42, 0xeb, 0x8f,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 3094737929348681, base 2, exponent -59 }
            let val = 0.00536851453803701;
            let expected = &[
                0x09, 0x09, 0x80, 0xc5, 0x0a, 0xfe, 0xa5, 0xd2, 0xf3, 0xa6, 0x49,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 1041861167490663, base 2, exponent -61 }
            let val = 0.00045183525648866433;
            let expected = &[
                0x09, 0x09, 0x80, 0xc3, 0x03, 0xb3, 0x91, 0x34, 0xcb, 0x26, 0x67,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 4998195777459323, base 2, exponent -67 }
            let val = 0.000033869092002682955;
            let expected = &[
                0x09, 0x09, 0x80, 0xbd, 0x11, 0xc1, 0xd5, 0x23, 0xd5, 0x54, 0x7b,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 5558646129058389, base 2, exponent -72 }
            let val = 0.0000011770891033600088;
            let expected = &[
                0x09, 0x09, 0x80, 0xb8, 0x13, 0xbf, 0x8f, 0x27, 0xf4, 0x62, 0x55,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 4193094257302635, base 2, exponent -76 }
            let val = 0.00000005549514041997082;
            let expected = &[
                0x09, 0x09, 0x80, 0xb4, 0x0e, 0xe5, 0x98, 0xd5, 0xb7, 0x5c, 0x6b,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 3072374882271119, base 2, exponent -81 }
            let val = 0.0000000012707044685547803;
            let expected = &[
                0x09, 0x09, 0x80, 0xaf, 0x0a, 0xea, 0x4f, 0x05, 0x79, 0x7f, 0x8f,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }

        {
            // rec1value R ::= { mantissa 4595251806727861, base 2, exponent -87 }
            let val = 0.00000000002969611878378562;
            let expected = &[
                0x09, 0x09, 0x80, 0xa9, 0x10, 0x53, 0x5b, 0x6f, 0x97, 0xee, 0xb5,
            ];
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(
                expected, encoded,
                "invalid encoding of {val}:\ngot  {encoded:x?}\nwant: {expected:x?}"
            );
            let decoded = f64::from_der(encoded).unwrap();
            assert!(
                (decoded - val).abs() < f64::EPSILON,
                "wanted: {val}\tgot: {decoded}"
            );
        }
    }

    #[test]
    fn reject_non_canonical() {
        assert!(f64::from_der(&[0x09, 0x81, 0x00]).is_err());
    }

    #[test]
    fn validation_cases() {
        // Caveat: these test cases are validated on the ASN.1 playground: https://asn1.io/asn1playground/ .
        // The test case consists in inputting the bytes in the "decode" field and checking that the decoded
        // value corresponds to the one encoded here.
        // This tool encodes _all_ values that are non-zero in the ISO 6093 NR3 representation.
        // This does not seem to perfectly adhere to the ITU specifications, Special Cases section.
        // The implementation of this crate correctly supports decoding such values. It will, however,
        // systematically encode REALs in their base 2 form, with a scaling factor of zero and an
        // odd mantissa (as per section 11.3.1).

        // Positive trivial numbers
        {
            let expect = 10.0;
            let testcase = &[0x09, 0x05, 0x03, 0x31, 0x2E, 0x45, 0x31];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = 100.0;
            let testcase = &[0x09, 0x05, 0x03, 0x31, 0x2E, 0x45, 0x32];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = 101.0;
            let testcase = &[0x09, 0x08, 0x03, 0x31, 0x30, 0x31, 0x2E, 0x45, 0x2B, 0x30];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = 101.0;
            let testcase = &[0x09, 0x08, 0x03, 0x31, 0x30, 0x31, 0x2E, 0x45, 0x2B, 0x30];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = 0.0;
            let testcase = &[0x09, 0x00];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = 951.2357864;
            let testcase = &[
                0x09, 0x0F, 0x03, 0x39, 0x35, 0x31, 0x32, 0x33, 0x35, 0x37, 0x38, 0x36, 0x34, 0x2E,
                0x45, 0x2D, 0x37,
            ];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        // Negative trivial numbers
        {
            let expect = -10.0;
            let testcase = &[0x09, 0x06, 0x03, 0x2D, 0x31, 0x2E, 0x45, 0x31];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = -100.0;
            let testcase = &[0x09, 0x06, 0x03, 0x2D, 0x31, 0x2E, 0x45, 0x32];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = -101.0;
            let testcase = &[
                0x09, 0x09, 0x03, 0x2D, 0x31, 0x30, 0x31, 0x2E, 0x45, 0x2B, 0x30,
            ];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = -0.5;
            let testcase = &[0x09, 0x07, 0x03, 0x2D, 0x35, 0x2E, 0x45, 0x2D, 0x31];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            let expect = -0.0;
            let testcase = &[0x09, 0x03, 0x01, 0x2D, 0x30];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
        {
            // Test NR3 decoding
            let expect = -951.2357864;
            let testcase = &[
                0x09, 0x10, 0x03, 0x2D, 0x39, 0x35, 0x31, 0x32, 0x33, 0x35, 0x37, 0x38, 0x36, 0x34,
                0x2E, 0x45, 0x2D, 0x37,
            ];
            let decoded = f64::from_der(testcase).unwrap();
            assert!(
                (decoded - expect).abs() < f64::EPSILON,
                "wanted: {expect}\tgot: {decoded}"
            );
        }
    }

    #[test]
    fn decode_malformed_binary_encoding_is_an_error() {
        // A mantissa longer than eight octets does not fit in a u64.
        assert!(f64::from_der(&[0x09, 0x0b, 0x80, 0x00, 1, 1, 1, 1, 1, 1, 1, 1, 1]).is_err());
        // A zero mantissa, with no octets or a zero octet: zero has no contents octets.
        assert!(f64::from_der(&[0x09, 0x02, 0x80, 0x00]).is_err());
        assert!(f64::from_der(&[0x09, 0x03, 0x80, 0x00, 0x00]).is_err());
        // Exponents outside the range of an IEEE-754 double.
        assert!(f64::from_der(&[0x09, 0x04, 0x81, 0x7f, 0xff, 0x01]).is_err());
        assert!(f64::from_der(&[0x09, 0x04, 0x81, 0x04, 0x00, 0x01]).is_err());
        assert!(f64::from_der(&[0x09, 0x04, 0x81, 0x80, 0x00, 0x01]).is_err());
    }

    #[test]
    fn decode_truncated_binary_encoding_is_an_error() {
        // GHSA-27m6-7r55-vwr2: the binary-encoding branch reads the exponent
        // octets at a fixed offset in the value content without checking that
        // the content is long enough to hold them. Truncated content must be
        // an error, not a panic.
        //
        // One content octet in the one-octet exponent form (bits 1-0 = 00):
        // reading `bytes[1]` is out of bounds.
        assert!(f64::from_der(&[0x09, 0x01, 0x80]).is_err());
        // One content octet in the two-octet exponent form (bits 1-0 = 01):
        // reading `bytes[1]` is out of bounds.
        assert!(f64::from_der(&[0x09, 0x01, 0x81]).is_err());
        // Two content octets in the two-octet exponent form:
        // reading `bytes[2]` is out of bounds.
        assert!(f64::from_der(&[0x09, 0x02, 0x81, 0x00]).is_err());
    }

    #[test]
    fn decode_binary_encoding_value() {
        // X.690 section 8.5.7: the value is `S * N * 2^F * 2^E`, where the exponent `E` is a two's
        // complement number. Encodings produced by another ASN.1 implementation (pyasn1).
        for (expected, encoded) in [
            (1.5, &[0x09, 0x03, 0x80, 0xff, 0x03][..]),
            (0.75, &[0x09, 0x03, 0x80, 0xfe, 0x03]),
            (0.5, &[0x09, 0x03, 0x80, 0xff, 0x01]),
            (3.0, &[0x09, 0x03, 0x80, 0x00, 0x03]),
            (10.0, &[0x09, 0x03, 0x80, 0x01, 0x05]),
            (-2.5, &[0x09, 0x03, 0xc0, 0xff, 0x05]),
            (2f64.powi(200), &[0x09, 0x04, 0x81, 0x00, 0xc8, 0x01]),
            (2f64.powi(-200), &[0x09, 0x04, 0x81, 0xff, 0x38, 0x01]),
            // Scaling factor F = 1
            (6.0, &[0x09, 0x03, 0x84, 0x00, 0x03]),
            // Even mantissa
            (12.0, &[0x09, 0x03, 0x80, 0x00, 0x0c]),
        ] {
            assert_eq!(f64::from_der(encoded).unwrap(), expected, "{encoded:x?}");
        }

        // Values which cannot be represented exactly as an `f64` are rejected
        // 2^-1075
        assert!(f64::from_der(&[0x09, 0x04, 0x81, 0xfb, 0xcd, 0x01]).is_err());
        // 2^54 + 1: 55 significant bits
        assert!(f64::from_der(&[0x09, 0x09, 0x80, 0x00, 0x40, 0, 0, 0, 0, 0, 0x01]).is_err());
    }

    #[test]
    fn encdec_subnormal_values() {
        for (val, expected) in [
            (5e-324, &[0x09, 0x04, 0x81, 0xfb, 0xce, 0x01][..]),
            (
                -1e-310,
                &[
                    0x09, 0x09, 0xc1, 0xfb, 0xce, 0x12, 0x68, 0x8b, 0x70, 0xe6, 0x2b,
                ],
            ),
        ] {
            let mut buffer = [0u8; 11];
            let encoded = val.encode_to_slice(&mut buffer).unwrap();
            assert_eq!(encoded, expected, "{val}");
            assert_eq!(f64::from_der(encoded).unwrap(), val);
        }
    }
}
