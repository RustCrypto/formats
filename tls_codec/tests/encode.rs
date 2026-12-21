#![cfg(feature = "std")]
#![cfg_attr(feature = "future_deprecations", allow(deprecated))]

use tls_codec::{
    Error, Serialize, Size, TlsByteVecU8, TlsVarInt, TlsVecU16, TlsVecU24, U24, U24OverflowError,
    VLByteSlice, VLBytes,
};

#[test]
fn serialize_primitives() {
    let mut v = Vec::new();
    77u8.tls_serialize(&mut v).expect("Error encoding u8");
    88u8.tls_serialize(&mut v).expect("Error encoding u8");
    355u16.tls_serialize(&mut v).expect("Error encoding u16");
    U24::try_from(65609usize)
        .unwrap()
        .tls_serialize(&mut v)
        .expect("Error encoding U24");
    let b = [77u8, 88, 1, 99, 1, 0, 73];
    assert_eq!(&b[..], &v[..]);
}

#[test]
fn serialize_tls_vec() {
    let mut v = Vec::new();
    1u8.tls_serialize(&mut v).expect("Error encoding u8");
    TlsVecU16::<u8>::from_slice(&[77, 88, 1, 99])
        .tls_serialize(&mut v)
        .expect("Error encoding u8");
    TlsVecU24::<u8>::from_slice(&[255, 42, 73])
        .tls_serialize(&mut v)
        .expect("Error encoding u8");

    let b = [1u8, 0, 4, 77, 88, 1, 99, 0, 0, 3, 255, 42, 73];
    assert_eq!(&b[..], &v[..]);
}

#[test]
fn serialize_var_len_vec() {
    let v = vec![9u8, 2, 98, 34, 55, 90, 54];
    let serialized = v.tls_serialize_detached().expect("Error encoding vector");
    assert_eq!(serialized, vec![7, 9, 2, 98, 34, 55, 90, 54]);

    let serialized = Vec::<u8>::new()
        .tls_serialize_detached()
        .expect("Error encoding vector");
    assert_eq!(serialized, vec![0x00]);
}

#[test]
fn serialize_var_len_bytes() {
    let v = VLBytes::new(vec![9u8, 2, 98, 34, 55, 90, 54]);
    let serialized = v.tls_serialize_detached().expect("Error encoding vector");
    assert_eq!(serialized, vec![7, 9, 2, 98, 34, 55, 90, 54]);

    let serialized = VLBytes::new(vec![])
        .tls_serialize_detached()
        .expect("Error encoding vector");
    assert_eq!(serialized, vec![0x00]);

    let v = vec![9u8, 2, 98, 34, 55, 90, 54];
    let serialized = VLByteSlice(&v)
        .tls_serialize_detached()
        .expect("Error encoding vector");
    assert_eq!(serialized, vec![7, 9, 2, 98, 34, 55, 90, 54]);

    let serialized = VLByteSlice(&[])
        .tls_serialize_detached()
        .expect("Error encoding vector");
    assert_eq!(serialized, vec![0x00]);
}

#[test]
fn serialize_var_len_boundaries() {
    let v = VLBytes::new(vec![99u8; 63]);
    let serialized = v.tls_serialize_detached().expect("Error encoding vector");
    assert_eq!(&serialized[0..5], &[63, 99, 99, 99, 99]);

    let v = VLBytes::new(vec![99u8; 64]);
    let serialized = v.tls_serialize_detached().expect("Error encoding vector");
    assert_eq!(&serialized[0..5], &[0x40, 64, 99, 99, 99]);

    let v = VLBytes::new(vec![99u8; 16383]);
    let serialized = v.tls_serialize_detached().expect("Error encoding vector");
    assert_eq!(&serialized[0..5], &[0x7f, 0xff, 99, 99, 99]);

    let v = VLBytes::new(vec![99u8; 16384]);
    let serialized = v.tls_serialize_detached().expect("Error encoding vector");
    assert_eq!(&serialized[0..5], &[0x80, 0, 0x40, 0, 99]);
}

#[test]
/// Test that serializations of [`VLBytes`] match for [`tls_codec::Serialize`]
/// and [`tls_codec::SerializeBytes`].
fn test_matching_vl_bytes_serialization() {
    use tls_codec::SerializeBytes;
    let byte_vec = VLBytes::new(vec![99u8; 16384]);
    assert_eq!(
        Serialize::tls_serialize_detached(&byte_vec).expect("Error encoding vector"),
        SerializeBytes::tls_serialize_bytes(&byte_vec).expect("Error encoding byte vector")
    );
}

struct SingleByteWriter<W>(W);

impl<W: std::io::Write> std::io::Write for SingleByteWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        self.0.write(&buf[..1])
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[test]
fn serialize_into_short_writer() {
    let mut short_writer = SingleByteWriter(vec![0u8; 32]);

    let first = [0u8, 1, 2];

    first.tls_serialize(&mut short_writer).unwrap();
    assert_eq!(short_writer.0.len(), 35);
    assert_eq!(&short_writer.0[short_writer.0.len() - 3..], &[0, 1, 2])
}

#[test]
fn serialize_vec_too_long_for_length_field() {
    use tls_codec::TlsVecU8;
    let res = TlsVecU8::<u8>::new(vec![0u8; 300]).tls_serialize_detached();
    assert_eq!(res, Err(Error::InvalidVectorLength));
    let res = TlsByteVecU8::new(vec![0u8; 256]).tls_serialize_detached();
    assert_eq!(res, Err(Error::InvalidVectorLength));
    let res = TlsVecU16::<u8>::new(vec![0u8; 65536]).tls_serialize_detached();
    assert_eq!(res, Err(Error::InvalidVectorLength));
}

/// Serializes `value` into a buffer of `len` bytes, too short to hold it.
fn serialize_into_short_buffer<T: Serialize + Size>(value: &T, len: usize) -> Result<usize, Error> {
    assert!(len < value.tls_serialized_len());
    let mut buffer = vec![0u8; len];
    value.tls_serialize(&mut buffer.as_mut_slice())
}

#[test]
fn write_errors_are_encoding_errors() {
    // Each case makes a different write in the crate fail.
    let results = [
        serialize_into_short_buffer(&0x1234u16, 1),
        serialize_into_short_buffer(&[1u8, 2, 3, 4], 3),
        serialize_into_short_buffer(&Some(5u8), 0),
        serialize_into_short_buffer(&None::<u8>, 0),
        serialize_into_short_buffer(&TlsVarInt::try_from(300u64).unwrap(), 1),
        serialize_into_short_buffer(&TlsByteVecU8::from_slice(&[1, 2, 3]), 3),
        serialize_into_short_buffer(&VLBytes::new(vec![1, 2, 3]), 3),
    ];
    for (i, result) in results.into_iter().enumerate() {
        assert!(
            matches!(result, Err(Error::EncodingError(_))),
            "case {i}: {result:?}"
        );
    }
}

#[test]
fn u24_try_from_out_of_range() {
    assert_eq!(
        U24::try_from((1usize << 24) - 1).unwrap(),
        U24::from_be_bytes([0xff, 0xff, 0xff])
    );
    let overflow: U24OverflowError = U24::try_from(1usize << 24).unwrap_err();
    assert_eq!(U24::try_from(usize::MAX), Err(overflow));
}

/// Reports a serialized length of 1 but writes 2 bytes.
struct WrongSize;

impl Size for WrongSize {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}

impl Serialize for WrongSize {
    fn tls_serialize<W: std::io::Write>(&self, writer: &mut W) -> Result<usize, Error> {
        writer
            .write_all(&[1, 2])
            .map_err(|_| Error::EncodingError(String::new()))?;
        Ok(2)
    }
}

#[test]
fn written_bytes_mismatch_is_an_encoding_error() {
    let res = tls_codec::TlsVecU8::new(vec![WrongSize]).tls_serialize_detached();
    assert!(matches!(res, Err(Error::EncodingError(_))), "{res:?}");
}
