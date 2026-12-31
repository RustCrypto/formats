use tls_codec::{SerializeBytes, Size};
use tls_codec_derive::{TlsSerializeBytes, TlsSize};

#[derive(TlsSerializeBytes, TlsSize, Debug)]
#[repr(u16)]
pub enum ExtensionType {
    Reserved = 0,
    Capabilities = 1,
    Lifetime = 2,
    KeyId = 3,
    ParentHash = 4,
    RatchetTree = 5,
    SomethingElse = 500,
}

#[derive(TlsSerializeBytes, TlsSize, Debug)]
pub struct ExtensionStruct {
    extension_type: ExtensionType,
    extension_data: Vec<u8>,
    additional_data: Option<Vec<u8>>,
}

#[derive(TlsSerializeBytes, TlsSize, Debug)]
pub struct TupleStruct(ExtensionStruct, u8);

#[derive(TlsSerializeBytes, TlsSize, Debug)]
pub struct StructWithLifetime<'a> {
    value: &'a Vec<u8>,
}

#[derive(TlsSerializeBytes, TlsSize, Debug, Clone)]
struct SomeValue {
    val: Vec<u8>,
}

#[test]
fn lifetime_struct() {
    let value = vec![7u8; 33];
    let s = StructWithLifetime { value: &value };
    let serialized_s = s.tls_serialize_bytes().unwrap();
    assert_eq!(serialized_s, value.tls_serialize_bytes().unwrap());
}

#[test]
fn simple_enum() {
    let serialized = ExtensionType::KeyId.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3], serialized);
    let serialized = ExtensionType::SomethingElse.tls_serialize_bytes().unwrap();
    assert_eq!(vec![1, 244], serialized);
}

#[test]
fn simple_struct() {
    let extension = ExtensionStruct {
        extension_type: ExtensionType::KeyId,
        extension_data: vec![1, 2, 3, 4, 5],
        additional_data: None,
    };
    let serialized = extension.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3, 5, 1, 2, 3, 4, 5, 0], serialized);
}

#[test]
fn tuple_struct() {
    let ext = ExtensionStruct {
        extension_type: ExtensionType::KeyId,
        extension_data: vec![1, 2, 3, 4, 5],
        additional_data: None,
    };
    let x = TupleStruct(ext, 6);
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3, 5, 1, 2, 3, 4, 5, 0, 6], serialized);
}

#[test]
fn byte_arrays() {
    let x = [0u8, 1, 2, 3];
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 1, 2, 3], serialized);
}

#[test]
fn lifetimes() {
    let x = vec![1, 2, 3, 4];
    let s = StructWithLifetime { value: &x };
    let serialized = s.tls_serialize_bytes().unwrap();
    assert_eq!(vec![4, 1, 2, 3, 4], serialized);

    pub fn do_some_serializing(val: &StructWithLifetime) -> Vec<u8> {
        val.tls_serialize_bytes().unwrap()
    }
    let serialized = do_some_serializing(&s);
    assert_eq!(vec![4, 1, 2, 3, 4], serialized);
}

#[derive(TlsSerializeBytes, TlsSize)]
struct Custom {
    #[tls_codec(with = "custom")]
    values: Vec<u8>,
    a: u8,
}

mod custom {
    use tls_codec::{SerializeBytes, Size};

    pub fn tls_serialized_len(v: &[u8]) -> usize {
        v.tls_serialized_len()
    }

    pub fn tls_serialize_bytes(v: &[u8]) -> Result<Vec<u8>, tls_codec::Error> {
        v.tls_serialize_bytes()
    }
}

#[test]
fn custom() {
    let x = Custom {
        values: vec![0, 1, 2],
        a: 3,
    };
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![3, 0, 1, 2, 3], serialized);
}

#[derive(TlsSerializeBytes, TlsSize)]
struct OptionalMemberRef<'a> {
    optional_member: Option<&'a u32>,
    ref_optional_member: &'a Option<&'a u32>,
    ref_vector: &'a Vec<u16>,
}

#[test]
fn optional_member() {
    let m = 6;
    let v = vec![1, 2, 3];
    let x = OptionalMemberRef {
        optional_member: Some(&m),
        ref_optional_member: &None,
        ref_vector: &v,
    };
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![1, 0, 0, 0, 6, 0, 6, 0, 1, 0, 2, 0, 3], serialized);
}

#[derive(TlsSerializeBytes, TlsSize)]
#[repr(u8)]
enum EnumWithTupleVariant {
    A(u8, u32),
}

#[test]
fn enum_with_tuple_variant() {
    let x = EnumWithTupleVariant::A(3, 4);
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3, 0, 0, 0, 4], serialized);
}

#[derive(TlsSerializeBytes, TlsSize)]
#[repr(u8)]
enum EnumWithStructVariant {
    A { foo: u8, bar: u32 },
}

#[test]
fn enum_with_struct_variant() {
    let x = EnumWithStructVariant::A { foo: 3, bar: 4 };
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3, 0, 0, 0, 4], serialized);
}

#[derive(TlsSerializeBytes, TlsSize)]
#[repr(u16)]
enum EnumWithDataAndDiscriminant {
    #[tls_codec(discriminant = 3)]
    A(u8),
    B,
}

#[test]
fn enum_with_data_and_discriminant() {
    let x = EnumWithDataAndDiscriminant::A(4);
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3, 4], serialized);
}

#[test]
fn discriminant_is_incremented_implicitly() {
    let x = EnumWithDataAndDiscriminant::B;
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 4], serialized);
}

mod discriminant {
    pub mod test {
        pub mod constant {
            pub const TEST_CONST: u8 = 3;
        }
        pub mod enum_val {
            pub enum Test {
                Potato = 0x0004,
            }
        }
    }
}

#[derive(Debug, PartialEq, TlsSerializeBytes, TlsSize)]
#[repr(u16)]
enum EnumWithDataAndConstDiscriminant {
    #[tls_codec(discriminant = "discriminant::test::constant::TEST_CONST")]
    A(u8),
    #[tls_codec(discriminant = "discriminant::test::enum_val::Test::Potato")]
    B,
    #[tls_codec(discriminant = 12)]
    C,
}

#[test]
fn enum_with_data_and_const_discriminant() {
    let serialized = EnumWithDataAndConstDiscriminant::A(4)
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0, 3, 4], serialized);
    let serialized = EnumWithDataAndConstDiscriminant::B
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0, 4], serialized);
    let serialized = EnumWithDataAndConstDiscriminant::C
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0, 12], serialized);
}

#[derive(Debug, PartialEq, TlsSerializeBytes, TlsSize)]
#[repr(u16)]
enum EnumWithImplicitDiscriminantAfterPath {
    #[tls_codec(discriminant = "discriminant::test::constant::TEST_CONST")]
    A(u8),
    #[tls_codec(discriminant = 7)]
    B,
    // Implicit discriminants continue from the last literal, even after a path.
    C,
}

#[test]
fn implicit_discriminant_after_path_continues_from_literal() {
    let serialized = EnumWithImplicitDiscriminantAfterPath::A(4)
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0, 3, 4], serialized);
    let serialized = EnumWithImplicitDiscriminantAfterPath::B
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0, 7], serialized);
    let serialized = EnumWithImplicitDiscriminantAfterPath::C
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0, 8], serialized);
}

#[derive(Debug, PartialEq, TlsSerializeBytes, TlsSize)]
#[repr(u8)]
enum EnumWithExplicitDiscriminantAfterMax {
    #[tls_codec(discriminant = 255)]
    A(u8),
    // There is no implicit discriminant after `u8::MAX`, but an explicit one is fine.
    #[tls_codec(discriminant = 0)]
    B,
    C,
}

#[test]
fn explicit_discriminant_after_repr_max() {
    let serialized = EnumWithExplicitDiscriminantAfterMax::A(4)
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![255, 4], serialized);
    let serialized = EnumWithExplicitDiscriminantAfterMax::B
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![0], serialized);
    let serialized = EnumWithExplicitDiscriminantAfterMax::C
        .tls_serialize_bytes()
        .unwrap();
    assert_eq!(vec![1], serialized);
}

#[derive(TlsSerializeBytes, TlsSize)]
#[repr(u8)]
enum EnumWithCustomSerializedField {
    A(#[tls_codec(with = "custom")] Vec<u8>),
}

#[test]
fn enum_with_custom_serialized_field() {
    let x = EnumWithCustomSerializedField::A(vec![1, 2, 3]);
    let serialized = x.tls_serialize_bytes().unwrap();
    assert_eq!(vec![0, 3, 1, 2, 3], serialized);
}

#[test]
fn that_skip_attribute_on_struct_works() {
    fn test<T>(test: T, expected: &[u8])
    where
        T: std::fmt::Debug + PartialEq + SerializeBytes + Size,
    {
        // Check precalculated length.
        assert_eq!(test.tls_serialized_len(), expected.len());

        // Check serialization.
        assert_eq!(test.tls_serialize_bytes().unwrap(), expected);
    }

    #[derive(Debug, PartialEq, TlsSerializeBytes, TlsSize)]
    struct StructWithSkip1 {
        #[tls_codec(skip)]
        a: u8,
        b: u8,
        c: u8,
    }

    #[derive(Debug, PartialEq, TlsSerializeBytes, TlsSize)]
    struct StructWithSkip2 {
        a: u8,
        #[tls_codec(skip)]
        b: u8,
        c: u8,
    }

    #[derive(Debug, PartialEq, TlsSerializeBytes, TlsSize)]
    struct StructWithSkip3 {
        a: u8,
        b: u8,
        #[tls_codec(skip)]
        c: u8,
    }

    test(
        StructWithSkip1 {
            a: 123,
            b: 13,
            c: 42,
        },
        &[13, 42],
    );
    test(
        StructWithSkip2 {
            a: 123,
            b: 13,
            c: 42,
        },
        &[123, 42],
    );
    test(
        StructWithSkip3 {
            a: 123,
            b: 13,
            c: 42,
        },
        &[123, 13],
    );
}

/// Stands in for a value whose `Size` is larger than any allocation, as a
/// sum over aliased data can be (`Size` counts it once per reference).
struct Huge;

impl Size for Huge {
    fn tls_serialized_len(&self) -> usize {
        isize::MAX as usize + 1
    }
}

impl SerializeBytes for Huge {
    fn tls_serialize_bytes(&self) -> Result<Vec<u8>, tls_codec::Error> {
        Err(tls_codec::Error::InvalidVectorLength)
    }
}

#[derive(TlsSerializeBytes, TlsSize)]
struct WithHuge {
    a: u8,
    huge: Huge,
}

#[test]
fn oversized_struct_is_an_error_not_a_panic() {
    assert_eq!(
        WithHuge { a: 1, huge: Huge }.tls_serialize_bytes(),
        Err(tls_codec::Error::InvalidVectorLength)
    );
}

/// `Size` saturates at `usize::MAX`, as for a sum over aliased data.
struct Saturated;

impl Size for Saturated {
    fn tls_serialized_len(&self) -> usize {
        usize::MAX
    }
}

impl SerializeBytes for Saturated {
    fn tls_serialize_bytes(&self) -> Result<Vec<u8>, tls_codec::Error> {
        Ok(Vec::new())
    }
}

#[derive(TlsSerializeBytes, TlsSize)]
#[repr(u8)]
enum EnumWithSaturated {
    Saturated(Saturated),
}

#[test]
fn saturated_enum_size_is_an_error() {
    assert_eq!(
        EnumWithSaturated::Saturated(Saturated).tls_serialize_bytes(),
        Err(tls_codec::Error::InvalidVectorLength)
    );
}
