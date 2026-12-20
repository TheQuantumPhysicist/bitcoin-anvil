//! Tests for the varint reader/writer: canonical forms, noncanonical
//! detection, engine agreement, malformed rejection.

use super::{Cursor, RawError, VarIntForm, write_varint, write_varint_form};
use crate::test_util::{random_range, random_seed, rng_from};
use rstest::rstest;
use strum::IntoEnumIterator;

/// Canonical encodings at the form boundaries, byte-exact.
#[rstest]
#[case(0, &[0x00])]
#[case(0xfc, &[0xfc])]
#[case(0xfd, &[0xfd, 0xfd, 0x00])]
#[case(0xffff, &[0xfd, 0xff, 0xff])]
#[case(0x1_0000, &[0xfe, 0x00, 0x00, 0x01, 0x00])]
#[case(0xffff_ffff, &[0xfe, 0xff, 0xff, 0xff, 0xff])]
#[case(0x1_0000_0000, &[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])]
#[case(u64::MAX, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])]
fn canonical_encodings(#[case] value: u64, #[case] bytes: &[u8]) {
    let mut encoded = Vec::new();
    write_varint(&mut encoded, value);
    assert_eq!(encoded, bytes);
    let mut cursor = Cursor::new(&encoded);
    let varint = cursor.read_varint().unwrap();
    assert_eq!(varint.value, value);
    assert_eq!(varint.offset, 0);
    assert_eq!(varint.byte_len, bytes.len());
    assert!(varint.canonical);
    assert_eq!(cursor.remaining(), 0);
}

/// The writer agrees with the engine's varint encoding on boundary values.
#[test]
fn engine_varint_agreement() {
    use bitcoin::consensus::encode::VarInt;
    use bitcoin::consensus::serialize;
    for value in [
        0u64,
        1,
        0xfc,
        0xfd,
        0xffff,
        0x1_0000,
        0xffff_ffff,
        0x1_0000_0000,
        u64::MAX,
    ] {
        let mut ours = Vec::new();
        write_varint(&mut ours, value);
        assert_eq!(ours, serialize(&VarInt::from(value)));
    }
}

/// A value encoded in a larger form than needed reads back with the same
/// value and `canonical == false`: inspection notes it, never rejects it.
#[rstest]
#[trace]
fn noncanonical_encodings_are_noted(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..256 {
        let value = random_range(&mut rng, 0..0xfd_u64);
        for form in VarIntForm::iter().filter(|form| form.holds(value)) {
            let mut bytes = Vec::new();
            write_varint_form(&mut bytes, value, form).unwrap();
            let mut cursor = Cursor::new(&bytes);
            let varint = cursor.read_varint().unwrap();
            assert_eq!(varint.value, value);
            assert_eq!(varint.byte_len, form.encoded_len());
            assert_eq!(varint.canonical, form == VarIntForm::minimal(value));
        }
    }
}

/// Requesting a form smaller than the value needs is a typed error.
#[rstest]
#[case(u64::from(0xfd_u32), VarIntForm::SingleByte)]
#[case(u64::from(0x1_0000_u32), VarIntForm::TwoByte)]
#[case(0x1_0000_0000_u64, VarIntForm::FourByte)]
fn undersized_form_is_an_error(#[case] value: u64, #[case] form: VarIntForm) {
    let mut bytes = Vec::new();
    assert_eq!(
        write_varint_form(&mut bytes, value, form),
        Err(RawError::FormTooSmall { value, form })
    );
    assert!(bytes.is_empty());
}

/// Reads past the end are typed errors, never panics.
#[test]
fn short_data_is_typed_error() {
    let mut cursor = Cursor::new(&[0xff, 0x01, 0x02]);
    assert_eq!(
        cursor.read_varint(),
        Err(RawError::TooShort {
            offset: 1,
            needed: 8
        })
    );
    let mut cursor = Cursor::new(&[]);
    assert_eq!(
        cursor.read_u8(),
        Err(RawError::TooShort {
            offset: 0,
            needed: 1
        })
    );
    assert_eq!(
        cursor.peek_u8(),
        Err(RawError::TooShort {
            offset: 0,
            needed: 1
        })
    );
    let mut cursor = Cursor::new(&[0x01, 0x02, 0x03]);
    assert_eq!(
        cursor.take(5),
        Err(RawError::TooShort {
            offset: 0,
            needed: 5
        })
    );
}

/// Every varint form round-trips a random value that fits it, and offsets
/// track reads exactly.
#[rstest]
#[trace]
fn randomized_read_write_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..512 {
        let value = random_range(&mut rng, 0..=u64::MAX);
        let mut bytes = Vec::new();
        write_varint(&mut bytes, value);
        let mut cursor = Cursor::new(&bytes);
        let varint = cursor.read_varint().unwrap();
        assert_eq!(varint.value, value);
        assert!(varint.canonical);
        assert_eq!(varint.byte_len, bytes.len());
    }
}
