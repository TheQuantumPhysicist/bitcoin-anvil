//! Tests for the internal base64 codec: alphabet vectors, padding forms,
//! whitespace tolerance, and error offsets.

use super::{Base64Error, decode, encode};
use rstest::rstest;

/// RFC 4648 test vectors (section 10), the shared reference for every
/// base64 implementation.
#[rstest]
#[case("", "")]
#[case("f", "Zg==")]
#[case("fo", "Zm8=")]
#[case("foo", "Zm9v")]
#[case("foob", "Zm9vYg==")]
#[case("fooba", "Zm9vYmE=")]
#[case("foobar", "Zm9vYmFy")]
fn rfc4648_round_trip(#[case] plain: &str, #[case] encoded: &str) {
    assert_eq!(encode(plain.as_bytes()), encoded);
    assert_eq!(decode(encoded).unwrap(), plain.as_bytes());
}

/// All 64 alphabet values round trip through a fixed pattern.
#[test]
fn alphabet_round_trip() {
    let data: Vec<u8> = (0..=255u8).collect();
    assert_eq!(decode(&encode(&data)).unwrap(), data);
}

/// Newlines and spaces anywhere are tolerated and decode identically.
#[test]
fn whitespace_tolerant() {
    let encoded = "cHN0PQ==";
    let spaced = "cHN0\n  PQ\t==\r\n";
    assert_eq!(decode(spaced).unwrap(), decode(encoded).unwrap());
}

/// Trailing garbage is an error naming the offset.
#[test]
fn invalid_char_error() {
    assert_eq!(
        decode("cHN0P-=="),
        Err(Base64Error::InvalidChar {
            offset: 5,
            byte: b'-'
        })
    );
}

/// Length not a multiple of four.
#[test]
fn invalid_length_error() {
    assert_eq!(decode("cHN0P"), Err(Base64Error::InvalidLength { len: 5 }));
}

/// Padding in a non-final group.
#[test]
fn misplaced_padding_error() {
    assert_eq!(
        decode("cH=0PQ=="),
        Err(Base64Error::MisplacedPadding { offset: 2 })
    );
}

/// A single pad byte followed by a data byte is misplaced.
#[test]
fn single_pad_must_be_last() {
    assert_eq!(
        decode("cHN0=Q=="),
        Err(Base64Error::MisplacedPadding { offset: 4 })
    );
}
