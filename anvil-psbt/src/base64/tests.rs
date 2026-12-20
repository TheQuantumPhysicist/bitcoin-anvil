//! Tests for the internal base64 codec: alphabet vectors, padding forms,
//! whitespace tolerance, and error offsets.

use super::{Base64Error, decode, encode};
use crate::test_util::{random_bytes, random_range, random_seed, rng_from};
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

/// Two pad bytes with non-zero discarded bits (a `Zh==` encoding of the
/// byte canonically written `Zg==`) are rejected, not silently decoded.
#[test]
fn non_canonical_two_pad_group_rejected() {
    assert_eq!(
        decode("Zh=="),
        Err(Base64Error::NonCanonicalTrailingBits { offset: 0 })
    );
    // The canonical encoding of the same byte decodes.
    assert_eq!(decode("Zg==").unwrap(), b"f");
}

/// One pad byte with non-zero discarded bits is rejected; the canonical
/// form of the same two bytes decodes.
#[test]
fn non_canonical_one_pad_group_rejected() {
    // h rides the last data slot with low bits set; g is its canonical
    // form.
    assert_eq!(
        decode("ZXh="),
        Err(Base64Error::NonCanonicalTrailingBits { offset: 0 })
    );
    assert_eq!(decode("ZXg=").unwrap(), vec![101, 120]);
}

/// The offset of the non-canonical group points into the original input,
/// past stripped whitespace.
#[test]
fn non_canonical_offset_names_original_input() {
    assert_eq!(
        decode("\n Zh=="),
        Err(Base64Error::NonCanonicalTrailingBits { offset: 2 })
    );
}

/// Encoded output is always canonical: every padded group produced by
/// `encode` survives the trailing-bits check (randomized round trip).
#[rstest]
fn random_encoding_is_canonical(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let len = random_range(&mut rng, 0..=40usize);
        let data = random_bytes(&mut rng, len);
        let encoded = encode(&data);
        assert_eq!(decode(&encoded).unwrap(), data);
    }
}
