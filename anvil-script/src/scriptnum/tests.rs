//! Tests for script-number encoding and decoding.
//!
//! - Fixed vectors mirror Bitcoin Core's CScriptNum behavior
//!   (src/script/scriptnum_tests.cpp and CScriptNum::serialize /
//!   set_vch in src/script/script.h).

use rstest::rstest;

use super::{DEFAULT_MAX_WIDTH, MAX_SUPPORTED_WIDTH, ScriptNumError, decode, encode};
use crate::test_util::{random_range, random_seed, random_u8, rng_from};

/// Core's serialize vectors: value to minimal bytes.
#[rstest]
#[case(0, "")]
#[case(1, "01")]
#[case(-1, "81")]
#[case(127, "7f")]
#[case(-127, "ff")]
#[case(128, "8000")]
#[case(-128, "8080")]
#[case(129, "8100")]
#[case(-129, "8180")]
#[case(255, "ff00")]
#[case(-255, "ff80")]
#[case(256, "0001")]
#[case(-256, "0081")]
#[case(32_767, "ff7f")]
#[case(-32_767, "ffff")]
#[case(32_768, "008000")]
#[case(-32_768, "008080")]
#[case(65_535, "ffff00")]
#[case(-65_535, "ffff80")]
fn encode_matches_core_vectors(#[case] value: i64, #[case] hex: &str) {
    assert_eq!(encode(value, DEFAULT_MAX_WIDTH).unwrap(), hex_to_bytes(hex));
}

/// Decoding Core's vectors round-trips in both strict and lenient modes.
#[rstest]
#[case(0, "")]
#[case(1, "01")]
#[case(-1, "81")]
#[case(127, "7f")]
#[case(-127, "ff")]
#[case(128, "8000")]
#[case(-128, "8080")]
#[case(-255, "ff80")]
#[case(256, "0001")]
#[case(-256, "0081")]
fn decode_matches_core_vectors(#[case] value: i64, #[case] hex: &str) {
    let bytes = hex_to_bytes(hex);
    assert_eq!(decode(&bytes, DEFAULT_MAX_WIDTH, true).unwrap(), value);
    assert_eq!(decode(&bytes, DEFAULT_MAX_WIDTH, false).unwrap(), value);
}

/// Core accepts a 5-byte script number for OP_CLTV/OP_CSV (nMaxNumSize 5).
#[test]
fn five_byte_width_for_timelocks() {
    // 5000000000 = 0x12a05f200, minimal little-endian with sign headroom.
    let bytes = hex_to_bytes("00f2052a01");
    assert_eq!(decode(&bytes, 5, true).unwrap(), 5_000_000_000);
    // The same bytes exceed the default consensus width.
    assert_eq!(
        decode(&bytes, DEFAULT_MAX_WIDTH, false),
        Err(ScriptNumError::TooWide {
            width: 5,
            max_width: 4
        })
    );
}

/// Encodings wider than the cap are rejected, in decode...
#[rstest]
#[case(&[0x01, 0x02, 0x03, 0x04, 0x05][..], 4)]
#[case(&[0x01; 9][..], 8)]
fn decode_rejects_too_wide(#[case] bytes: &[u8], #[case] max_width: usize) {
    assert_eq!(
        decode(bytes, max_width, false),
        Err(ScriptNumError::TooWide {
            width: bytes.len(),
            max_width
        })
    );
}

/// ...and in encode, where i64::MIN's magnitude needs a 9-byte form that
/// the sign-bit format cannot round-trip.
#[test]
fn encode_rejects_i64_min() {
    assert_eq!(
        encode(i64::MIN, MAX_SUPPORTED_WIDTH),
        Err(ScriptNumError::TooWide {
            width: 9,
            max_width: 8
        })
    );
    // i64::MAX still fits in 8 bytes.
    assert_eq!(encode(i64::MAX, 8).unwrap().len(), 8);
}

/// Strict decode rejects nonminimal encodings; lenient decode accepts them
/// with Core's set_vch semantics (including negative zero).
#[rstest]
// [0x80] is negative zero: magnitude 0 with the sign flag set.
#[case("80", 0)]
// Trailing zero byte over an unsigned magnitude.
#[case("0100", 1)]
#[case("0200", 2)]
// Trailing zero beyond a zero byte: nonminimal two.
#[case("020000", 2)]
// Sign flag on a third byte, magnitude [ff 00]: the nonminimal form of -255.
#[case("ff0080", -255)]
fn lenient_decode_accepts_nonminimal(#[case] hex: &str, #[case] expected: i64) {
    let bytes = hex_to_bytes(hex);
    assert_eq!(decode(&bytes, DEFAULT_MAX_WIDTH, false).unwrap(), expected);
    assert_eq!(
        decode(&bytes, DEFAULT_MAX_WIDTH, true),
        Err(ScriptNumError::NonMinimal)
    );
}

/// The minimal encoding of zero is empty; the single zero byte is a
/// nonminimal zero under Core's fRequireMinimal rule.
#[rstest]
#[case("")]
#[case("00")]
fn zero_decode_variants(#[case] hex: &str) {
    let bytes = hex_to_bytes(hex);
    assert_eq!(decode(&bytes, DEFAULT_MAX_WIDTH, false).unwrap(), 0);
    let strict = decode(&bytes, DEFAULT_MAX_WIDTH, true);
    assert_eq!(strict.is_ok(), bytes.is_empty());
}

/// A width cap above 8 bytes cannot be decoded into i64 and is rejected.
#[test]
fn width_cap_bounds() {
    assert_eq!(
        decode(&[0x01], 9, false),
        Err(ScriptNumError::WidthCapTooLarge {
            requested: 9,
            max: 8
        })
    );
    assert_eq!(
        encode(1, 9),
        Err(ScriptNumError::WidthCapTooLarge {
            requested: 9,
            max: 8
        })
    );
}

/// Random values survive encode/decode in both strict and lenient modes,
/// and the minimal encoding is stable under re-encoding.
#[rstest]
#[trace]
fn encode_decode_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..512 {
        let value = random_range(&mut rng, i64::MIN + 1..=i64::MAX);
        let encoded = encode(value, MAX_SUPPORTED_WIDTH).unwrap();
        assert!(encoded.len() <= MAX_SUPPORTED_WIDTH);
        assert_eq!(decode(&encoded, MAX_SUPPORTED_WIDTH, true).unwrap(), value);
        assert_eq!(decode(&encoded, MAX_SUPPORTED_WIDTH, false).unwrap(), value);
        assert_eq!(encode(value, MAX_SUPPORTED_WIDTH).unwrap(), encoded);
    }
}

/// Random encodings (including nonminimal ones) canonicalize stably:
/// decode, re-encode, decode again gives the same value.
#[rstest]
#[trace]
fn lenient_decode_canonicalizes(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..512 {
        let len = usize::from(random_range(&mut rng, 0u8..=8));
        let bytes: Vec<u8> = (0..len).map(|_| random_u8(&mut rng)).collect();
        if let Ok(value) = decode(&bytes, MAX_SUPPORTED_WIDTH, false) {
            let canonical = encode(value, MAX_SUPPORTED_WIDTH).unwrap();
            assert_eq!(
                decode(&canonical, MAX_SUPPORTED_WIDTH, false).unwrap(),
                value
            );
        }
    }
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    use bitcoin::hex::FromHex;
    Vec::from_hex(hex).unwrap()
}
