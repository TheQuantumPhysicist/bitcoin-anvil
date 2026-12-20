//! Tests for layered parsing: BIP 174 vectors (valid and invalid), the
//! layer classification (magic, base64, hex, wire, semantic), whitespace
//! tolerance, and the no-panic guarantee over garbage.

use crate::fixtures::{
    BIP174_INPUT1_UTXO_STAGE_BASE64, BIP174_INVALID_DUPLICATE_KEY_HEX, BIP174_INVALID_MAGIC_HEX,
    BIP174_INVALID_NO_TX_HEX, BIP174_INVALID_SCRIPTSIGS_HEX, BIP174_INVALID_SEPARATOR_HEX,
    BIP174_UNKNOWN_FIELD_HEX,
};
use crate::parse::{ParseError, parse_base64, parse_hex, parse_wire};
use crate::roundtrip::to_base64;
use crate::test_util::{random_bytes, random_range, random_seed, rng_from};
use bitcoin::hex::{DisplayHex, FromHex};
use rstest::rstest;

/// Every BIP 174 valid fixture parses and re-encodes to itself (base64).
#[test]
fn bip174_valid_base64() {
    let psbt = parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    assert_eq!(to_base64(&psbt), BIP174_INPUT1_UTXO_STAGE_BASE64);
}

/// The hex fixtures parse and round-trip through hex.
#[test]
fn bip174_valid_hex() {
    for hex in [
        crate::fixtures::BIP174_INPUT2_NESTED_HEX,
        crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX,
        crate::fixtures::BIP174_INPUT2_KEYPATHS_HEX,
        crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX,
        BIP174_UNKNOWN_FIELD_HEX,
    ] {
        let psbt = parse_hex(hex).unwrap();
        assert_eq!(crate::roundtrip::to_hex(&psbt), hex.to_lowercase());
    }
}

/// Base64 and hex forms of the same vector decode to the same PSBT.
#[test]
fn base64_hex_agreement() {
    let wire = crate::base64::decode(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let hex_form = crate::roundtrip::to_hex(&parse_wire(&wire).unwrap());
    assert_eq!(parse_hex(&hex_form).unwrap(), parse_wire(&wire).unwrap());
}

/// Newlines and spaces inside a base64 PSBT are tolerated.
#[test]
fn base64_whitespace_tolerant() {
    let spaced = format!(
        "{}\n{} {}",
        &BIP174_INPUT1_UTXO_STAGE_BASE64[..100],
        &BIP174_INPUT1_UTXO_STAGE_BASE64[100..200],
        &BIP174_INPUT1_UTXO_STAGE_BASE64[200..]
    );
    assert_eq!(
        parse_base64(&spaced).unwrap(),
        parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap()
    );
}

/// The BIP 174 invalid vectors fail at the named layer (hex form).
#[rstest]
#[case("magic", BIP174_INVALID_MAGIC_HEX, ParseErrorLayer::Magic)]
#[case("separator", BIP174_INVALID_SEPARATOR_HEX, ParseErrorLayer::Wire)]
#[case("scriptsigs", BIP174_INVALID_SCRIPTSIGS_HEX, ParseErrorLayer::Semantic)]
#[case("no-tx", BIP174_INVALID_NO_TX_HEX, ParseErrorLayer::Semantic)]
#[case(
    "duplicate-key",
    BIP174_INVALID_DUPLICATE_KEY_HEX,
    ParseErrorLayer::Wire
)]
fn bip174_invalid_vectors(#[case] _name: &str, #[case] hex: &str, #[case] layer: ParseErrorLayer) {
    assert_eq!(layer_of(&parse_hex(hex).unwrap_err()), layer);
}

/// The same invalid vectors fail identically through the base64 path.
#[rstest]
#[case(BIP174_INVALID_MAGIC_HEX, ParseErrorLayer::Magic)]
#[case(BIP174_INVALID_SEPARATOR_HEX, ParseErrorLayer::Wire)]
#[case(BIP174_INVALID_SCRIPTSIGS_HEX, ParseErrorLayer::Semantic)]
#[case(BIP174_INVALID_NO_TX_HEX, ParseErrorLayer::Semantic)]
#[case(BIP174_INVALID_DUPLICATE_KEY_HEX, ParseErrorLayer::Wire)]
fn bip174_invalid_vectors_base64(#[case] hex: &str, #[case] layer: ParseErrorLayer) {
    let encoded = crate::base64::encode(&Vec::from_hex(hex).unwrap());
    assert_eq!(layer_of(&parse_base64(&encoded).unwrap_err()), layer);
}

/// The layer of a parse error, for layer-table assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseErrorLayer {
    Base64,
    Hex,
    Magic,
    Wire,
    Semantic,
}

fn layer_of(error: &ParseError) -> ParseErrorLayer {
    match error {
        ParseError::Base64(_) => ParseErrorLayer::Base64,
        ParseError::Hex(_) => ParseErrorLayer::Hex,
        ParseError::Magic => ParseErrorLayer::Magic,
        // Trailing bytes are a structural wire fact (data beyond the
        // encoding); the variant is standalone because no engine error
        // exists to wrap.
        ParseError::TrailingBytes { offset: _ } => ParseErrorLayer::Wire,
        ParseError::Wire(_) => ParseErrorLayer::Wire,
        ParseError::Semantic(_) => ParseErrorLayer::Semantic,
        ParseError::VersionMixing { field: _, map: _ } => ParseErrorLayer::Semantic,
    }
}

/// Base64-layer failures: bad characters and broken lengths.
#[rstest]
#[case("cHN0P-==")]
#[case("!!!")]
#[case("cHN0P")]
fn base64_layer_failures(#[case] text: &str) {
    assert_eq!(
        layer_of(&parse_base64(text).unwrap_err()),
        ParseErrorLayer::Base64
    );
}

/// Hex-layer failures surface before any PSBT logic. The empty string is
/// a magic failure (zero bytes decode fine but carry no magic).
#[rstest]
#[case("zz")]
#[case("abc")]
fn hex_layer_failures(#[case] text: &str) {
    assert_eq!(
        layer_of(&parse_hex(text).unwrap_err()),
        ParseErrorLayer::Hex
    );
}

#[test]
fn empty_hex_is_magic_failure() {
    assert_eq!(
        layer_of(&parse_hex("").unwrap_err()),
        ParseErrorLayer::Magic
    );
}

/// Empty and tiny inputs are magic failures, not panics or wire failures.
#[test]
fn empty_input_is_magic_failure() {
    assert_eq!(
        layer_of(&parse_base64("").unwrap_err()),
        ParseErrorLayer::Magic
    );
    assert_eq!(
        layer_of(&parse_wire(&[]).unwrap_err()),
        ParseErrorLayer::Magic
    );
}

/// Random garbage never panics: every failure is a structured error from
/// one of the five layers.
#[rstest]
fn random_garbage_never_panics(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let len = random_range_len(&mut rng);
        let bytes = random_bytes(&mut rng, len);
        let as_base64 = crate::base64::encode(&bytes);
        // Both text paths either succeed (extremely unlikely for random
        // bytes: they must start with the magic) or return a typed error.
        let _ = parse_wire(&bytes);
        let _ = parse_base64(&as_base64);
        let hex = bytes.as_hex().to_string();
        let _ = parse_hex(&hex);
    }
}

fn random_range_len(rng: &mut impl randomness::Rng) -> usize {
    use randomness::distributions::uniform::SampleRange;
    (0..=300usize).sample_single(rng).unwrap()
}

/// The PSBT seam enforces exact consumption like the transaction decode
/// seam: bytes after the last output map are a typed error naming the
/// offset where they begin.
#[test]
fn trailing_bytes_refused() {
    let valid = Vec::<u8>::from_hex(BIP174_UNKNOWN_FIELD_HEX).unwrap();
    let mut with_trailer = valid.clone();
    with_trailer.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let error = parse_wire(&with_trailer).unwrap_err();
    assert_trailing_bytes(error, valid.len());
    // The same bytes through the base64 path land on the same error.
    let error = parse_base64(&crate::base64::encode(&with_trailer)).unwrap_err();
    assert_trailing_bytes(error, valid.len());
    // Even a single trailing zero byte is refused.
    let mut one_extra = valid.clone();
    one_extra.push(0);
    let error = parse_wire(&one_extra).unwrap_err();
    assert_trailing_bytes(error, valid.len());
}

/// Assert the error is the trailing-bytes variant at `offset`.
fn assert_trailing_bytes(error: ParseError, offset: usize) {
    match error {
        ParseError::TrailingBytes { offset: actual } => assert_eq!(actual, offset),
        other => panic!("expected TrailingBytes at {offset}, got {other:?}"),
    }
}

/// Valid vectors still parse exactly (no trailing-byte false positive).
#[test]
fn valid_vectors_consume_exactly() {
    for hex in [
        crate::fixtures::BIP174_INPUT2_NESTED_HEX,
        crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX,
        crate::fixtures::BIP174_INPUT2_KEYPATHS_HEX,
        crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX,
        BIP174_UNKNOWN_FIELD_HEX,
    ] {
        let bytes = Vec::<u8>::from_hex(hex).unwrap();
        assert!(parse_wire(&bytes).is_ok());
    }
}

/// Random garbage appended to a valid PSBT is always a typed
/// trailing-bytes error at the same offset, never a partial parse.
#[rstest]
fn random_trailing_bytes_refused(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let valid = Vec::<u8>::from_hex(BIP174_UNKNOWN_FIELD_HEX).unwrap();
    for _ in 0..32 {
        let len = random_range(&mut rng, 1..=64usize);
        let trailer = random_bytes(&mut rng, len);
        let mut bytes = valid.clone();
        bytes.extend_from_slice(&trailer);
        let error = parse_wire(&bytes).unwrap_err();
        assert_trailing_bytes(error, valid.len());
    }
}
