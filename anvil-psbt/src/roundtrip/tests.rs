//! Round-trip tests: decode(encode(x)) is byte-identical for BIP 174
//! vectors and random PSBTs.

use crate::parse::{parse_base64, parse_hex};
use crate::roundtrip::{to_base64, to_hex};
use crate::test_util::{random_psbt, random_seed, rng_from};
use bitcoin::hex::FromHex;
use rstest::rstest;

/// BIP 174 vectors: base64 and hex round-trips are byte-identical.
#[test]
fn bip174_round_trip() {
    let psbt = parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    assert_eq!(
        to_base64(&psbt),
        crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64
    );
    assert_eq!(parse_base64(&to_base64(&psbt)).unwrap(), psbt);
    assert_eq!(parse_hex(&to_hex(&psbt)).unwrap(), psbt);
}

/// Random PSBTs: serialize -> text -> parse -> serialize is byte-identical
/// through both encodings.
#[rstest]
fn random_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let psbt = random_psbt(&mut rng);
        let wire = psbt.serialize();
        assert_eq!(parse_base64(&to_base64(&psbt)).unwrap().serialize(), wire);
        assert_eq!(parse_hex(&to_hex(&psbt)).unwrap().serialize(), wire);
    }
}

/// The hex and base64 forms of one PSBT decode to the same bytes.
#[test]
fn encodings_agree() {
    let mut rng = rng_from(2);
    let psbt = random_psbt(&mut rng);
    let base64_bytes = crate::base64::decode(&to_base64(&psbt)).unwrap();
    let hex_bytes = Vec::from_hex(&to_hex(&psbt)).unwrap();
    assert_eq!(base64_bytes, hex_bytes);
}
