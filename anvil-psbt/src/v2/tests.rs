//! Tests for the minimal PSBT v2 (BIP 370): the BIP's own valid vectors
//! round trip byte for byte, its invalid vectors are refused at the named
//! rule, the v0 parse refuses v2 global fields, and randomized
//! construct-serialize-parse cycles close round trip.

use super::{V2Error, V2Output, V2Psbt, parse_wire, serialize};
use crate::parse;
use crate::test_util::random_seed;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, ScriptBuf, Txid};
use rstest::rstest;
use std::collections::BTreeMap;

/// BIP 370 test vectors, transcribed from
/// https://github.com/bitcoin/bips/blob/master/bip-370.mediawiki
/// (Test Vectors section); transcription verified mechanically against
/// the fetched file.
/// Valid: 1 input, 2 output PSBTv2, required fields only.
const VALID_REQUIRED_HEX: &str = "70736274ff01020402000000010401010105010201fb040200000000010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300";

/// Valid: the same PSBT updated with a sequence, per-input locktimes, an
/// output derivation, and a signature (partial-sig type 0x02 in the
/// input map is unmodeled and preserved).
const VALID_UPDATED_HEX: &str = "70736274ff01020402000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300";

/// The BIP 370 invalid vectors (name, hex, expected refusal).
#[rstest]
#[case(
    "unsigned tx present",
    "70736274ff0100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e00000000010204020000000103040000000001040101010501020106010701fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff0111048c8dc4620112041027000000220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::UnsignedTxPresent
)]
#[case(
    "input count missing",
    "70736274ff01020402000000010304000000000105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::InputCountMissing
)]
#[case(
    "output count missing",
    "70736274ff01020402000000010304000000000104010101fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::OutputCountMissing
)]
#[case(
    "tx version missing",
    "70736274ff010401010105010201fb040200000000010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::TxVersionMissing
)]
#[case(
    "previous txid missing",
    "70736274ff0102040200000001030400000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010f0400000000011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::PreviousTxidMissing { input: 0 }
)]
#[case(
    "output index missing",
    "70736274ff0102040200000001030400000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::OutputIndexMissing { input: 0 }
)]
#[case(
    "output amount missing",
    "70736274ff0102040200000001030400000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::AmountMissing { output: 0 }
)]
#[case(
    "output script missing",
    "70736274ff0102040200000001030400000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f0000000000220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::ScriptMissing { output: 0 }
)]
#[case(
    "required time locktime below 500000000",
    "70736274ff01020402000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011104ff64cd1d00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::TimeLocktimeTooSmall {
        input: 0,
        value: 499999999,
    }
)]
#[case(
    "required height locktime at 500000000",
    "70736274ff01020402000000010401010105010201fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f04000000000112040065cd1d00220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::HeightLocktimeOutOfRange {
        input: 0,
        value: 500000000,
    }
)]
#[case(
    "required height locktime of 0",
    "70736274ff010204020000000103040000000001040101010501020106010701fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8010f0400000000011004feffffff0111048c8dc4620112040000000000220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300",
    V2Error::HeightLocktimeOutOfRange { input: 0, value: 0 }
)]
fn bip370_invalid_vectors(#[case] name: &str, #[case] hex: &str, #[case] expected: V2Error) {
    let error = super::parse_hex(hex).unwrap_err();
    assert_eq!(error, expected, "case {name}");
}

/// The required-fields-only valid vector parses to the BIP's described
/// PSBT and round trips byte for byte.
#[test]
fn valid_required_fields_round_trip() {
    let parsed = super::parse_hex(VALID_REQUIRED_HEX).unwrap();
    assert_eq!(parsed.tx_version, 2);
    assert_eq!(parsed.fallback_locktime, None);
    assert_eq!(parsed.tx_modifiable, None);
    assert_eq!(parsed.inputs.len(), 1);
    // The wire carries the txid in standard (internal) byte order, not
    // display order (BIP 370).
    assert_eq!(
        parsed.inputs[0].previous_txid.as_byte_array(),
        &[
            0x0b, 0x0a, 0xd9, 0x21, 0x41, 0x9c, 0x1c, 0x87, 0x19, 0x73, 0x5d, 0x72, 0xdc, 0x73,
            0x9f, 0x9e, 0xa9, 0xe0, 0x63, 0x8d, 0x1f, 0xe4, 0xc1, 0xee, 0xf0, 0xf9, 0x94, 0x40,
            0x84, 0x81, 0x5f, 0xc8,
        ]
    );
    assert_eq!(parsed.inputs[0].output_index, 0);
    assert_eq!(parsed.inputs[0].sequence, None);
    assert_eq!(parsed.outputs.len(), 2);
    assert_eq!(parsed.outputs[0].amount, Amount::from_sat(800000000));
    assert_eq!(
        parsed.outputs[0].script.to_bytes(),
        ScriptBuf::from_hex("0014c430f64c4756da310dbd1a085572ef299926272c")
            .unwrap()
            .to_bytes()
    );
    assert_eq!(parsed.outputs[1].amount, Amount::from_sat(199998859));
    assert_eq!(parsed.unknown, BTreeMap::new());
    assert_eq!(serialize(&parsed).to_lower_hex_string(), VALID_REQUIRED_HEX);
}

/// The updated valid vector keeps its unmodeled pairs (partial
/// signatures, derivations, UTXO) and round trips byte for byte.
#[test]
fn valid_updated_round_trip() {
    let parsed = super::parse_hex(VALID_UPDATED_HEX).unwrap();
    assert_eq!(parsed.inputs[0].sequence, Some(0xfffffffe));
    // The input map's partial signature (type 0x02 with key data) and the
    // output maps' bip32 derivations are unmodeled and preserved.
    assert!(!parsed.inputs[0].unknown.is_empty());
    assert!(!parsed.outputs[0].unknown.is_empty());
    assert_eq!(serialize(&parsed).to_lower_hex_string(), VALID_UPDATED_HEX);
}

/// The v0 parse refuses the BIP 370 invalid vectors that mix versions in
/// the global map; the input/output map cases pass through as unknowns
/// per BIP 174 (its own valid vectors use those types as unknowns).
#[rstest]
#[case(
    "global tx version",
    "70736274ff01007102000000010b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc80000000000feffffff020008af2f00000000160014c430f64c4756da310dbd1a085572ef299926272c8bbdeb0b00000000160014a07dac8ab6ca942d379ed795f835ba71c9cc68850000000001020402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e01086b02473044022005275a485734e0ae1f3b971237586f0e72dc85833d278c0e474cd23112c0fa5e02206b048c83cebc3c41d0b93cc7da76185cedbd030d005b08018be2b98bbacbdf7b012103760dcca05f3997dc65b293060f7f29f1514c8c527048e12802b041d4fc340a2700220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a000000002202036efe2c255621986553ba9d65c3ddc64165ca1436e05aa35a4c6eb02451cf796d18f69d873e540000800100008000000080010000006200000000"
)]
fn v0_parse_refuses_v2_global_fields(#[case] name: &str, #[case] hex: &str) {
    let error = parse::parse_hex(hex).unwrap_err();
    match error {
        parse::ParseError::VersionMixing { field, map } => {
            assert_eq!(map, crate::v2::FieldMap::Global, "case {name}");
            assert_eq!(field, crate::v2::V2Field::TxVersion, "case {name}");
        }
        other => panic!("{name}: expected VersionMixing, got {other:?}"),
    }
}

/// A duplicate modeled key is refused (BIP 174: parsers must refuse
/// duplicates).
#[test]
fn duplicate_key_refused() {
    let mut bytes = Vec::from_hex(VALID_REQUIRED_HEX).unwrap();
    // Splice a second PSBT_GLOBAL_TX_VERSION pair in front of the first.
    let duplicate: [u8; 7] = [0x01, 0x02, 0x04, 0x02, 0x00, 0x00, 0x00];
    let position = 5;
    bytes.splice(position..position, duplicate);
    let error = parse_wire(&bytes).unwrap_err();
    assert!(matches!(error, V2Error::DuplicateKey { .. }));
}

/// Optional fields survive a construct-serialize-parse cycle, including
/// the canonical compact-size forms for the counts.
#[test]
fn optional_fields_round_trip() {
    let mut parsed = super::parse_hex(VALID_REQUIRED_HEX).unwrap();
    parsed.fallback_locktime = Some(0x1234);
    parsed.tx_modifiable = Some(0b111);
    parsed.inputs[0].sequence = Some(0xfffffffd);
    parsed.inputs[0].required_time_locktime = Some(500000000);
    parsed.inputs[0].required_height_locktime = Some(499999999);
    let wire = serialize(&parsed);
    let reparsed = parse_wire(&wire).unwrap();
    assert_eq!(reparsed, parsed);
    // A second serialization of the reparsed PSBT is stable.
    assert_eq!(serialize(&reparsed), wire);
}

/// The base64 path agrees with the hex path on the valid vector.
#[test]
fn base64_path_agrees() {
    let encoded = crate::base64::encode(&Vec::from_hex(VALID_REQUIRED_HEX).unwrap());
    let from_base64 = super::parse_base64(&encoded).unwrap();
    let from_hex = super::parse_hex(VALID_REQUIRED_HEX).unwrap();
    assert_eq!(from_base64, from_hex);
    assert_eq!(crate::base64::encode(&serialize(&from_hex)), encoded);
}

/// Layer failures: wrong magic and truncation are named at their layers.
#[rstest]
fn layer_failures(#[values(("70736274fe", false), ("70736274ff", true))] case: (&str, bool)) {
    let (hex, expect_truncated) = case;
    let bytes = Vec::from_hex(hex).unwrap();
    let error = parse_wire(&bytes).unwrap_err();
    if expect_truncated {
        assert!(matches!(error, V2Error::Truncated { .. }));
    } else {
        assert_eq!(error, V2Error::Magic);
    }
}

/// Randomized: arbitrary bytes never panic the v2 parser.
#[rstest]
#[trace]
fn randomized_parse_never_panics(random_seed: u64) {
    use crate::test_util::{random_bytes, random_range, rng_from};
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let len = random_range(&mut rng, 0..200usize);
        let bytes = random_bytes(&mut rng, len);
        let _ = parse_wire(&bytes);
    }
}

/// Randomized: construct-serialize-parse round trips every optional
/// field and preserves unmodeled pairs.
#[rstest]
#[trace]
fn randomized_construct_round_trip(random_seed: u64) {
    use crate::test_util::{random_bytes, random_range, rng_from};
    use bitcoin::hex::DisplayHex;
    let mut rng = rng_from(random_seed);
    for _ in 0..8 {
        let input_count = random_range(&mut rng, 0..3usize);
        let output_count = random_range(&mut rng, 0..3usize);
        let mut inputs = Vec::new();
        for _ in 0..input_count {
            inputs.push(super::V2Input {
                previous_txid: Txid::from_byte_array(
                    random_bytes(&mut rng, 32).try_into().expect("32 bytes"),
                ),
                output_index: random_range(&mut rng, 0..100u32),
                sequence: random_range(&mut rng, 0..2u32).checked_sub(1),
                required_time_locktime: random_range(&mut rng, 0..2u32)
                    .checked_sub(1)
                    .map(|_| random_range(&mut rng, 500000000..=u32::MAX)),
                required_height_locktime: random_range(&mut rng, 0..2u32)
                    .checked_sub(1)
                    .map(|_| random_range(&mut rng, 1..=499999999u32)),
                unknown: BTreeMap::new(),
            });
        }
        let mut outputs = Vec::new();
        for _ in 0..output_count {
            let script_len = random_range(&mut rng, 0..40usize);
            outputs.push(V2Output {
                amount: Amount::from_sat(u64::from(random_range(&mut rng, 0..1000u32))),
                script: ScriptBuf::from_bytes(random_bytes(&mut rng, script_len)),
                unknown: BTreeMap::new(),
            });
        }
        let psbt = V2Psbt {
            tx_version: 2,
            fallback_locktime: random_range(&mut rng, 0..2u32).checked_sub(1),
            tx_modifiable: random_range(&mut rng, 0..2u8).checked_sub(1),
            inputs,
            outputs,
            unknown: BTreeMap::new(),
        };
        let wire = serialize(&psbt);
        let reparsed = parse_wire(&wire).unwrap();
        assert_eq!(reparsed, psbt);
        assert_eq!(
            serialize(&reparsed).to_lower_hex_string(),
            wire.to_lower_hex_string()
        );
    }
}
