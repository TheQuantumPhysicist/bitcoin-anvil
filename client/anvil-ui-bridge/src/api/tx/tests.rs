//! Bridge-level tests for the transaction tools, on the Coinbin
//! fixtures (provenance in `anvil-core/src/fixtures.rs`, Coinbin is
//! `MIT`-licensed, Copyright (c) `2014` `OutCast3k`, pinned commit `cda4559`;
//! ported verbatim so the bridge is tested against the same captured
//! vectors the engine is).

use super::{
    DustCheckFrb, FeeEstimateFrb, InvalidationReasonFrb, ParseStatusFrb, SignatureEvidenceFrb,
    SignatureLayerFrb, SignatureStatusFrb, StructuralStatusFrb, TxInSpecFrb, tx_decode, tx_diff,
    tx_dust, tx_edit_add_input, tx_edit_add_output, tx_edit_remove_input, tx_edit_replace_input,
    tx_edit_set_locktime, tx_fee, tx_structure, tx_validity,
};
use crate::api::BridgeError;
use crate::api::widen;
use bitcoin::hex::DisplayHex;
use randomness::distributions::uniform::SampleRange;
use randomness::distributions::{Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};
use rstest::{fixture, rstest};

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible `ChaCha` stream. The rstest arg prints on failure.
#[fixture]
fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic `ChaCha20` stream from a fixed seed.
fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from a range.
fn random_range<T>(rng: &mut impl Rng, range: impl SampleRange<T>) -> T {
    range.sample_single(rng).unwrap()
}

/// Coinbin test.html test 18, unsigned (mainnet, legacy, 1 in 1 out).
const MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant.
const MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 19, signed (testnet3); its txid is externally pinned by
/// the Coinbin suite's cited block-explorer URL.
const TESTNET_SIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2ffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

const MAINNET_PREVOUT_TXID: &str =
    "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec";
const TESTNET_SIGNED_TXID: &str =
    "04bbae5806d2b8fb17ed9339f42c6f6d731191a974b975d2e1df8e7601e90f6f";

#[test]
fn decode_of_the_coinbin_fixture_reports_the_engine_facts() {
    let report = tx_decode(MAINNET_UNSIGNED_HEX.to_owned()).unwrap();
    assert_eq!(report.version, 1);
    assert_eq!(report.locktime, 0);
    assert_eq!(report.inputs.len(), 1);
    assert_eq!(report.inputs[0].previous_txid, MAINNET_PREVOUT_TXID);
    assert_eq!(report.inputs[0].previous_vout, 1);
    assert_eq!(report.inputs[0].witness_items, Vec::<String>::new());
    assert_eq!(report.outputs.len(), 1);
    // 0.999 BTC, exact sats (no float anywhere).
    assert_eq!(report.outputs[0].value_sat, 99_900_000);
    assert_eq!(
        report.outputs[0].script_pubkey_hex,
        "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac"
    );
    assert_eq!(
        report.outputs[0].script_pubkey_asm,
        "OP_DUP OP_HASH160 097072524438d003d23a2f23edb65aae1bb3e469 OP_EQUALVERIFY OP_CHECKSIG"
    );
    assert_eq!(report.total_size, widen(MAINNET_UNSIGNED_HEX.len()) / 2);
    // Legacy: stripped == total, vsize == total.
    assert_eq!(report.stripped_size, report.total_size);
    assert_eq!(report.vsize, report.total_size);
    assert_eq!(report.weight, 4 * report.total_size);
}

#[test]
fn decode_of_the_signed_testnet_fixture_carries_the_pinned_txid() {
    let report = tx_decode(TESTNET_SIGNED_HEX.to_owned()).unwrap();
    assert_eq!(report.txid, TESTNET_SIGNED_TXID);
}

#[test]
fn structure_of_the_coinbin_fixture_offsets_every_field() {
    let report = tx_structure(MAINNET_UNSIGNED_HEX.to_owned()).unwrap();
    // Legacy serialization: no marker/flag pair.
    assert!(report.marker_flag.is_none());
    assert_eq!(report.version.offset, 0);
    assert_eq!(report.version.byte_len, 4);
    assert_eq!(report.input_count.value, 1);
    assert_eq!(report.output_count.value, 1);
    // First input starts after the version (4 bytes) plus the
    // input-count varint (1 byte at offset 4).
    assert_eq!(report.inputs[0].previous_txid.offset, 5);
    assert_eq!(report.inputs[0].previous_txid.byte_len, 32);
    // Locktime is the last 4 bytes.
    assert_eq!(report.lock_time.offset, report.total_len - 4);
    assert_eq!(report.lock_time.byte_len, 4);
    assert_eq!(report.total_len, widen(MAINNET_UNSIGNED_HEX.len()) / 2);
}

#[test]
fn validity_of_the_signed_fixture_reports_script_sig_evidence() {
    let report = tx_validity(MAINNET_SIGNED_HEX.to_owned());
    assert!(matches!(report.parse, ParseStatusFrb::Ok));
    assert!(matches!(report.structure, StructuralStatusFrb::Ok));
    match report.signatures {
        SignatureLayerFrb::PerInput { statuses } => {
            assert_eq!(statuses.len(), 1);
            assert!(matches!(
                statuses[0],
                SignatureStatusFrb::Signed {
                    evidence: SignatureEvidenceFrb::ScriptSig
                }
            ));
        }
        SignatureLayerFrb::NotReached => panic!("signature layer should be reached"),
    }
}

#[test]
fn validity_of_garbage_reports_the_parse_layer_and_stops() {
    let report = tx_validity("zz-not-hex".to_owned());
    match report.parse {
        ParseStatusFrb::Error { failure } => assert_eq!(failure, "Hex"),
        ParseStatusFrb::Ok => panic!("garbage cannot parse"),
    }
    assert!(matches!(report.structure, StructuralStatusFrb::NotReached));
    assert!(matches!(report.signatures, SignatureLayerFrb::NotReached));
}

#[test]
fn fee_of_the_coinbin_fixture_with_full_prevouts_is_exact() {
    // The prevout spends 1 BTC (Coinbin test 18's input); the output is
    // 0.999 BTC, so the fee is exactly 100_000 sats.
    let report = tx_fee(MAINNET_UNSIGNED_HEX.to_owned(), vec![Some(100_000_000)]).unwrap();
    assert!(matches!(
        report.estimate,
        FeeEstimateFrb::Exact { sats: 100_000 }
    ));
    assert_eq!(report.vsize, widen(MAINNET_UNSIGNED_HEX.len()) / 2);
    let rate = report.fee_rate.expect("exact fee carries a rate");
    assert_eq!(rate.satoshis, 100_000);
    assert_eq!(rate.virtual_bytes, widen(MAINNET_UNSIGNED_HEX.len()) / 2);
    assert_eq!(
        rate.sat_per_vbyte_floor,
        100_000 / (widen(MAINNET_UNSIGNED_HEX.len()) / 2)
    );
}

#[test]
fn fee_with_a_missing_prevout_is_unknown_without_a_fabricated_rate() {
    let report = tx_fee(MAINNET_UNSIGNED_HEX.to_owned(), vec![None]).unwrap();
    assert!(matches!(
        report.estimate,
        FeeEstimateFrb::Unknown { missing_count: 1 }
    ));
    assert!(report.fee_rate.is_none());
}

#[test]
fn dust_flags_a_sub_threshold_output_with_its_threshold() {
    // Add a 100-sat P2PKH output to the fixture; Core's dust threshold
    // for a P2PKH output is 546 sats at the default relay fee.
    let edited = tx_edit_add_output(
        MAINNET_UNSIGNED_HEX.to_owned(),
        100,
        "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac".to_owned(),
        vec![],
    )
    .unwrap();
    let dust = tx_dust(edited.edited_tx_hex).unwrap();
    assert_eq!(dust.len(), 2);
    assert!(matches!(dust[0], DustCheckFrb::NotDust));
    match dust[1] {
        DustCheckFrb::Dust {
            minimal_non_dust_sat,
        } => assert_eq!(minimal_non_dust_sat, 546),
        DustCheckFrb::NotDust => panic!("the 100-sat output is dust"),
    }
}

#[test]
fn diff_reports_only_the_script_sig_change() {
    let diff = tx_diff(
        MAINNET_UNSIGNED_HEX.to_owned(),
        MAINNET_SIGNED_HEX.to_owned(),
    )
    .unwrap();
    assert_eq!(diff.version, None);
    assert_eq!(diff.locktime, None);
    assert_eq!(diff.inputs.added, Vec::<u64>::new());
    assert_eq!(diff.inputs.removed, Vec::<u64>::new());
    assert_eq!(diff.inputs.changed.len(), 1);
    assert!(diff.inputs.changed[0].script_sig_hex.is_some());
    assert_eq!(diff.outputs.changed, Vec::new());
}

#[test]
fn set_locktime_edit_round_trips_and_reports_no_invalidation() {
    let outcome = tx_edit_set_locktime(MAINNET_UNSIGNED_HEX.to_owned(), 17, vec![]).unwrap();
    assert_eq!(outcome.invalidated, Vec::new());
    let report = tx_decode(outcome.edited_tx_hex).unwrap();
    assert_eq!(report.locktime, 17);
}

#[test]
fn add_output_edit_invalidates_tracked_signatures() {
    let outcome = tx_edit_add_output(
        MAINNET_SIGNED_HEX.to_owned(),
        1_000,
        "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac".to_owned(),
        vec![0],
    )
    .unwrap();
    assert_eq!(outcome.invalidated.len(), 1);
    assert_eq!(outcome.invalidated[0].index, 0);
    assert!(matches!(
        outcome.invalidated[0].reason,
        InvalidationReasonFrb::OutputSetChanged
    ));
    let report = tx_decode(outcome.edited_tx_hex).unwrap();
    assert_eq!(report.outputs.len(), 2);
    assert_eq!(report.outputs[1].value_sat, 1_000);
}

#[test]
fn add_input_and_replace_input_edits_report_their_invalidation() {
    let spec = TxInSpecFrb {
        previous_txid: MAINNET_PREVOUT_TXID.to_owned(),
        previous_vout: 2,
        script_sig_hex: String::new(),
        sequence: 0xffff_ffff,
        witness_items: vec![],
    };
    let outcome = tx_edit_add_input(MAINNET_UNSIGNED_HEX.to_owned(), spec.clone(), vec![]).unwrap();
    assert_eq!(outcome.invalidated, Vec::new());
    let report = tx_decode(outcome.edited_tx_hex.clone()).unwrap();
    assert_eq!(report.inputs.len(), 2);
    assert_eq!(report.inputs[1].previous_vout, 2);

    let outcome = tx_edit_replace_input(
        outcome.edited_tx_hex,
        1,
        TxInSpecFrb {
            previous_vout: 3,
            ..spec
        },
        vec![1],
    )
    .unwrap();
    assert_eq!(outcome.invalidated.len(), 1);
    assert_eq!(outcome.invalidated[0].index, 1);
    assert!(matches!(
        outcome.invalidated[0].reason,
        InvalidationReasonFrb::InputSetChanged
    ));
}

#[test]
fn edits_reject_out_of_range_indexes_as_bridge_errors() {
    let error = tx_edit_remove_input(MAINNET_UNSIGNED_HEX.to_owned(), 9, vec![]).unwrap_err();
    match error {
        BridgeError::Rejected { detail } => {
            assert!(detail.contains("out of range"), "detail: {detail}");
        }
    }
}

/// Randomized mirror-consistency sweep: a random output edit must
/// always round-trip through decode and structure with consistent
/// facts. Fixed-seed `ChaCha20` so a failure reproduces from the printed
/// seed.
#[rstest]
#[trace]
fn random_output_edits_round_trip_with_consistent_facts(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let mut hash = [0u8; 20];
        rng.fill_bytes(&mut hash);
        let script = format!("76a914{}88ac", hash.as_hex());
        let value_sat = random_range(&mut rng, 0..2_100_000_000_000_u64);
        let outcome = tx_edit_add_output(
            MAINNET_UNSIGNED_HEX.to_owned(),
            value_sat,
            script.clone(),
            vec![],
        )
        .unwrap();
        let edited_hex = outcome.edited_tx_hex.clone();
        let decoded = tx_decode(edited_hex.clone()).unwrap();
        assert_eq!(decoded.outputs.len(), 2);
        assert_eq!(decoded.outputs[1].value_sat, value_sat);
        assert_eq!(decoded.outputs[1].script_pubkey_hex, script);
        // The structure walk must agree with the decode on the total
        // length and the output count.
        let structured_len = widen(edited_hex.len()) / 2;
        let structured = tx_structure(edited_hex).unwrap();
        assert_eq!(structured.total_len, structured_len, "seed {random_seed}");
        assert_eq!(structured.output_count.value, 2, "seed {random_seed}");
    }
}
