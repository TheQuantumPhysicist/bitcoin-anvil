//! Construct-seam tests: BIP 174 creator semantics over the BIP 143
//! fixture and randomized unsigned transactions.

use super::from_unsigned_tx;
use crate::construct::ConstructError;
use crate::fixtures::{
    BIP174_INPUT1_SIGHASH_ALL_HEX, BIP174_INPUT1_UTXO_STAGE_BASE64, BIP174_INPUT2_KEYPATHS_HEX,
    BIP174_INPUT2_MULTISIG_P2WSH_HEX, BIP174_INPUT2_NESTED_HEX,
};
use crate::parse::{parse_base64, parse_wire};
use crate::roundtrip::to_base64;
use crate::test_util::{random_range, random_seed, random_unsigned_tx, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::hex::FromHex as _;
use bitcoin::psbt;
use bitcoin::{ScriptBuf, Transaction, Witness};
use randomness::distributions::{Distribution as _, StandardUniform};
use rstest::rstest;

/// BIP 143 native P2WPKH example, unsigned form. Provenance: the BIP 143
/// spec's P2WPKH example transaction, as embedded in bitcoin 0.32's
/// `bip143_p2wpkh` sighash test (`anvil-core/src/fixtures.rs` carries the
/// same bytes for the sighash battery).
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

fn bip143_tx() -> Transaction {
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).unwrap();
    anvil_core::parse_tx(&raw).unwrap()
}

/// The BIP 143 fixture constructs, and the strict crate parser reads the
/// result back with the byte-identical unsigned transaction. The creator's
/// shape: version 0, one empty input map and one empty output map per
/// input/output, no global xpubs.
#[test]
fn bip143_fixture_constructs_and_parses_back_with_the_same_unsigned_tx() {
    let tx = bip143_tx();
    let constructed = from_unsigned_tx(&tx).unwrap();
    assert_eq!(constructed.version, 0);
    assert_eq!(constructed.inputs.len(), tx.input.len());
    assert_eq!(constructed.outputs.len(), tx.output.len());
    assert!(
        constructed
            .inputs
            .iter()
            .all(|input| *input == psbt::Input::default())
    );
    assert!(
        constructed
            .outputs
            .iter()
            .all(|output| *output == psbt::Output::default())
    );
    assert!(constructed.xpub.is_empty());

    let parsed = parse_base64(&to_base64(&constructed)).unwrap();
    assert_eq!(parsed.unsigned_tx, tx);
    assert_eq!(parsed.unsigned_tx.compute_txid(), tx.compute_txid());
}

/// The constructed PSBT goes through the existing inspect seam: every
/// input reports its UTXO information missing (the creator records none;
/// without UTXO data the input type is Unknown), and the fee view stays
/// unknown rather than fabricating a number (spec section 8).
#[test]
fn constructed_psbt_inspects_with_every_utxo_reported_missing() {
    let tx = bip143_tx();
    let constructed = from_unsigned_tx(&tx).unwrap();
    let report = crate::inspect(&constructed, ChainProfile::Mainnet).unwrap();
    assert_eq!(report.inputs.len(), tx.input.len());
    for (index, missing) in report.missing.inputs.iter().enumerate() {
        assert_eq!(
            report.inputs[index].outpoint.txid,
            tx.input[index].previous_output.txid.to_string()
        );
        assert_eq!(
            missing.missing_for_signing,
            vec![crate::MissingField::AnyUtxo],
            "input {index} must name its missing UTXO"
        );
    }
    let prevouts = constructed.inputs.iter().map(|_| None).collect::<Vec<_>>();
    match anvil_core::fee(&constructed.unsigned_tx, &prevouts).unwrap() {
        anvil_core::FeeEstimate::Unknown { missing_count } => {
            assert_eq!(missing_count, tx.input.len());
        }
        other => panic!("the fee must stay unknown, got {other:?}"),
    }
}

/// An input with a scriptSig is refused, naming the input.
#[test]
fn a_scriptsig_carrying_input_is_refused_with_the_index() {
    let mut tx = bip143_tx();
    tx.input[1].script_sig = ScriptBuf::from_hex("4751").unwrap();
    match from_unsigned_tx(&tx).expect_err("a scriptSig on the unsigned form must be refused") {
        ConstructError::InputHasScriptSig { index } => assert_eq!(index, 1),
        other => panic!("expected InputHasScriptSig, got {other:?}"),
    }
}

/// An input with witness data is refused, naming the input: witness
/// material belongs to the finalized transaction.
#[test]
fn a_witness_carrying_input_is_refused_with_the_index() {
    let mut tx = bip143_tx();
    tx.input[0].witness = Witness::from_slice(&[vec![0x51]]);
    match from_unsigned_tx(&tx).expect_err("witness data on the unsigned form must be refused") {
        ConstructError::InputHasWitness { index } => assert_eq!(index, 0),
        other => panic!("expected InputHasWitness, got {other:?}"),
    }
}

/// Every shipped valid vector's unsigned transaction re-constructs to a
/// PSBT whose wire form parses back identically.
#[test]
fn bip174_vectors_unsigned_transactions_round_trip_through_the_seam() {
    let hex_vectors = [
        BIP174_INPUT2_NESTED_HEX,
        BIP174_INPUT1_SIGHASH_ALL_HEX,
        BIP174_INPUT2_KEYPATHS_HEX,
        BIP174_INPUT2_MULTISIG_P2WSH_HEX,
    ];
    for vector_hex in hex_vectors {
        let raw = Vec::from_hex(vector_hex).unwrap();
        let vector = parse_wire(&raw).unwrap();
        let constructed = from_unsigned_tx(&vector.unsigned_tx).unwrap();
        let parsed = parse_wire(&constructed.serialize()).unwrap();
        assert_eq!(parsed.unsigned_tx, vector.unsigned_tx);
    }
    let vector = parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let constructed = from_unsigned_tx(&vector.unsigned_tx).unwrap();
    let parsed = parse_wire(&constructed.serialize()).unwrap();
    assert_eq!(parsed.unsigned_tx, vector.unsigned_tx);
}

/// Randomized round trip: a random unsigned transaction constructs, and
/// the base64 and hex forms parse back with the byte-identical unsigned tx.
#[rstest]
#[trace]
fn randomized_unsigned_transactions_round_trip_through_the_seam(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let tx = random_unsigned_tx(&mut rng);
        let constructed = from_unsigned_tx(&tx).unwrap();
        assert_eq!(constructed.inputs.len(), tx.input.len());
        assert_eq!(constructed.outputs.len(), tx.output.len());
        let parsed = parse_base64(&to_base64(&constructed)).unwrap();
        assert_eq!(parsed.unsigned_tx, tx);
        let parsed_hex = crate::parse_hex(&crate::to_hex(&constructed)).unwrap();
        assert_eq!(parsed_hex.unsigned_tx, tx);
    }
}

/// Randomized: injecting a random scriptSig or witness into one random
/// input is always refused with that input's index.
#[rstest]
#[trace]
fn randomized_unsigned_shape_violations_are_refused(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let mut tx = random_unsigned_tx(&mut rng);
        let index = random_range(&mut rng, 0..tx.input.len());
        let inject_script_sig: bool = StandardUniform.sample(&mut rng);
        if inject_script_sig {
            tx.input[index].script_sig = ScriptBuf::from_hex("4751").unwrap();
            match from_unsigned_tx(&tx) {
                Err(ConstructError::InputHasScriptSig { index: named }) => {
                    assert_eq!(named, index);
                }
                other => panic!("expected InputHasScriptSig, got {other:?}"),
            }
        } else {
            tx.input[index].witness = Witness::from_slice(&[vec![0x51]]);
            match from_unsigned_tx(&tx) {
                Err(ConstructError::InputHasWitness { index: named }) => {
                    assert_eq!(named, index);
                }
                other => panic!("expected InputHasWitness, got {other:?}"),
            }
        }
    }
}
