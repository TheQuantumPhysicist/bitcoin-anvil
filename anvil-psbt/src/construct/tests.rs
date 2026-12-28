//! Construct-seam tests: BIP 174 creator semantics over the BIP 143
//! fixture and randomized unsigned transactions.

use super::{carry_input_maps, from_unsigned_tx};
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

/// The round-trip the workbench's PSBT export needs: an edit over a
/// loaded PSBT exports as THE SAME PSBT edited -- the base's per-input
/// maps (the witness script a signer's tool supplied) ride onto the
/// rebuilt transaction, matched by previous outpoint.
#[test]
fn carried_input_maps_ride_witness_script_through_an_edit() {
    let mut rng = rng_from(0xC0FFEE);
    let tx = random_unsigned_tx(&mut rng);
    let mut base = from_unsigned_tx(&tx).expect("the fixture builds");
    let witness_script =
        ScriptBuf::from_hex("2103c1af1e5ec2a1c46a2c7a3a00d05aab0501c40e9cdafcdaeaa27f5a8cebe4ac")
            .expect("a push-only witness script");
    base.inputs[0] = psbt::Input {
        witness_utxo: base.unsigned_tx.output.first().cloned(),
        witness_script: Some(witness_script.clone()),
        ..base.inputs[0].clone()
    };
    // The edit: the same transaction with one OP_RETURN output added
    // (the workbench's add-output edit over the loaded PSBT).
    let mut edited = base.unsigned_tx.clone();
    edited.output.push(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(0),
        script_pubkey: ScriptBuf::from_hex("6a05616e76696c").expect("the OP_RETURN script"),
    });
    // The built transaction's evidence may apply the final material
    // (the load round trip's own normalization): the PSBT's unsigned
    // form strips it back out and the map carries it.
    edited.input[0].witness = Witness::from_slice(&[&[0u8; 71][..]]);
    // The built transaction's evidence may apply material the maps
    // do not hold (a page-edited stack): the carry counts that
    // divergence -- the export re-derives from the maps, so its wire
    // form differs from the built hex.
    edited.input[0].witness = Witness::from_slice(&[&[0u8; 71][..]]);
    let outcome = carry_input_maps(&base, &edited).expect("the round trip builds");
    let round = outcome.psbt;
    assert_eq!(
        outcome.carried,
        base.unsigned_tx.input.len(),
        "every base input's map rides when every outpoint matches"
    );
    assert_eq!(
        outcome.diverged, 1,
        "a built witness the map's final fields lack is reported, never silent"
    );
    // The load round trip's own contract: when the map's final
    // material IS the built serialization's material (the load
    // applied it), no divergence is reported.
    base.inputs[0].final_script_witness = Some(edited.input[0].witness.clone());
    let aligned = carry_input_maps(&base, &edited).expect("the aligned builds");
    assert_eq!(
        aligned.diverged, 0,
        "the map's final material matching the built hex reports none"
    );
    assert_eq!(round.unsigned_tx.output.len(), edited.output.len());
    assert_eq!(
        round.inputs[0].witness_script.as_ref(),
        Some(&witness_script),
        "the witness script must ride the export"
    );
    assert!(
        round.inputs[0].witness_utxo.is_some(),
        "the UTXO map must ride the export"
    );
    for (index, input) in round.inputs.iter().enumerate().skip(1) {
        assert_eq!(
            input.witness_script, None,
            "input {index} matched no base input and invents nothing"
        );
    }
    // A built input whose outpoint matches NO base input starts
    // empty and the carried count stays at the matched truth.
    let mut unmatched = edited.clone();
    use bitcoin::hashes::Hash as _;
    unmatched.input.push(bitcoin::TxIn {
        previous_output: bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([7u8; 32]), 0),
        ..edited.input[0].clone()
    });
    let extra = carry_input_maps(&base, &unmatched).expect("the extra input builds");
    assert_eq!(
        extra.carried, outcome.carried,
        "the unmatched input invents no map and reports no carry"
    );
    assert_eq!(
        extra
            .psbt
            .inputs
            .last()
            .expect("the extra input")
            .witness_script,
        None,
    );
}
