//! Tests for combine: disjoint-signature merges on real BIP 174 data,
//! typed conflicts (never silent picks), and shape mismatches.

use crate::combine::{CombineError, Conflict, ConflictingField, combine};
use crate::parse::parse_hex;
use crate::test_util::{crafted_unknown, random_partial_sig, random_psbt, random_seed, rng_from};
use bitcoin::psbt;

/// The BIP 174 P2SH-P2WSH 2-of-2 multisig vector carries one of the two
/// signatures. Signer B (the witness script's second key) gets a crafted
/// signature object (finalization and combine serialize signatures, they
/// never verify them). Disjoint per-signer data merges back into one PSBT
/// carrying both.
#[test]
fn bip174_disjoint_signatures_recombine() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let ((&key1, &sig1), key2) = {
        let mut keys = full.inputs[0].partial_sigs.iter();
        let entry = keys.next().unwrap();
        (entry, script_second_key(&full))
    };

    // Signer A: the vector's own signature. Signer B: a crafted one for
    // the script's second key.
    let signer_a = split_with_sig(&full, key1, sig1);
    let (_, crafted_sig) = random_partial_sig(&mut rng_from(3));
    let signer_b = split_with_sig(&full, key2, crafted_sig);

    assert_eq!(signer_a.inputs[0].partial_sigs.len(), 1);
    assert_eq!(signer_b.inputs[0].partial_sigs.len(), 1);

    let merged = combine(&signer_a, &signer_b).unwrap();
    assert_eq!(merged.inputs[0].partial_sigs.len(), 2);
    assert_eq!(merged.inputs[0].partial_sigs.get(&key1), Some(&sig1));
    assert_eq!(merged.inputs[0].partial_sigs.get(&key2), Some(&crafted_sig)); // crafted_sig is Copy

    // Commutativity (BIP 174).
    assert_eq!(combine(&signer_b, &signer_a).unwrap(), merged);
}

/// Both signers' PSBTs merge with the original too (identical data is not
/// a conflict).
#[test]
fn identical_data_is_not_a_conflict() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let mut same = full.clone();
    // A different unknown key on the copy still merges.
    let (key, value) = crafted_unknown(0xf5, &[1], &[2]);
    same.unknown.insert(key, value);
    let merged = combine(&full, &same).unwrap();
    assert_eq!(
        merged.unknown.get(&psbt::raw::Key {
            type_value: 0xf5,
            key: vec![1]
        }),
        Some(&vec![2])
    );
}

/// Conflicting signature data is a typed error naming input and field,
/// never a silent pick.
#[test]
fn conflicting_partial_sig_is_typed_error() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let mut forged = full.clone();
    // Same key, different signature: the BIP 174 combine would silently
    // keep `self`; this module must refuse.
    let (key, _) = full.inputs[0]
        .partial_sigs
        .iter()
        .next()
        .map(|(&k, &s)| (k, s))
        .unwrap();
    let (other_key, other_sig) = random_partial_sig(&mut rng_from(3));
    // Overwrite the ORIGINAL key's signature with a different value by
    // building a fresh map that keeps the key but swaps the signature.
    let signature = {
        let _ = other_key;
        other_sig
    };
    let mut replaced = std::collections::BTreeMap::new();
    replaced.insert(key, signature);
    forged.inputs[0].partial_sigs = replaced;

    let error = combine(&full, &forged).unwrap_err();
    assert!(matches!(error, CombineError::Conflicts { .. }));
    if let CombineError::Conflicts { conflicts } = error {
        assert_eq!(
            conflicts,
            vec![Conflict::Input {
                index: 0,
                field: ConflictingField::PartialSig,
            }]
        );
    }
}

/// Conflicting witness UTXO data is a typed conflict, never a silent pick
/// (the engine's `combine!` keeps one side; this module refuses first).
#[test]
fn conflicting_witness_utxo_is_typed_error() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let mut altered = full.clone();
    let utxo = altered.inputs[0].witness_utxo.as_mut().unwrap();
    utxo.value = bitcoin::Amount::from_sat(utxo.value.to_sat() + 1);
    let error = combine(&full, &altered).unwrap_err();
    assert!(matches!(
        error,
        CombineError::Conflicts { ref conflicts }
            if *conflicts == vec![Conflict::Input {
                index: 0,
                field: ConflictingField::WitnessUtxo,
            }]
    ));
}

/// Different unsigned transactions are refused outright.
#[test]
fn different_transactions_refused() {
    let mut rng = rng_from(random_seed());
    let a = random_psbt(&mut rng);
    let mut b = random_psbt(&mut rng);
    b.unsigned_tx = a.unsigned_tx.clone();
    b.unsigned_tx.output[0].value =
        bitcoin::Amount::from_sat(b.unsigned_tx.output[0].value.to_sat() + 1);
    let error = combine(&a, &b).unwrap_err();
    assert!(matches!(error, CombineError::DifferentTransactions { .. }));
}

/// Mismatched map shapes are refused before any per-field scan.
#[test]
fn shape_mismatch_refused() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let mut shorter = full.clone();
    shorter.inputs.pop();
    assert!(matches!(
        combine(&full, &shorter),
        Err(CombineError::MismatchedShape { .. })
    ));
}

/// Conflicting global unknown fields are typed conflicts; disjoint ones
/// merge. The BIP 174 unknown-field vector keeps its unknown field on the
/// input map; both crafted fields here live on the global map.
#[test]
fn unknown_field_conflicts_and_merges() {
    let full = parse_hex(crate::fixtures::BIP174_UNKNOWN_FIELD_HEX).unwrap();
    // Disjoint: merges.
    let mut disjoint = full.clone();
    let (key, value) = crafted_unknown(0xf5, &[7], &[8]);
    disjoint.unknown.insert(key, value);
    let merged = combine(&full, &disjoint).unwrap();
    // The vector carries no global unknowns; the crafted one is the only
    // one, and the input map's unknown field survives on input 0.
    assert_eq!(merged.unknown.len(), 1);
    assert_eq!(merged.inputs[0].unknown.len(), 1);

    // Same key on both sides with different values: conflict.
    let (key, value) = crafted_unknown(0xf5, &[7], &[8]);
    let mut with_field = full.clone();
    with_field.unknown.insert(key.clone(), value);
    let mut conflicting = with_field.clone();
    conflicting.unknown.insert(key.clone(), vec![0xff]);
    let error = combine(&with_field, &conflicting).unwrap_err();
    assert_eq!(
        error_string(&error),
        error_string(&CombineError::Conflicts {
            conflicts: vec![Conflict::Global {
                field: ConflictingField::Unknown,
            }]
        })
    );
}

fn error_string(error: &CombineError) -> String {
    format!("{error:?}")
}

fn split_with_sig(
    full: &psbt::Psbt,
    keep_key: bitcoin::key::PublicKey,
    keep_sig: bitcoin::ecdsa::Signature,
) -> psbt::Psbt {
    let mut split = full.clone();
    let mut sigs = std::collections::BTreeMap::new();
    sigs.insert(keep_key, keep_sig);
    split.inputs[0].partial_sigs = sigs;
    split
}

/// The witness script's second pubkey push, parsed through the
/// anvil-keys seam.
fn script_second_key(full: &psbt::Psbt) -> bitcoin::key::PublicKey {
    let script = full.inputs[0].witness_script.as_ref().unwrap();
    let mut keys = anvil_script::disassemble(script)
        .into_iter()
        .filter_map(|item| match item.payload {
            anvil_script::ItemPayload::Push { opcode: _, data } => {
                anvil_keys::pubkey::from_bytes(data).ok()
            }
            anvil_script::ItemPayload::Opcode(_)
            | anvil_script::ItemPayload::Truncated { opcode: _ } => None,
        });
    keys.nth(1).expect("2-of-2 script has two pubkey pushes")
}
