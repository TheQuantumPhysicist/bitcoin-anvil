//! Pinning tests for unknown and proprietary field preservation: crafted
//! fields survive every edit op byte-for-byte on untouched scopes (spec
//! section 10, "preserve unknown and proprietary fields whenever the
//! specification permits").

use crate::edit::{
    add_input, add_op_return, add_output, set_locktime, set_redeem_script, set_script_pubkey,
    set_sequence, set_value, set_witness_script,
};
use crate::metadata::{preserved_on_untouched, snapshot};
use crate::test_util::crafted_unknown;
use bitcoin::absolute::LockTime;
use bitcoin::psbt;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut};

/// A PSBT with crafted unknown AND proprietary fields on the global map,
/// both inputs, and both outputs.
fn psbt_with_crafted_fields() -> psbt::Psbt {
    let tx = crate::test_util::random_unsigned_tx(&mut crate::test_util::rng_from(1));
    let mut psbt = psbt::Psbt::from_unsigned_tx(tx).unwrap();
    // Global scope.
    let (unknown_key, unknown_value) = crafted_unknown(0xf5, &[1, 2, 3], &[9, 9]);
    psbt.unknown.insert(unknown_key, unknown_value);
    let (prop_key, prop_value) = crafted_proprietary(b"anvil", 1, &[4, 5], &[7, 7, 7]);
    psbt.proprietary.insert(prop_key, prop_value);
    // One input map and one output map.
    let (in_unknown, in_value) = crafted_unknown(0xf6, &[10], &[11]);
    psbt.inputs[0].unknown.insert(in_unknown, in_value);
    let (in_prop, in_prop_value) = crafted_proprietary(b"hw", 2, &[12], &[13]);
    psbt.inputs[0].proprietary.insert(in_prop, in_prop_value);
    let (out_unknown, out_value) = crafted_unknown(0xf7, &[14, 15], &[16]);
    psbt.outputs[0].unknown.insert(out_unknown, out_value);
    let (out_prop, out_prop_value) = crafted_proprietary(b"anvil", 3, &[17], &[18, 19]);
    psbt.outputs[0].proprietary.insert(out_prop, out_prop_value);
    psbt
}

fn crafted_proprietary(
    prefix: &[u8],
    subtype: u8,
    key: &[u8],
    value: &[u8],
) -> (psbt::raw::ProprietaryKey, Vec<u8>) {
    (
        psbt::raw::ProprietaryKey {
            prefix: prefix.to_vec(),
            subtype,
            key: key.to_vec(),
        },
        value.to_vec(),
    )
}

/// Every edit op preserves the crafted fields on untouched scopes.
#[test]
fn every_edit_preserves_crafted_fields() {
    let original = psbt_with_crafted_fields();
    let before = snapshot(&original);
    let all_inputs: Vec<usize> = (0..original.inputs.len()).collect();
    let all_outputs: Vec<usize> = (0..original.outputs.len()).collect();

    // Output-value edit: every input scope and every other output scope
    // must be identical, global identical.
    let outcome = set_value(&original, 0, Amount::from_sat(123)).unwrap();
    assert!(preserved_on_untouched(
        &before,
        &snapshot(&outcome.psbt),
        &all_inputs,
        &all_outputs
    ));

    let outcome = set_script_pubkey(&original, 0, ScriptBuf::new()).unwrap();
    assert!(preserved_on_untouched(
        &before,
        &snapshot(&outcome.psbt),
        &all_inputs,
        &all_outputs
    ));

    let outcome = set_sequence(&original, 0, Sequence::ENABLE_RBF_NO_LOCKTIME).unwrap();
    assert!(preserved_on_untouched(
        &before,
        &snapshot(&outcome.psbt),
        &all_inputs,
        &all_outputs
    ));

    let outcome = set_locktime(&original, LockTime::from_consensus(9)).unwrap();
    assert!(preserved_on_untouched(
        &before,
        &snapshot(&outcome.psbt),
        &all_inputs,
        &all_outputs
    ));

    let outcome = add_input(&original, TxIn::default(), psbt::Input::default()).unwrap();
    let after = snapshot(&outcome.psbt);
    // The appended input map carries no crafted fields; originals intact.
    assert!(preserved_on_untouched(
        &before,
        &after,
        &all_inputs,
        &all_outputs
    ));
    assert!(after.inputs.last().unwrap().is_empty());

    let outcome = add_output(
        &original,
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        },
        psbt::Output::default(),
    )
    .unwrap();
    let after = snapshot(&outcome.psbt);
    assert!(preserved_on_untouched(
        &before,
        &after,
        &all_inputs,
        &all_outputs
    ));
    assert!(after.outputs.last().unwrap().is_empty());

    let outcome = add_op_return(&original, b"anvil").unwrap();
    assert!(preserved_on_untouched(
        &before,
        &snapshot(&outcome.psbt),
        &all_inputs,
        &all_outputs
    ));

    // Script-map edits touch one input only: the other inputs keep their
    // crafted fields, and the EDITED input keeps them too (only the
    // redeem script field changed).
    let outcome = set_redeem_script(&original, 0, ScriptBuf::new()).unwrap();
    let after = snapshot(&outcome.psbt);
    let other_inputs: Vec<usize> = (1..original.inputs.len()).collect();
    assert!(preserved_on_untouched(
        &before,
        &after,
        &other_inputs,
        &all_outputs
    ));
    assert_eq!(after.inputs[0], before.inputs[0]);

    let outcome = set_witness_script(&original, 0, ScriptBuf::new()).unwrap();
    let after = snapshot(&outcome.psbt);
    assert!(preserved_on_untouched(
        &before,
        &after,
        &other_inputs,
        &all_outputs
    ));
    assert_eq!(after.inputs[0], before.inputs[0]);
}

/// The crafted fields round-trip through a full serialize/parse cycle:
/// preservation also survives the wire encoding.
#[test]
fn crafted_fields_survive_wire_round_trip() {
    let original = psbt_with_crafted_fields();
    let before = snapshot(&original);
    let base64 = crate::roundtrip::to_base64(&original);
    let parsed = crate::parse::parse_base64(&base64).unwrap();
    assert_eq!(snapshot(&parsed), before);
}
