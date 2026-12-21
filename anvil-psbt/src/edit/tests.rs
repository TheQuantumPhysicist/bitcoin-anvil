//! Tests for edit operations: routing through the `anvil-core` seam,
//! invalidation reports, OP_RETURN acceptance, shape validation, purity,
//! and randomized preservation of unknown fields.

use crate::EditWarning;
use crate::edit::{
    EditError, InvalidatedSignature, SignatureMetadata, add_input, add_op_return,
    add_op_return_with_value, add_output, remove_input, remove_output, set_locktime,
    set_redeem_script, set_script_pubkey, set_sequence, set_value, set_witness_script,
};
use crate::parse::parse_hex;
use crate::roundtrip::to_hex;
use crate::test_util::{
    random_bytes, random_partial_sig, random_psbt, random_range, random_seed, rng_from,
};
use anvil_core::{EditedField, InvalidationReason};
use bitcoin::absolute::LockTime;
use bitcoin::psbt;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut};
use rstest::rstest;
use std::str::FromStr;

/// The unsigned UTXO-stage BIP 174 vector, with one partial signature
/// injected so invalidation reports have metadata to name.
fn unsigned_psbt_with_sig() -> psbt::Psbt {
    let mut psbt =
        crate::parse::parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let (key, sig) = random_partial_sig(&mut rng_from(42));
    psbt.inputs[0].partial_sigs.insert(key, sig);
    psbt
}

/// Every edit operation is pure: the input PSBT's serialization is
/// byte-identical after the call.
#[rstest]
fn edits_are_pure(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let original = random_psbt(&mut rng);
    let fingerprint = to_hex(&original);
    let txin = TxIn::default();
    let _ = add_input(&original, txin, psbt::Input::default()).unwrap();
    let _ = add_output(
        &original,
        TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new(),
        },
        psbt::Output::default(),
    )
    .unwrap();
    let _ = set_value(&original, 0, Amount::from_sat(5)).unwrap();
    let _ = set_script_pubkey(&original, 0, ScriptBuf::new()).unwrap();
    let _ = set_sequence(&original, 0, Sequence::ENABLE_RBF_NO_LOCKTIME).unwrap();
    let _ = set_locktime(&original, LockTime::from_consensus(7)).unwrap();
    let _ = set_redeem_script(&original, 0, ScriptBuf::new()).unwrap();
    let _ = set_witness_script(&original, 0, ScriptBuf::new()).unwrap();
    let _ = add_op_return(&original, b"data").unwrap();
    assert_eq!(to_hex(&original), fingerprint);
}

/// add_input appends both the transaction input (through the anvil-core
/// seam) and the input map, and reports the input-set invalidation.
#[test]
fn add_input_appends_and_reports() {
    let original = unsigned_psbt_with_sig();
    let outcome = add_input(&original, TxIn::default(), psbt::Input::default()).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.input.len(), 2);
    assert_eq!(outcome.psbt.inputs.len(), 2);
    assert_eq!(
        outcome.report.invalidated,
        vec![InvalidatedSignature {
            index: 0,
            metadata: SignatureMetadata::PartialSigs,
            reason: InvalidationReason::InputSetChanged,
        }]
    );
}

/// add_output appends both maps and reports the output-set invalidation.
#[test]
fn add_output_appends_and_reports() {
    let original = unsigned_psbt_with_sig();
    let outcome = add_output(
        &original,
        TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new(),
        },
        psbt::Output::default(),
    )
    .unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.output.len(), 3);
    assert_eq!(outcome.psbt.outputs.len(), 3);
    assert_eq!(
        outcome.report.invalidated,
        vec![InvalidatedSignature {
            index: 0,
            metadata: SignatureMetadata::PartialSigs,
            reason: InvalidationReason::OutputSetChanged,
        }]
    );
}

/// set_value and set_script_pubkey change exactly that output and report
/// the output-set invalidation.
#[test]
fn output_edits_report_output_set_invalidation() {
    let original = unsigned_psbt_with_sig();
    let outcome = set_value(&original, 1, Amount::from_sat(777)).unwrap();
    assert_eq!(
        outcome.psbt.unsigned_tx.output[1].value,
        Amount::from_sat(777)
    );
    assert_eq!(
        outcome.report.invalidated[0].reason,
        InvalidationReason::OutputSetChanged
    );

    let script = ScriptBuf::from_hex("6a01ff").unwrap();
    let outcome = set_script_pubkey(&original, 1, script.clone()).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.output[1].script_pubkey, script);
    assert_eq!(
        outcome.report.invalidated[0].reason,
        InvalidationReason::OutputSetChanged
    );
}

/// set_sequence and set_locktime route through the anvil-core ops and
/// report field-edited invalidation.
#[test]
fn tx_field_edits_route_through_core() {
    let original = unsigned_psbt_with_sig();
    let outcome = set_sequence(&original, 0, Sequence::ENABLE_LOCKTIME_NO_RBF).unwrap();
    assert_eq!(
        outcome.psbt.unsigned_tx.input[0].sequence,
        Sequence::ENABLE_LOCKTIME_NO_RBF
    );
    assert_eq!(
        outcome.report.invalidated[0].reason,
        InvalidationReason::FieldEdited(EditedField::Sequence)
    );

    let locktime = LockTime::from_consensus(1234);
    let outcome = set_locktime(&original, locktime).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.lock_time, locktime);
    assert_eq!(
        outcome.report.invalidated[0].reason,
        InvalidationReason::FieldEdited(EditedField::LockTime)
    );
}

/// Script-map edits touch only their own input: input 0 edited, input 1
/// added untouched, and only input 0 reported.
#[test]
fn script_edits_touch_only_own_input() {
    let original = unsigned_psbt_with_sig();
    // Second input with its own partial signature, added through the op
    // under test (tx input and map appended together).
    let (key2, sig2) = random_partial_sig(&mut rng_from(7));
    let txin = TxIn {
        previous_output: OutPoint::new(
            bitcoin::Txid::from_str(
                "0102030405060708090a0b0c0d0e0f0102030405060708090a0b0c0d0e0f0102",
            )
            .unwrap(),
            0,
        ),
        ..TxIn::default()
    };
    let outcome = add_input(
        &original,
        txin,
        psbt::Input {
            partial_sigs: [(key2, sig2)].into_iter().collect(),
            ..psbt::Input::default()
        },
    )
    .unwrap();

    let redeem = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
    let outcome = set_redeem_script(&outcome.psbt, 0, redeem).unwrap();
    // Only input 0's metadata invalidated; the reason is the script field.
    assert_eq!(outcome.report.invalidated.len(), 1);
    assert_eq!(outcome.report.invalidated[0].index, 0);
    assert_eq!(
        outcome.report.invalidated[0].reason,
        InvalidationReason::FieldEdited(EditedField::RedeemScript)
    );
    // The other inputs' maps are untouched (original input 0 is still at
    // index 0, the added input at index 1).
    assert_eq!(outcome.psbt.inputs[1].partial_sigs.len(), 1);

    let witness = ScriptBuf::from_hex("522102020202020202020202020202020202020202020202020202020202020202020221030303030303030303030303030303030303030303030303030303030303030352ae").unwrap();
    let outcome = set_witness_script(&outcome.psbt, 0, witness).unwrap();
    assert_eq!(outcome.report.invalidated.len(), 1);
    assert_eq!(
        outcome.report.invalidated[0].reason,
        InvalidationReason::FieldEdited(EditedField::WitnessScript)
    );
}

/// OP_RETURN: 81 data bytes make an 84-byte script with minimal push
/// (OP_PUSHDATA1) and zero value. Above the 80-byte standardness limit
/// the payload is accepted but reported as a standardness warning
/// (spec sections 9 and 24).
#[test]
fn op_return_eighty_one_bytes() {
    let original = unsigned_psbt_with_sig();
    let data = vec![0xa5u8; 81];
    let outcome = add_op_return(&original, &data).unwrap();
    let output = &outcome.psbt.unsigned_tx.output[2];
    let script = output.script_pubkey.as_bytes();
    assert_eq!(script.len(), 84);
    assert_eq!(script[0], 0x6a); // OP_RETURN
    assert_eq!(script[1], 0x4c); // OP_PUSHDATA1
    assert_eq!(script[2], 0x51); // 81 = 0x51
    assert_eq!(&script[3..], &data[..]);
    assert_eq!(output.value, Amount::ZERO);
    assert_eq!(
        outcome.report.warnings,
        vec![EditWarning::NonstandardOpReturnPayload]
    );
    // The map side stays aligned.
    assert_eq!(outcome.psbt.outputs.len(), 3);
    assert_eq!(outcome.psbt.outputs[2], psbt::Output::default());
}

/// OP_RETURN at exactly the 80-byte standardness limit carries no
/// warning.
#[test]
fn op_return_standard_payload_no_warning() {
    let original = unsigned_psbt_with_sig();
    let outcome = add_op_return(&original, &[0xa5; 80]).unwrap();
    assert!(outcome.report.warnings.is_empty());
}

/// OP_RETURN data up to 75 bytes rides a direct push (77-byte script for
/// 75 bytes).
#[test]
fn op_return_direct_push_form() {
    let original = unsigned_psbt_with_sig();
    let outcome = add_op_return(&original, &[0xa5; 75]).unwrap();
    let script = outcome.psbt.unsigned_tx.output[2].script_pubkey.as_bytes();
    assert_eq!(script.len(), 77);
    assert_eq!(script[0], 0x6a);
    assert_eq!(script[1], 75);
}

/// OP_RETURN exactly at the PUSHDATA1 boundary (76 bytes) and one above
/// the cap.
#[test]
fn op_return_pushdata1_boundary_and_cap() {
    let original = unsigned_psbt_with_sig();
    let outcome = add_op_return(&original, &[0xa5; 76]).unwrap();
    let script = outcome.psbt.unsigned_tx.output[2].script_pubkey.as_bytes();
    assert_eq!(script[1], 0x4c);
    assert_eq!(script[2], 76);

    let error = add_op_return(&original, &[0xa5; 256]).unwrap_err();
    assert_eq!(error, EditError::OpReturnDataTooLong { len: 256, max: 255 });
}

/// A nonzero OP_RETURN value is allowed but warned as unrecoverable.
#[test]
fn op_return_nonzero_value_warns() {
    let original = unsigned_psbt_with_sig();
    let outcome = add_op_return_with_value(&original, b"x", Amount::from_sat(1_000)).unwrap();
    assert_eq!(
        outcome.psbt.unsigned_tx.output[2].value,
        Amount::from_sat(1_000)
    );
    assert_eq!(
        outcome.report.warnings,
        vec![EditWarning::NonzeroOpReturnValue]
    );
}

/// Both OP_RETURN conditions together report both warnings: a nonzero
/// value on an over-standard (81-byte) payload.
#[test]
fn op_return_warnings_accumulate() {
    let original = unsigned_psbt_with_sig();
    let outcome =
        add_op_return_with_value(&original, &[0xa5; 81], Amount::from_sat(1_000)).unwrap();
    assert_eq!(
        outcome.report.warnings,
        vec![
            EditWarning::NonzeroOpReturnValue,
            EditWarning::NonstandardOpReturnPayload
        ]
    );
}

/// Finalized PSBTs are refused as editing targets; misaligned maps too.
#[test]
fn shape_validation() {
    let finalized = parse_hex(crate::fixtures::BIP174_INPUT2_NESTED_HEX).unwrap();
    let error = set_value(&finalized, 0, Amount::from_sat(1)).unwrap_err();
    assert_eq!(error, EditError::FinalizedPsbt);

    let mut misaligned = unsigned_psbt_with_sig();
    misaligned.inputs.push(psbt::Input::default());
    assert_eq!(
        set_value(&misaligned, 0, Amount::from_sat(1)).unwrap_err(),
        EditError::MisalignedMaps
    );
}

/// Out-of-range indices are typed errors, never panics.
#[test]
fn index_errors() {
    let original = unsigned_psbt_with_sig();
    assert_eq!(
        set_value(&original, 9, Amount::from_sat(1)).unwrap_err(),
        EditError::OutputIndex {
            index: 9,
            output_count: 2,
        }
    );
    assert_eq!(
        set_sequence(&original, 9, Sequence::ENABLE_RBF_NO_LOCKTIME).unwrap_err(),
        EditError::InputIndex {
            index: 9,
            input_count: 1,
        }
    );
    assert_eq!(
        set_redeem_script(&original, 9, ScriptBuf::new()).unwrap_err(),
        EditError::InputIndex {
            index: 9,
            input_count: 1,
        }
    );
}

/// Every edit on a random PSBT keeps the shape legal and the maps
/// aligned, and preservation of untouched scopes holds (pinned in the
/// metadata module too).
#[rstest]
fn randomized_edits_stay_aligned(random_seed: u64) {
    use crate::metadata::{preserved_on_untouched, snapshot};

    let mut rng = rng_from(random_seed);
    let original = random_psbt(&mut rng);
    let data = random_bytes(&mut rng, 81);

    let outcome = add_op_return(&original, &data).unwrap();
    assert_eq!(
        outcome.psbt.unsigned_tx.input.len(),
        outcome.psbt.inputs.len()
    );
    assert_eq!(
        outcome.psbt.unsigned_tx.output.len(),
        outcome.psbt.outputs.len()
    );
    // Unknown/proprietary fields: all input scopes and the untouched
    // outputs survive.
    let before = snapshot(&original);
    let after = snapshot(&outcome.psbt);
    let untouched_outputs: Vec<usize> = (0..original.outputs.len()).collect();
    assert!(preserved_on_untouched(
        &before,
        &after,
        &[0],
        &untouched_outputs
    ));

    let outcome = set_locktime(&outcome.psbt, LockTime::from_consensus(500)).unwrap();
    let after = snapshot(&outcome.psbt);
    let all_inputs: Vec<usize> = (0..original.inputs.len()).collect();
    let all_outputs: Vec<usize> = (0..original.outputs.len() + 1).collect();
    assert!(preserved_on_untouched(
        &before,
        &after,
        &all_inputs,
        &all_outputs
    ));
}

/// Height-based locktimes and consensus-based locktimes both route.
#[test]
fn locktime_forms() {
    let original = unsigned_psbt_with_sig();
    let height = bitcoin::absolute::Height::from_consensus(750_000).unwrap();
    let outcome = set_locktime(&original, LockTime::from(height)).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.lock_time, LockTime::from(height));
}

/// remove_output on a BIP 174 vector: the transaction output and the
/// output map go together, the surviving output map keeps its UTXO-side
/// data, and the untouched input map (the fee seam's amounts) survives.
#[test]
fn remove_output_from_the_bip174_vector() {
    let original =
        crate::parse::parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let outcome = remove_output(&original, 0).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.output.len(), 1);
    assert_eq!(outcome.psbt.outputs.len(), 1);
    // The survivor is the vector's second output (the P2SH one).
    assert_eq!(
        outcome.psbt.unsigned_tx.output[0].script_pubkey,
        original.unsigned_tx.output[1].script_pubkey
    );
    // The input map is untouched.
    assert!(outcome.psbt.inputs[0].non_witness_utxo.is_some());
    // The vector input carries no signature metadata: nothing invalidated.
    assert!(outcome.report.invalidated.is_empty());
}

/// remove_input on a BIP 174 vector whose input carries signature
/// metadata: the removed input's OWN metadata is named in the report
/// (spec section 8: clearly indicate which signatures are affected).
#[test]
fn remove_input_reports_the_destroyed_metadata() {
    let original = unsigned_psbt_with_sig();
    let outcome = remove_input(&original, 0).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.input.len(), 0);
    assert_eq!(outcome.psbt.inputs.len(), 0);
    assert_eq!(
        outcome.report.invalidated,
        vec![InvalidatedSignature {
            index: 0,
            metadata: SignatureMetadata::PartialSigs,
            reason: InvalidationReason::InputSetChanged,
        }]
    );
}

/// remove_output invalidates every input's signature metadata (signatures
/// commit to the output set).
#[test]
fn remove_output_reports_output_set_invalidation() {
    let original = unsigned_psbt_with_sig();
    let outcome = remove_output(&original, 1).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.output.len(), 1);
    assert_eq!(
        outcome.report.invalidated,
        vec![InvalidatedSignature {
            index: 0,
            metadata: SignatureMetadata::PartialSigs,
            reason: InvalidationReason::OutputSetChanged,
        }]
    );
}

/// remove_input preserves the surviving inputs' maps: two inputs, the
/// first carrying a UTXO, remove the second, the first's map rides along.
#[test]
fn remove_input_keeps_survivor_maps() {
    let original = unsigned_psbt_with_sig();
    let txin = TxIn {
        previous_output: OutPoint::new(
            bitcoin::Txid::from_str(
                "0102030405060708090a0b0c0d0e0f0102030405060708090a0b0c0d0e0f0102",
            )
            .unwrap(),
            0,
        ),
        ..TxIn::default()
    };
    let grown = add_input(&original, txin, psbt::Input::default()).unwrap();
    let outcome = remove_input(&grown.psbt, 1).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.input.len(), 1);
    assert_eq!(outcome.psbt.inputs.len(), 1);
    assert!(outcome.psbt.inputs[0].non_witness_utxo.is_some());
}

/// Remove bounds are typed errors, never panics.
#[test]
fn remove_index_errors() {
    let original = unsigned_psbt_with_sig();
    assert_eq!(
        remove_input(&original, 1).unwrap_err(),
        EditError::InputIndex {
            index: 1,
            input_count: 1,
        }
    );
    assert_eq!(
        remove_output(&original, 2).unwrap_err(),
        EditError::OutputIndex {
            index: 2,
            output_count: 2,
        }
    );
}

/// remove_input and remove_output are pure: the input PSBT's serialization
/// is byte-identical after the call.
#[test]
fn remove_ops_are_pure() {
    let original =
        crate::parse::parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let fingerprint = to_hex(&original);
    let _ = remove_output(&original, 0).unwrap();
    let _ = remove_input(&original, 0).unwrap();
    assert_eq!(to_hex(&original), fingerprint);
}

/// Randomized removals keep the maps aligned and never reorder the
/// survivors (the removed index's neighbors shift by exactly one).
#[rstest]
#[trace]
fn randomized_removals_stay_aligned(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let original = random_psbt(&mut rng);
    let output_count = original.unsigned_tx.output.len();
    let input_count = original.unsigned_tx.input.len();

    let outcome = remove_output(&original, 0).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.output.len(), output_count - 1);
    assert_eq!(outcome.psbt.outputs.len(), output_count - 1);
    assert_eq!(
        outcome.psbt.unsigned_tx.output[..],
        original.unsigned_tx.output[1..]
    );

    let outcome = remove_input(&outcome.psbt, 0).unwrap();
    assert_eq!(outcome.psbt.unsigned_tx.input.len(), input_count - 1);
    assert_eq!(outcome.psbt.inputs.len(), input_count - 1);
    assert_eq!(
        outcome.psbt.unsigned_tx.input[..],
        original.unsigned_tx.input[1..]
    );
}

/// The engine's consensus money cap. Provenance:
/// `bitcoin::Amount::MAX_MONEY` (bitcoin-units amount module, 21 million
/// BTC in satoshis); every MAX_MONEY boundary below keys on this constant,
/// never a literal.
fn max_money_sats() -> u64 {
    Amount::MAX_MONEY.to_sat()
}

/// The value sum of every output except index 0.
fn untouched_output_sats(psbt: &psbt::Psbt) -> u64 {
    psbt.unsigned_tx
        .output
        .iter()
        .skip(1)
        .map(|output| output.value.to_sat())
        .sum()
}

/// Per-output money cap through both amount-taking paths: a value one sat
/// above the engine's consensus money cap is refused with the typed error
/// that names the value and the cap. The refusal comes from the core
/// replace/add seam both ops route through.
#[test]
fn value_above_max_money_refused() {
    let original = unsigned_psbt_with_sig();
    let above = max_money_sats() + 1;
    let expected = EditError::ValueAboveMaxMoney {
        sats: above,
        max_sats: max_money_sats(),
    };
    assert_eq!(
        set_value(&original, 0, Amount::from_sat(above)),
        Err(expected)
    );
    assert_eq!(
        add_output(
            &original,
            TxOut {
                value: Amount::from_sat(above),
                script_pubkey: ScriptBuf::new(),
            },
            psbt::Output::default(),
        ),
        Err(expected)
    );
}

/// Boundary pin: with the existing outputs zeroed, an output of exactly
/// the engine's consensus money cap (`bitcoin::Amount::MAX_MONEY`) is
/// accepted per output and for the transaction sum.
#[test]
fn value_exactly_max_money_accepted() {
    let original = unsigned_psbt_with_sig();
    let zeroed = set_value(&original, 0, Amount::ZERO).unwrap();
    let zeroed = set_value(&zeroed.psbt, 1, Amount::ZERO).unwrap();
    let cap = max_money_sats();
    let outcome = add_output(
        &zeroed.psbt,
        TxOut {
            value: Amount::from_sat(cap),
            script_pubkey: ScriptBuf::new(),
        },
        psbt::Output::default(),
    )
    .unwrap();
    let appended = outcome.psbt.unsigned_tx.output.last().unwrap();
    assert_eq!(appended.value.to_sat(), cap);
    let total: u128 = outcome
        .psbt
        .unsigned_tx
        .output
        .iter()
        .map(|output| u128::from(output.value.to_sat()))
        .sum();
    assert_eq!(total, u128::from(cap));
}

/// Sum cap: output values each inside the per-output cap are refused when
/// the edited transaction's output-value sum crosses the consensus money
/// range; the sum of exactly the cap is accepted.
#[test]
fn output_sum_above_max_money_refused() {
    let original = unsigned_psbt_with_sig();
    let cap = max_money_sats();
    let untouched = untouched_output_sats(&original);
    // Fill output 0 so the whole transaction sits exactly at the cap...
    let exact = set_value(&original, 0, Amount::from_sat(cap - untouched)).unwrap();
    // ...one appended sat above the cap is refused with the named sum.
    assert_eq!(
        add_output(
            &exact.psbt,
            TxOut {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
            },
            psbt::Output::default(),
        ),
        Err(EditError::OutputSumAboveMaxMoney {
            total_sats: u128::from(cap) + 1,
            max_sats: u128::from(cap),
        })
    );
}

/// Randomized boundary: a random value for output 0 is accepted exactly
/// at the remaining headroom over the other outputs and refused one sat
/// above, whatever the random split.
#[rstest]
#[trace]
fn randomized_max_money_boundary(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let original = unsigned_psbt_with_sig();
    let cap = max_money_sats();
    let headroom = cap - untouched_output_sats(&original);
    for _ in 0..32 {
        let first = random_range(&mut rng, 0..=headroom);
        let exact = set_value(&original, 0, Amount::from_sat(first)).unwrap();
        assert_eq!(exact.psbt.unsigned_tx.output[0].value.to_sat(), first);
        // One sat above the headroom: the per-output cap refuses when the
        // untouched outputs are zero-valued, the sum cap otherwise.
        let refused = set_value(&original, 0, Amount::from_sat(first + 1));
        assert_eq!(
            refused.is_err(),
            first + 1 + untouched_output_sats(&original) > cap
        );
    }
}
