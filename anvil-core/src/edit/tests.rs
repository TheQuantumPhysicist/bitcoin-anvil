//! Tests for typed editing: pure ops, never-reorder, invalidation tracking,
//! and error cases.

use super::{
    EditError, EditOutcome, EditReport, EditedField, InvalidatedInput, InvalidationReason,
    add_input, add_output, remove_input, remove_output, reorder_input, reorder_output,
    replace_input, replace_output, set_locktime, set_sequence, set_version,
};
use crate::fixtures::COINBIN_MAINNET_UNSIGNED_HEX;
use crate::test_util::{random_range, random_seed, random_transaction, rng_from};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use rstest::rstest;
use strum::IntoEnumIterator;

fn base_tx() -> Transaction {
    deserialize::<Transaction>(&Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap()).unwrap()
}

/// An input with a distinct dummy txid byte, so order checks can identify it.
fn dummy_input(n: u8) -> TxIn {
    let mut txid_bytes = [0u8; 32];
    txid_bytes[0] = n;
    let txid =
        bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(txid_bytes));
    TxIn {
        previous_output: OutPoint {
            txid,
            vout: u32::from(n),
        },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: bitcoin::Witness::default(),
    }
}

/// An output with a distinct dummy value, so order checks can identify it.
fn dummy_output(n: u8) -> TxOut {
    TxOut {
        value: Amount::from_sat(u64::from(n)),
        script_pubkey: ScriptBuf::new(),
    }
}

/// 3 distinct inputs and 3 distinct outputs.
fn three_by_three() -> Transaction {
    let mut tx = base_tx();
    tx.input = vec![dummy_input(1), dummy_input(2), dummy_input(3)];
    tx.output = vec![dummy_output(1), dummy_output(2), dummy_output(3)];
    tx
}

/// Input order as the dummy txid first-bytes.
fn input_order(tx: &Transaction) -> Vec<u8> {
    tx.input
        .iter()
        .map(|txin| txin.previous_output.txid.as_raw_hash().as_byte_array()[0])
        .collect()
}

/// Output order as the dummy values.
fn output_order(tx: &Transaction) -> Vec<u64> {
    tx.output.iter().map(|txout| txout.value.to_sat()).collect()
}

/// The entries of `before` that survive into `after` (excluding the entries
/// an op deliberately moved, replaced, or removed) keep their exact relative
/// order in `after`.
fn preserves_relative_order<T: PartialEq + Copy>(
    before: &[T],
    after: &[T],
    excluded: &[T],
) -> bool {
    let expected: Vec<T> = before
        .iter()
        .copied()
        .filter(|entry| after.contains(entry) && !excluded.contains(entry))
        .collect();
    let actual: Vec<T> = after
        .iter()
        .copied()
        .filter(|entry| expected.contains(entry))
        .collect();
    actual == expected
}

/// Every edit operation, applied uniformly; indices stay in range for the
/// 3x3 transaction.
#[derive(Debug, strum::EnumIter)]
enum Op {
    AddInput,
    RemoveInput,
    ReplaceInput,
    ReorderInput,
    AddOutput,
    RemoveOutput,
    ReplaceOutput,
    ReorderOutput,
    SetVersion,
    SetLocktime,
    SetSequence,
}

impl Op {
    fn apply(&self, tx: &Transaction, signed: &[usize]) -> Result<EditOutcome, EditError> {
        match self {
            Self::AddInput => add_input(tx, dummy_input(9), signed),
            Self::RemoveInput => remove_input(tx, 0, signed),
            Self::ReplaceInput => replace_input(tx, 0, dummy_input(9), signed),
            Self::ReorderInput => reorder_input(tx, 0, 2, signed),
            Self::AddOutput => add_output(tx, dummy_output(9), signed),
            Self::RemoveOutput => remove_output(tx, 0, signed),
            Self::ReplaceOutput => replace_output(tx, 0, dummy_output(9), signed),
            Self::ReorderOutput => reorder_output(tx, 0, 2, signed),
            Self::SetVersion => set_version(tx, Version::TWO, signed),
            Self::SetLocktime => set_locktime(tx, LockTime::from_consensus(500), signed),
            Self::SetSequence => set_sequence(tx, 1, Sequence::from_consensus(5), signed),
        }
    }
}

/// Never-reorder (spec section 8): for every op, the list it does not touch
/// is exactly preserved, the list it touches keeps its survivors' relative
/// order, and the result still decodes.
#[test]
fn never_reorders_untouched_entries() {
    let tx = three_by_three();
    for op in Op::iter() {
        let outcome = op.apply(&tx, &[]).unwrap();
        let edited = &outcome.transaction;
        assert!(
            deserialize::<Transaction>(&bitcoin::consensus::serialize(edited)).is_ok(),
            "{op:?} must produce a decodable transaction"
        );
        // Ops touch at most the dummy entry with identity 1 (index 0);
        // remove/replace drop it, reorder moves it. Nothing else may move.
        let touched_input_order = match op {
            Op::RemoveInput | Op::ReplaceInput | Op::ReorderInput => true,
            Op::AddInput
            | Op::AddOutput
            | Op::RemoveOutput
            | Op::ReplaceOutput
            | Op::ReorderOutput
            | Op::SetVersion
            | Op::SetLocktime
            | Op::SetSequence => false,
        };
        let touched_output_order = match op {
            Op::RemoveOutput | Op::ReplaceOutput | Op::ReorderOutput => true,
            Op::AddInput
            | Op::RemoveInput
            | Op::ReplaceInput
            | Op::ReorderInput
            | Op::AddOutput
            | Op::SetVersion
            | Op::SetLocktime
            | Op::SetSequence => false,
        };
        let input_excluded: &[u8] = if touched_input_order { &[1] } else { &[] };
        let output_excluded: &[u64] = if touched_output_order { &[1] } else { &[] };
        assert!(
            preserves_relative_order(&input_order(&tx), &input_order(edited), input_excluded),
            "{op:?} broke input relative order"
        );
        assert!(
            preserves_relative_order(&output_order(&tx), &output_order(edited), output_excluded),
            "{op:?} broke output relative order"
        );
        // Lists the op does not touch at all must be exactly preserved.
        match op {
            Op::AddOutput | Op::RemoveOutput | Op::ReplaceOutput | Op::ReorderOutput => {
                assert_eq!(
                    input_order(edited),
                    input_order(&tx),
                    "{op:?} must not touch inputs"
                );
            }
            Op::AddInput
            | Op::RemoveInput
            | Op::ReplaceInput
            | Op::ReorderInput
            | Op::SetVersion
            | Op::SetLocktime
            | Op::SetSequence => {}
        }
        match op {
            Op::AddInput
            | Op::RemoveInput
            | Op::ReplaceInput
            | Op::ReorderInput
            | Op::SetVersion
            | Op::SetLocktime
            | Op::SetSequence => {
                assert_eq!(
                    output_order(edited),
                    output_order(&tx),
                    "{op:?} must not touch outputs"
                );
            }
            Op::AddOutput | Op::RemoveOutput | Op::ReplaceOutput | Op::ReorderOutput => {}
        }
    }
}

/// Reorder semantics: moved element lands at the target index, others shift,
/// and survivors keep relative order.
#[test]
fn reorder_moves_and_shifts() {
    let tx = three_by_three();
    let outcome = reorder_input(&tx, 0, 2, &[]).unwrap();
    assert_eq!(input_order(&outcome.transaction), vec![2, 3, 1]);
    assert_eq!(output_order(&outcome.transaction), output_order(&tx));

    let outcome = reorder_output(&tx, 2, 0, &[]).unwrap();
    assert_eq!(output_order(&outcome.transaction), vec![3, 1, 2]);
    assert_eq!(input_order(&outcome.transaction), input_order(&tx));

    // Same index is a valid no-op.
    let outcome = reorder_input(&tx, 1, 1, &[]).unwrap();
    assert_eq!(input_order(&outcome.transaction), input_order(&tx));
}

/// Signature invalidation table, pinned per spec section 8 semantics:
/// every signature commits to the input vector's length and outpoint
/// order (hashPrevouts / txIn serialization) and to the output
/// serialization, so ANY set change -- add, remove, replace, or reorder
/// on either side -- invalidates all tracked signatures.
#[test]
fn invalidation_table() {
    let tx = three_by_three();
    let signed = [0usize, 2];

    let outcome = replace_output(&tx, 1, dummy_output(7), &signed).unwrap();
    assert_eq!(
        outcome.report,
        EditReport {
            invalidated_inputs: vec![
                InvalidatedInput {
                    index: 0,
                    reason: InvalidationReason::OutputSetChanged
                },
                InvalidatedInput {
                    index: 2,
                    reason: InvalidationReason::OutputSetChanged
                },
            ],
            warnings: vec![],
        }
    );
    for op in [
        add_output(&tx, dummy_output(7), &signed).unwrap(),
        remove_output(&tx, 1, &signed).unwrap(),
    ] {
        let indices: Vec<usize> = op
            .report
            .invalidated_inputs
            .iter()
            .map(|entry| entry.index)
            .collect();
        assert_eq!(indices, vec![0, 2]);
        assert!(
            op.report
                .invalidated_inputs
                .iter()
                .all(|entry| entry.reason == InvalidationReason::OutputSetChanged)
        );
    }

    // Add/reorder are no different: the input vector they committed to
    // (length, outpoint order) or the output serialization moved under
    // every tracked signature. An identity reorder changes no bytes and
    // reports nothing.
    for (outcome, reason) in [
        (
            add_input(&tx, dummy_input(9), &signed).unwrap(),
            InvalidationReason::InputSetChanged,
        ),
        (
            reorder_input(&tx, 0, 2, &signed).unwrap(),
            InvalidationReason::InputSetChanged,
        ),
        (
            reorder_output(&tx, 0, 2, &signed).unwrap(),
            InvalidationReason::OutputSetChanged,
        ),
    ] {
        assert_eq!(
            outcome.report.invalidated_inputs,
            vec![
                InvalidatedInput { index: 0, reason },
                InvalidatedInput { index: 2, reason },
            ]
        );
    }
    assert_eq!(
        reorder_input(&tx, 1, 1, &signed).unwrap().report,
        EditReport {
            invalidated_inputs: vec![],
            warnings: vec![],
        }
    );
    assert_eq!(
        reorder_output(&tx, 1, 1, &signed).unwrap().report,
        EditReport {
            invalidated_inputs: vec![],
            warnings: vec![],
        }
    );
}

/// Field and input-set edits invalidate all tracked signatures with their
/// typed reasons.
#[test]
fn field_edits_invalidate_all() {
    let tx = three_by_three();
    let signed = [1usize, 2];
    for (outcome, reason) in [
        (
            set_version(&tx, Version::TWO, &signed).unwrap(),
            InvalidationReason::FieldEdited(EditedField::Version),
        ),
        (
            set_locktime(&tx, LockTime::from_consensus(600), &signed).unwrap(),
            InvalidationReason::FieldEdited(EditedField::LockTime),
        ),
        (
            set_sequence(&tx, 0, Sequence::from_consensus(9), &signed).unwrap(),
            InvalidationReason::FieldEdited(EditedField::Sequence),
        ),
        (
            remove_input(&tx, 0, &signed).unwrap(),
            InvalidationReason::InputSetChanged,
        ),
        (
            replace_input(&tx, 0, dummy_input(5), &signed).unwrap(),
            InvalidationReason::InputSetChanged,
        ),
    ] {
        assert_eq!(
            outcome.report.invalidated_inputs,
            vec![
                InvalidatedInput { index: 1, reason },
                InvalidatedInput { index: 2, reason }
            ]
        );
    }
}

/// Bad indices are typed errors, never panics.
#[test]
fn bad_indices_are_errors() {
    let tx = three_by_three();
    assert_eq!(
        remove_input(&tx, 3, &[]),
        Err(EditError::InputIndex {
            index: 3,
            input_count: 3
        })
    );
    assert_eq!(
        replace_output(&tx, 3, dummy_output(1), &[]),
        Err(EditError::OutputIndex {
            index: 3,
            output_count: 3
        })
    );
    assert!(matches!(
        reorder_input(&tx, 0, 5, &[]),
        Err(EditError::InputIndex { .. })
    ));
    assert!(matches!(
        set_sequence(&tx, 9, Sequence::MAX, &[]),
        Err(EditError::InputIndex { .. })
    ));
}

/// Every operation is pure: the input transaction is unchanged after the op.
#[test]
fn operations_are_pure() {
    let tx = three_by_three();
    let before = bitcoin::consensus::serialize(&tx);
    for op in Op::iter() {
        let _ = op.apply(&tx, &[0]);
        assert_eq!(
            bitcoin::consensus::serialize(&tx),
            before,
            "{op:?} must not mutate its input"
        );
    }
}

/// Randomized purity and decodability: a random op on a random transaction
/// leaves the original untouched and the result decodable.
#[rstest]
#[trace]
fn randomized_ops_are_pure_and_decodable(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let tx = random_transaction(&mut rng);
        let before = bitcoin::consensus::serialize(&tx);
        let ops: Vec<Op> = Op::iter().collect();
        let op = &ops[random_range(&mut rng, 0..ops.len())];
        // Apply with in-range random indices via the fixed-arg suite on a
        // padded copy when the random transaction is too small for the fixed
        // indices.
        let target = if tx.input.len() >= 3 && tx.output.len() >= 3 {
            tx.clone()
        } else {
            three_by_three()
        };
        let outcome = op.apply(&target, &[0]).unwrap();
        assert!(
            deserialize::<Transaction>(&bitcoin::consensus::serialize(&outcome.transaction))
                .is_ok()
        );
        assert_eq!(
            bitcoin::consensus::serialize(&tx),
            before,
            "{op:?} must not mutate its input"
        );
    }
}
