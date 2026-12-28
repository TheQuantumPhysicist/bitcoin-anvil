//! Tests for typed editing: pure ops, never-reorder, invalidation tracking,
//! and error cases.

use super::{
    EditError, EditOutcome, EditReport, InvalidatedInput, InvalidationReason, add_input,
    add_op_return_with_value, add_output, remove_input, remove_output, reorder_input,
    reorder_output, replace_input, replace_output, set_locktime, set_sequence, set_version,
};
use crate::fixtures::COINBIN_MAINNET_UNSIGNED_HEX;
use crate::test_util::{random_range, random_seed, random_transaction, rng_from};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::{Decodable, deserialize};
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use rstest::rstest;
use strum::IntoEnumIterator;

/// Decode one of the sighash module's real fixture transactions.
fn fixture_tx(hex: &str) -> Transaction {
    let bytes: Vec<u8> =
        bitcoin::hex::FromHex::from_hex(hex.trim()).expect("a fixture hex decodes");
    Transaction::consensus_decode(&mut bytes.as_slice()).expect("a fixture tx decodes")
}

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

/// The engine's consensus money cap. Provenance: `bitcoin::Amount::MAX_MONEY`
/// (bitcoin-units amount module, 21 million BTC in satoshis); every
/// MAX_MONEY boundary below keys on this constant, never a literal.
fn max_money_sats() -> u64 {
    Amount::MAX_MONEY.to_sat()
}

/// An output carrying exactly `sats` satoshis to the empty script.
fn output_with_sats(sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new(),
    }
}

/// A transaction with two zero-valued outputs, so exact MAX_MONEY boundary
/// sums can be built through add_output.
fn zero_outputs_tx() -> Transaction {
    let mut tx = base_tx();
    tx.output = vec![output_with_sats(0), output_with_sats(0)];
    tx
}

/// The output-value sum of a transaction in satoshis (u128 so the test
/// accumulator cannot overflow either).
fn output_sum_sats(tx: &Transaction) -> u128 {
    tx.output
        .iter()
        .map(|output| u128::from(output.value.to_sat()))
        .sum()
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
    fn apply(&self, tx: &Transaction) -> Result<EditOutcome, EditError> {
        match self {
            Self::AddInput => add_input(tx, dummy_input(9)),
            Self::RemoveInput => remove_input(tx, 0),
            Self::ReplaceInput => replace_input(tx, 0, dummy_input(9)),
            Self::ReorderInput => reorder_input(tx, 0, 2),
            Self::AddOutput => add_output(tx, dummy_output(9)),
            Self::RemoveOutput => remove_output(tx, 0),
            Self::ReplaceOutput => replace_output(tx, 0, dummy_output(9)),
            Self::ReorderOutput => reorder_output(tx, 0, 2),
            Self::SetVersion => set_version(tx, Version::TWO),
            Self::SetLocktime => set_locktime(tx, LockTime::from_consensus(500)),
            Self::SetSequence => set_sequence(tx, 1, Sequence::from_consensus(5)),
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
        let outcome = op.apply(&tx).unwrap();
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
    let outcome = reorder_input(&tx, 0, 2).unwrap();
    assert_eq!(input_order(&outcome.transaction), vec![2, 3, 1]);
    assert_eq!(output_order(&outcome.transaction), output_order(&tx));

    let outcome = reorder_output(&tx, 2, 0).unwrap();
    assert_eq!(output_order(&outcome.transaction), vec![3, 1, 2]);
    assert_eq!(input_order(&outcome.transaction), input_order(&tx));

    // Same index is a valid no-op.
    let outcome = reorder_input(&tx, 1, 1).unwrap();
    assert_eq!(input_order(&outcome.transaction), input_order(&tx));
}

/// The signature invalidation table, pinned against the REAL BIP 143
/// fixture transactions: the six-sighash witness carries all six DER
/// sighash types on one input, so the matrix's cells are exercised with
/// the chain's own signature bytes, not synthetic guesses.
#[test]
fn invalidation_table() {
    use super::sighash::{CommitmentBreak, SighashBase, SignatureVerdict, signature_verdicts};

    let tx = fixture_tx(super::sighash::P2WSH_SIX_SIGHASH_BIP143);
    let kinds = signature_verdicts(&tx, super::sighash::EditKind::VersionEdited)
        .remove(0)
        .signatures
        .into_iter()
        .map(|s| s.kind)
        .collect::<Vec<_>>();
    assert_eq!(kinds.len(), 6, "the fixture carries six signatures");

    // An appended output: the ALL-like signatures break; NONE and
    // SINGLE (with or without ANYONECANPAY) survive, and the survivors
    // name what they commit to.
    let outcome = add_output(&tx, dummy_output(7)).unwrap();
    let verdicts = &outcome.report.signature_verdicts;
    assert_eq!(verdicts.len(), 1, "only input 0 carries signatures");
    assert_eq!(verdicts[0].input_index, 0);
    let by_base = |b: SighashBase| {
        verdicts[0]
            .signatures
            .iter()
            .find(|s| s.kind.base == b)
            .unwrap_or_else(|| panic!("missing kind {b:?}"))
    };
    assert_eq!(
        by_base(SighashBase::All).verdict,
        SignatureVerdict::Invalidated {
            reason: CommitmentBreak::OutputCommitmentChanged
        }
    );
    assert!(matches!(
        by_base(SighashBase::None).verdict,
        SignatureVerdict::Unaffected { .. }
    ));
    assert!(matches!(
        by_base(SighashBase::Single).verdict,
        SignatureVerdict::Unaffected { .. }
    ));
    // The coarse projection: input 0 appears as invalidated.
    assert_eq!(
        outcome.report.invalidated_inputs,
        vec![InvalidatedInput {
            index: 0,
            reason: InvalidationReason::OutputSetChanged
        }]
    );

    // A locktime edit breaks every signature in every era.
    let outcome = set_locktime(&tx, LockTime::from_consensus(600)).unwrap();
    assert!(
        outcome
            .report
            .signature_verdicts
            .iter()
            .flat_map(|i| i.signatures.iter())
            .all(|s| matches!(s.verdict, SignatureVerdict::Invalidated { .. })),
        "locktime is committed by every sighash type and era"
    );

    // The edited input's own sequence breaks all six of its signatures.
    let outcome = set_sequence(&tx, 0, Sequence::from_consensus(9)).unwrap();
    assert!(outcome.report.signature_verdicts.len() == 1);
    assert!(
        outcome
            .report
            .signature_verdicts
            .iter()
            .flat_map(|i| i.signatures.iter())
            .all(|s| matches!(s.verdict, SignatureVerdict::Invalidated { .. })),
        "every sighash type commits to its own sequence"
    );

    // A version edit: the six-sighash fixture signs through a segwit
    // v0 witness, whose preimage commits to nVersion - all six break.
    let outcome = set_version(&tx, Version::ONE).unwrap();
    let sigs = &outcome.report.signature_verdicts[0].signatures;
    assert!(
        sigs.iter()
            .all(|s| matches!(s.verdict, SignatureVerdict::Invalidated { .. })),
        "the fixture's signatures are all segwit v0-era: every one commits to the version"
    );

    // The legacy-era scriptSig signature breaks under a version edit
    // too: the legacy preimage is the modified full serialization, and
    // its first bytes ARE the version (Core interpreter.cpp).
    let legacy_tx = fixture_tx(super::sighash::P2SH_P2WPKH_BIP143);
    let outcome = set_version(&legacy_tx, Version::ONE).unwrap();
    let legacy_report = outcome
        .report
        .signature_verdicts
        .iter()
        .find(|i| i.era == super::sighash::SigEra::Legacy)
        .expect("the P2SH fixture carries a legacy scriptSig signature");
    assert!(matches!(
        legacy_report.signatures[0].verdict,
        SignatureVerdict::Invalidated {
            reason: CommitmentBreak::FieldChanged { field: "version" }
        }
    ));

    // The segwit-era version edit breaks signatures: the P2WPKH
    // fixture's witness signature commits to nVersion (BIP 143).
    let segwit_tx = fixture_tx(super::sighash::P2WPKH_BIP143);
    let outcome = set_version(&segwit_tx, Version::ONE).unwrap();
    assert!(matches!(
        outcome.report.signature_verdicts[0].signatures[0].verdict,
        SignatureVerdict::Invalidated { .. }
    ));

    // An unsigned synthetic transaction: the report speaks about no
    // signatures, because the serialization carries none.
    let unsigned = three_by_three();
    let outcome = add_output(&unsigned, dummy_output(7)).unwrap();
    assert!(
        outcome.report.signature_verdicts.is_empty(),
        "an unsigned transaction carries no signatures to report"
    );
    assert!(outcome.report.invalidated_inputs.is_empty());
}

/// Field edits over the two-input BIP 143 P2SH-P2WPKH fixture: both
/// inputs' signatures are detected (one legacy scriptSig, one witness)
/// and both break under an input-set change. A same-index reorder
/// changes no committed byte and reports nothing.
#[test]
fn field_edits_invalidate_detected_signatures() {
    let tx = fixture_tx(super::sighash::P2SH_P2WPKH_BIP143);
    assert_eq!(
        tx.input.len(),
        2,
        "the fixture pins a two-input transaction"
    );

    let outcome = remove_input(&tx, 0).unwrap();
    let indices: Vec<usize> = outcome
        .report
        .signature_verdicts
        .iter()
        .map(|entry| entry.input_index)
        .collect();
    assert_eq!(indices, vec![0, 1]);
    assert!(
        outcome
            .report
            .invalidated_inputs
            .iter()
            .all(|entry| entry.reason == InvalidationReason::InputSetChanged)
    );

    let outcome = replace_input(&tx, 1, dummy_input(5)).unwrap();
    assert_eq!(
        outcome.report.invalidated_inputs,
        vec![
            InvalidatedInput {
                index: 0,
                reason: InvalidationReason::InputSetChanged
            },
            InvalidatedInput {
                index: 1,
                reason: InvalidationReason::InputSetChanged
            }
        ]
    );

    let outcome = reorder_input(&tx, 1, 1).unwrap();
    assert_eq!(
        outcome.report,
        EditReport {
            invalidated_inputs: vec![],
            signature_verdicts: vec![],
            warnings: vec![],
        }
    );
}

/// Bad indices are typed errors, never panics.
#[test]
fn bad_indices_are_errors() {
    let tx = three_by_three();
    assert_eq!(
        remove_input(&tx, 3),
        Err(EditError::InputIndex {
            index: 3,
            input_count: 3
        })
    );
    assert_eq!(
        replace_output(&tx, 3, dummy_output(1)),
        Err(EditError::OutputIndex {
            index: 3,
            output_count: 3
        })
    );
    assert!(matches!(
        reorder_input(&tx, 0, 5),
        Err(EditError::InputIndex { .. })
    ));
    assert!(matches!(
        set_sequence(&tx, 9, Sequence::MAX),
        Err(EditError::InputIndex { .. })
    ));
}

/// Every operation is pure: the input transaction is unchanged after the op.
#[test]
fn operations_are_pure() {
    let tx = three_by_three();
    let before = bitcoin::consensus::serialize(&tx);
    for op in Op::iter() {
        let _ = op.apply(&tx);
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
        // indices. A random transaction's outputs may also sum over the
        // consensus MAX_MONEY cap: the money-cap refusal is the engine's
        // honest verdict there (the cap tests pin its shape), not a broken
        // op -- purity still holds on the refusal path and is asserted. Any
        // other refusal fails the test loudly.
        let target = if tx.input.len() >= 3 && tx.output.len() >= 3 {
            tx.clone()
        } else {
            three_by_three()
        };
        let outcome = match op.apply(&target) {
            Err(EditError::OutputSumAboveMaxMoney {
                total_sats: _,
                max_sats: _,
            }) => {
                assert_eq!(
                    bitcoin::consensus::serialize(&tx),
                    before,
                    "{op:?} must not mutate its input"
                );
                continue;
            }
            Err(error) => panic!("the random op refused: {error:?}"),
            Ok(outcome) => outcome,
        };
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

/// Per-output money cap: a value one sat above the engine's consensus
/// money cap is refused by every op that assigns an output value, with
/// the typed error naming the rejected value and the cap.
#[test]
fn output_value_above_max_money_refused() {
    let tx = zero_outputs_tx();
    let above = max_money_sats() + 1;
    let expected = EditError::ValueAboveMaxMoney {
        sats: above,
        max_sats: max_money_sats(),
    };
    assert_eq!(add_output(&tx, output_with_sats(above)), Err(expected));
    assert_eq!(
        replace_output(&tx, 0, output_with_sats(above)),
        Err(expected)
    );
}

/// Boundary pin: exactly the engine's consensus money cap
/// (`bitcoin::Amount::MAX_MONEY`) is accepted per output, and zero-valued
/// companion outputs keep the transaction sum at the cap.
#[test]
fn output_value_exactly_max_money_accepted() {
    let tx = zero_outputs_tx();
    let cap = max_money_sats();
    let outcome = replace_output(&tx, 0, output_with_sats(cap)).unwrap();
    assert_eq!(outcome.transaction.output[0].value.to_sat(), cap);

    let outcome = add_output(&outcome.transaction, output_with_sats(0)).unwrap();
    assert_eq!(output_sum_sats(&outcome.transaction), u128::from(cap));
}

/// Sum cap: outputs each inside the per-output cap are refused when the
/// transaction's output-value sum crosses the consensus money range;
/// a sum of exactly the cap over two outputs is accepted.
#[test]
fn output_sum_above_max_money_refused() {
    let cap = max_money_sats();
    let half_above = cap / 2 + 1;
    let tx = zero_outputs_tx();
    let first = add_output(&tx, output_with_sats(half_above)).unwrap();
    assert_eq!(
        add_output(&first.transaction, output_with_sats(half_above)),
        Err(EditError::OutputSumAboveMaxMoney {
            total_sats: u128::from(cap) + 2,
            max_sats: u128::from(cap),
        })
    );

    let split_first = add_output(&tx, output_with_sats(cap / 2)).unwrap();
    let split_both = add_output(&split_first.transaction, output_with_sats(cap - cap / 2)).unwrap();
    assert_eq!(output_sum_sats(&split_both.transaction), u128::from(cap));
}

/// An OP_RETURN value is an amount too: above the consensus money cap it
/// is refused by the shared add path it appends through.
#[test]
fn op_return_value_above_max_money_refused() {
    let tx = zero_outputs_tx();
    let above = max_money_sats() + 1;
    assert_eq!(
        add_op_return_with_value(&tx, &[0xa5; 80], Amount::from_sat(above)),
        Err(EditError::ValueAboveMaxMoney {
            sats: above,
            max_sats: max_money_sats(),
        })
    );
}

/// Randomized boundary: a random split of the consensus money cap over
/// two outputs is accepted exactly at the cap and refused one sat above,
/// whatever the split.
#[rstest]
#[trace]
fn randomized_max_money_boundary(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let cap = max_money_sats();
        let first = random_range(&mut rng, 0..=cap);
        let tx = zero_outputs_tx();
        let one = add_output(&tx, output_with_sats(first)).unwrap();
        let exact = add_output(&one.transaction, output_with_sats(cap - first)).unwrap();
        assert_eq!(output_sum_sats(&exact.transaction), u128::from(cap));
        // One sat above the remaining headroom: the per-output cap refuses
        // when first == 0, the sum cap otherwise.
        assert!(add_output(&one.transaction, output_with_sats(cap - first + 1)).is_err());
    }
}
