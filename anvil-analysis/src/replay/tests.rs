use super::{AppendedOutput, MarkCoverage, OutputsRelation, ReplayVerdict, replay_exposure};
use crate::test_util::{
    BIP143_P2WPKH_UNSIGNED_HEX, COINBIN_MAINNET_SIGNED_HEX, COINBIN_MAINNET_UNSIGNED_HEX,
    COINBIN_TESTNET_UNSIGNED_HEX, fixture_tx, random_bytes, random_range, random_seed,
    random_transaction, rng_from,
};
use anvil_chain::ChainProfile;
use anvil_core::{
    REPLAY_MARK_DEFAULT_PAYLOAD, add_op_return_with_value, remove_output, replay_mark,
};
use bitcoin::Amount;
use rstest::rstest;

const FIRST_PROFILE: ChainProfile = ChainProfile::Mainnet;
const SECOND_PROFILE: ChainProfile = ChainProfile::Testnet3;

#[test]
fn identical_transaction_is_same_tx() {
    // Coinbin test 18 signed (its own vector, quoted in the test-util home)
    // against itself: one transaction on two chains is a SameTx verdict,
    // and its one outpoint is shared with itself.
    let tx = fixture_tx(COINBIN_MAINNET_SIGNED_HEX);
    let report = replay_exposure(&tx, &tx, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.verdict, ReplayVerdict::SameTx);
    assert_eq!(report.outputs_relation, OutputsRelation::Identical);
    assert_eq!(
        report.shared_outpoints,
        tx.input
            .iter()
            .map(|input| input.previous_output)
            .collect::<Vec<_>>()
    );
}

#[test]
fn signed_and_unsigned_of_one_input_are_a_replayable_pair() {
    // The Coinbin test 18 signed and unsigned variants share the outpoint
    // and outputs and carry no mark: whoever holds one signature can replay
    // the other transaction.
    let signed = fixture_tx(COINBIN_MAINNET_SIGNED_HEX);
    let unsigned = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let report = replay_exposure(&signed, &unsigned, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.verdict, ReplayVerdict::ReplayablePair);
    assert_eq!(report.outputs_relation, OutputsRelation::Identical);
    assert_eq!(
        report.shared_outpoints,
        unsigned
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect::<Vec<_>>()
    );
}

#[test]
fn marked_candidate_carries_the_canonical_mark() {
    // The recipe's shape: the original unsigned Coinbin tx plus the
    // canonical zero-value 81-byte OP_RETURN mark, built through the
    // replay-mark seam itself.
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = replay_mark(&original, &REPLAY_MARK_DEFAULT_PAYLOAD, &[])
        .expect("the mark appends one output")
        .transaction;
    let report = replay_exposure(&original, &marked, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.shared_outpoints.len(), 1);
    assert_eq!(
        report.outputs_relation,
        OutputsRelation::Appended {
            appended: vec![AppendedOutput::CanonicalMark],
        }
    );
    assert_eq!(
        report.verdict,
        ReplayVerdict::Marked {
            coverage: MarkCoverage {
                canonical_marks: 1,
                other_marks: 0,
            },
        }
    );
}

#[test]
fn custom_payload_is_an_other_mark() {
    // A zero-value OP_RETURN with a non-canonical payload is still a mark,
    // counted in the other-marks bucket.
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = replay_mark(&original, b"coinbin-test-18 custom mark", &[])
        .expect("the mark appends one output")
        .transaction;
    let report = replay_exposure(&original, &marked, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(
        report.outputs_relation,
        OutputsRelation::Appended {
            appended: vec![AppendedOutput::OtherOpReturn],
        }
    );
    assert_eq!(
        report.verdict,
        ReplayVerdict::Marked {
            coverage: MarkCoverage {
                canonical_marks: 0,
                other_marks: 1,
            },
        }
    );
}

#[test]
fn disjoint_inputs_are_distinct() {
    // Coinbin test 18 (mainnet outpoint) against test 19 (testnet3
    // outpoint), and against the BIP 143 example's two outpoints: no
    // shared outpoint, no replay relationship.
    let mainnet = fixture_tx(COINBIN_MAINNET_SIGNED_HEX);
    let testnet = fixture_tx(COINBIN_TESTNET_UNSIGNED_HEX);
    let report = replay_exposure(&mainnet, &testnet, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.verdict, ReplayVerdict::Distinct);
    assert!(report.shared_outpoints.is_empty());

    let bip143 = fixture_tx(BIP143_P2WPKH_UNSIGNED_HEX);
    let report = replay_exposure(&mainnet, &bip143, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.verdict, ReplayVerdict::Distinct);
}

#[test]
fn nonzero_op_return_is_not_a_mark() {
    // A nonzero-value OP_RETURN burns satoshis; it is not the mark shape,
    // so the candidate stays a replayable pair and the appended output
    // classifies as Other.
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let candidate = add_op_return_with_value(
        &original,
        &REPLAY_MARK_DEFAULT_PAYLOAD,
        Amount::from_sat(1_000),
        &[],
    )
    .expect("the output appends")
    .transaction;
    let report = replay_exposure(&original, &candidate, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(
        report.outputs_relation,
        OutputsRelation::Appended {
            appended: vec![AppendedOutput::Other],
        }
    );
    assert_eq!(report.verdict, ReplayVerdict::ReplayablePair);
}

#[test]
fn removed_output_is_a_changed_relation() {
    // Dropping an output is neither identical nor an append: Changed, and
    // with no mark the pair stays replayable.
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let candidate = remove_output(&original, 0, &[])
        .expect("the fixture has an output to remove")
        .transaction;
    let report = replay_exposure(&original, &candidate, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.outputs_relation, OutputsRelation::Changed);
    assert_eq!(report.verdict, ReplayVerdict::ReplayablePair);
}

#[test]
fn mark_in_the_first_transaction_leaves_the_candidate_exposed() {
    // The mark protects the transaction that carries it: a candidate
    // WITHOUT the mark is replay-exposed even when the original was marked.
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = replay_mark(&original, &REPLAY_MARK_DEFAULT_PAYLOAD, &[])
        .expect("the mark appends one output")
        .transaction;
    let report = replay_exposure(&marked, &original, FIRST_PROFILE, SECOND_PROFILE);
    assert_eq!(report.verdict, ReplayVerdict::ReplayablePair);
}

#[test]
fn profiles_are_echoed_into_the_report() {
    let tx = fixture_tx(COINBIN_MAINNET_SIGNED_HEX);
    let report = replay_exposure(&tx, &tx, ChainProfile::Signet, ChainProfile::Regtest);
    assert_eq!(report.first_profile, ChainProfile::Signet);
    assert_eq!(report.second_profile, ChainProfile::Regtest);
}

#[rstest]
#[trace]
fn randomized_identical_transactions_are_same_tx(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let input_count = random_range(&mut rng, 1..=3usize);
        let tx = random_transaction(&mut rng, input_count, 1);
        let report = replay_exposure(&tx, &tx, FIRST_PROFILE, SECOND_PROFILE);
        assert_eq!(report.verdict, ReplayVerdict::SameTx);
        assert_eq!(report.outputs_relation, OutputsRelation::Identical);
    }
}

#[rstest]
#[trace]
fn randomized_distinct_iff_outpoint_sets_are_disjoint(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let first_inputs = random_range(&mut rng, 1..=3usize);
        let second_inputs = random_range(&mut rng, 1..=3usize);
        let first = random_transaction(&mut rng, first_inputs, 1);
        let second = random_transaction(&mut rng, second_inputs, 1);
        let report = replay_exposure(&first, &second, FIRST_PROFILE, SECOND_PROFILE);
        let first_set: std::collections::BTreeSet<_> = first
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        let second_set: std::collections::BTreeSet<_> = second
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        if first.compute_txid() == second.compute_txid() {
            assert_eq!(report.verdict, ReplayVerdict::SameTx);
        } else if first_set.is_disjoint(&second_set) {
            assert_eq!(report.verdict, ReplayVerdict::Distinct);
        } else {
            // Shared outpoints, unmarked candidate: a replayable pair.
            assert_eq!(report.verdict, ReplayVerdict::ReplayablePair);
        }
    }
}

#[rstest]
#[trace]
fn randomized_marked_variant_is_always_marked(random_seed: u64) {
    // A random original plus one appended zero-value OP_RETURN with a
    // random payload of at most 80 bytes (never the canonical 81-byte
    // payload, so the classification is deterministic): the verdict is
    // Marked with exactly one mark in the other-marks bucket.
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let input_count = random_range(&mut rng, 1..=3usize);
        let original = random_transaction(&mut rng, input_count, 1);
        let payload_len = random_range(&mut rng, 0..=80usize);
        let payload = random_bytes(&mut rng, payload_len);
        let marked = replay_mark(&original, &payload, &[])
            .expect("the mark appends one output")
            .transaction;
        let report = replay_exposure(&original, &marked, FIRST_PROFILE, SECOND_PROFILE);
        // The appended classification is exact; the coverage count can
        // exceed one when the random original already carried a zero-value
        // OP_RETURN of its own (random output bytes may form one).
        assert_eq!(
            report.outputs_relation,
            OutputsRelation::Appended {
                appended: vec![AppendedOutput::OtherOpReturn],
            }
        );
        match report.verdict {
            ReplayVerdict::Marked { coverage } => {
                assert_eq!(coverage.canonical_marks, 0);
                assert!(coverage.other_marks >= 1);
            }
            other => panic!("a marked variant must be Marked, got {other:?}"),
        }
    }
}
