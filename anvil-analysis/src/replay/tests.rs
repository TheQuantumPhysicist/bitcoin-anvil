use super::{
    AppendedOutput, ChainRuleVerdict, MarkCoverage, OutputsRelation, ReplayVerdict,
    chain_rule_verdict, replay_exposure,
};
use crate::test_util::{
    BIP143_P2WPKH_UNSIGNED_HEX, COINBIN_MAINNET_SIGNED_HEX, COINBIN_MAINNET_UNSIGNED_HEX,
    COINBIN_TESTNET_UNSIGNED_HEX, fixture_tx, random_bytes, random_range, random_seed,
    random_transaction, rng_from,
};
use anvil_chain::ChainProfile;
use anvil_core::{
    REPLAY_MARK_DEFAULT_PAYLOAD, add_op_return_with_value, remove_output, replay_mark,
};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use rstest::rstest;
use strum::IntoEnumIterator;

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

/// The analysis reads outputs only; the input is an all-zeros stand-in.
fn dummy_outpoint() -> OutPoint {
    OutPoint {
        txid: Txid::all_zeros(),
        vout: 0,
    }
}

/// A one-input transaction whose single output carries `script_bytes`.
fn tx_with_output(script_bytes: &[u8]) -> Transaction {
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: dummy_outpoint(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(0),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(script_bytes.to_vec()),
        }],
    }
}

/// The XBT verdict for a single-output transaction.
fn xbt_verdict_of(script_bytes: &[u8]) -> ChainRuleVerdict {
    chain_rule_verdict(&tx_with_output(script_bytes), ChainProfile::Xbt)
}

/// OP_RETURN + OP_PUSHDATA1 + one length byte + `payload_len` zero bytes:
/// the replay-mark recipe's minimally pushed form for payloads above 75
/// bytes, so the FULL script size is 3 + payload_len.
fn op_return_pushdata1_script(payload_len: usize) -> Vec<u8> {
    let len_byte = u8::try_from(payload_len).expect("a single-push length");
    let mut script = vec![0x6a, 0x4c, len_byte];
    script.resize(3 + payload_len, 0x00);
    script
}

/// A script whose SECOND byte is the OP_RETURN value: one direct push
/// (opcode 0x01) of a payload starting with 0x6a, then padding. The
/// reference classifies by the FIRST script byte, the opcode byte, so this
/// is a push script under the 34-byte cap, not an OP_RETURN script.
fn push_script_framing_op_return_value(total_len: usize) -> Vec<u8> {
    let mut script = vec![0x01, 0x6a];
    script.resize(total_len, 0x00);
    script
}

#[test]
fn restriction_boundary_table() {
    // The 34/83 boundary table of the XBT output-size restriction, pinned
    // to the Knots reference's CheckOutputSizes (bitcoinknots/bitcoin PR
    // #359; consensus.h MAX_OUTPUT_SCRIPT_SIZE{34}, MAX_OUTPUT_DATA_SIZE{83}).
    // Non-OP_RETURN scripts: the FULL scriptPubKey size against 34.
    assert_eq!(xbt_verdict_of(&[0x51; 34]), ChainRuleVerdict::Satisfied);
    assert_eq!(
        xbt_verdict_of(&[0x51; 35]),
        ChainRuleVerdict::XbtRestrictionViolated {
            output_index: 0,
            size: 35,
            limit: 34
        }
    );
    // OP_RETURN scripts (decided by the FIRST byte): the full size against 83.
    // 80 payload bytes make the 83-byte script, exactly at the cap.
    assert_eq!(
        xbt_verdict_of(&op_return_pushdata1_script(80)),
        ChainRuleVerdict::Satisfied
    );
    // 81 payload bytes make the 84-byte script: the recipe's canonical mark,
    // one byte over the cap.
    assert_eq!(
        xbt_verdict_of(&op_return_pushdata1_script(81)),
        ChainRuleVerdict::XbtRestrictionViolated {
            output_index: 0,
            size: 84,
            limit: 83
        }
    );
    // An empty script carries no byte to classify and passes.
    assert_eq!(xbt_verdict_of(&[]), ChainRuleVerdict::Satisfied);
}

#[test]
fn op_return_classification_is_the_first_byte_alone() {
    // The reference compares scriptPubKey[0] against the OP_RETURN opcode:
    // a push merely FRAMING that byte value is classified by its first
    // byte (the push opcode), so the 34-byte cap applies to it.
    assert_eq!(
        xbt_verdict_of(&push_script_framing_op_return_value(34)),
        ChainRuleVerdict::Satisfied
    );
    assert_eq!(
        xbt_verdict_of(&push_script_framing_op_return_value(35)),
        ChainRuleVerdict::XbtRestrictionViolated {
            output_index: 0,
            size: 35,
            limit: 34
        }
    );
    // And the reverse: a first-byte 0x6a script is the OP_RETURN class even
    // when its tail is not a well-formed push, so the 83-byte cap applies.
    assert_eq!(xbt_verdict_of(&[0x6a; 83]), ChainRuleVerdict::Satisfied);
    assert_eq!(
        xbt_verdict_of(&[0x6a; 84]),
        ChainRuleVerdict::XbtRestrictionViolated {
            output_index: 0,
            size: 84,
            limit: 83
        }
    );
}

#[test]
fn the_first_violating_output_names_the_verdict() {
    // A satisfied output followed by a violating one: the verdict names
    // the FIRST violating output's index.
    let mut tx = tx_with_output(&[0x51; 34]);
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(vec![0x51; 35]),
    });
    assert_eq!(
        chain_rule_verdict(&tx, ChainProfile::Xbt),
        ChainRuleVerdict::XbtRestrictionViolated {
            output_index: 1,
            size: 35,
            limit: 34
        }
    );
}

#[test]
fn only_xbt_enforces_the_restriction() {
    // The canonical mark's 84-byte script violates ONLY where the
    // restriction is profile data (XBT); the Bitcoin-family profiles carry
    // no consensus output-size rule, so their verdict is Satisfied by
    // definition, over every profile the enum can ever name.
    let script = op_return_pushdata1_script(81);
    for profile in ChainProfile::iter() {
        let verdict = chain_rule_verdict(&tx_with_output(&script), profile);
        match profile {
            ChainProfile::Xbt => {
                assert_eq!(
                    verdict,
                    ChainRuleVerdict::XbtRestrictionViolated {
                        output_index: 0,
                        size: 84,
                        limit: 83
                    }
                );
            }
            ChainProfile::Mainnet
            | ChainProfile::Testnet3
            | ChainProfile::Testnet4
            | ChainProfile::Signet
            | ChainProfile::Regtest => {
                assert_eq!(
                    verdict,
                    ChainRuleVerdict::Satisfied,
                    "{profile:?} carries no restriction"
                );
            }
        }
    }
}

#[test]
fn the_recipes_marked_tx_is_xbt_violated_and_bitcoin_satisfied() {
    // The motivating workflow in ONE verdict: the Coinbin fixture spend
    // marked through the replay-mark seam, exposed against (Mainnet, Xbt).
    // The canonical mark's script is OP_RETURN + OP_PUSHDATA1 + length +
    // 81 payload bytes = 84 bytes: consensus-invalid on XBT (over the
    // 83-byte OP_RETURN cap, Knots PR #359) and, on Bitcoin, at most a
    // standardness question (no consensus output-size rule exists there).
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = replay_mark(&original, &REPLAY_MARK_DEFAULT_PAYLOAD, &[])
        .expect("the mark appends one output")
        .transaction;
    let report = replay_exposure(&original, &marked, ChainProfile::Mainnet, ChainProfile::Xbt);
    assert_eq!(
        report.verdict,
        ReplayVerdict::Marked {
            coverage: MarkCoverage {
                canonical_marks: 1,
                other_marks: 0,
            },
        }
    );
    assert_eq!(
        report.second_profile_rule_verdict,
        ChainRuleVerdict::XbtRestrictionViolated {
            output_index: 1,
            size: 84,
            limit: 83
        }
    );
    assert_eq!(
        report.first_profile_rule_verdict,
        ChainRuleVerdict::Satisfied
    );
}

#[test]
fn a_small_mark_stays_xbt_satisfied() {
    // The mechanism's honest edge: only a script BEYOND the caps violates.
    // A 19-byte payload makes a 21-byte OP_RETURN script, inside XBT's
    // 83-byte cap, so that mark alone does not break XBT replay.
    let original = fixture_tx(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = replay_mark(&original, b"twenty-byte payload", &[])
        .expect("the mark appends one output")
        .transaction;
    let report = replay_exposure(&original, &marked, ChainProfile::Mainnet, ChainProfile::Xbt);
    assert_eq!(
        report.verdict,
        ReplayVerdict::Marked {
            coverage: MarkCoverage {
                canonical_marks: 0,
                other_marks: 1,
            },
        }
    );
    assert_eq!(
        report.second_profile_rule_verdict,
        ChainRuleVerdict::Satisfied
    );
}

/// Random outputs of random sizes 0..=100 bytes; roughly half start with
/// the OP_RETURN opcode byte, so both limit classes meet random sizes.
fn random_rule_test_tx(rng: &mut impl randomness::Rng, output_count: usize) -> Transaction {
    let output = (0..output_count)
        .map(|_| {
            let len = random_range(rng, 0..=100usize);
            let mut script = random_bytes(rng, len);
            if len > 0 && random_range(rng, 0..=1usize) == 0 {
                script[0] = 0x6a;
            }
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(script),
            }
        })
        .collect();
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: dummy_outpoint(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(0),
            witness: Witness::new(),
        }],
        output,
    }
}

/// Direct transcription of the C++ for comparison, with the two limits
/// spelled: every output's scriptPubKey at most `script_max` bytes except
/// first-byte-0x6a outputs at most `data_max`, empty scripts skipped, full
/// size compared, first violation returned.
fn reference_check_output_sizes(
    tx: &Transaction,
    script_max: usize,
    data_max: usize,
) -> ChainRuleVerdict {
    for (output_index, output) in tx.output.iter().enumerate() {
        let bytes = output.script_pubkey.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        let max_size = if bytes[0] == 0x6a {
            data_max
        } else {
            script_max
        };
        if bytes.len() > max_size {
            return ChainRuleVerdict::XbtRestrictionViolated {
                output_index,
                size: bytes.len(),
                limit: max_size,
            };
        }
    }
    ChainRuleVerdict::Satisfied
}

#[rstest]
#[trace]
fn randomized_verdicts_match_the_reference_transcription(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let output_count = random_range(&mut rng, 0..=4usize);
        let tx = random_rule_test_tx(&mut rng, output_count);
        assert_eq!(
            chain_rule_verdict(&tx, ChainProfile::Xbt),
            reference_check_output_sizes(&tx, 34, 83)
        );
        // No Bitcoin-family profile carries a consensus output-size rule,
        // whatever the bytes.
        assert_eq!(
            chain_rule_verdict(&tx, ChainProfile::Mainnet),
            ChainRuleVerdict::Satisfied
        );
    }
}
