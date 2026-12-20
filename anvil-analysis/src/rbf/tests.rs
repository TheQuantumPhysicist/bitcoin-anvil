use super::{
    DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE, MAX_REPLACED_TRANSACTIONS, RbfInput,
    RbfRuleFailure, RbfTransaction, RbfVerdict, ReplaceabilitySignal, SignalPath,
    check_replacement,
};
use crate::test_util::{random_range, random_seed, random_transaction, random_u64, rng_from};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, Sequence, Txid};
use core::num::NonZeroU64;
use rstest::rstest;
use std::collections::BTreeSet;

/// Outpoint over the txid whose first eight bytes are the seed, vout 0:
/// distinct seeds give distinct outpoints.
fn outpoint(seed: u64) -> OutPoint {
    let mut txid_array = [0u8; 32];
    txid_array[..8].copy_from_slice(&seed.to_be_bytes());
    OutPoint {
        txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(txid_array)),
        vout: 0,
    }
}

fn rbf_input(seed: u64, sequence: Sequence) -> RbfInput {
    RbfInput {
        previous_output: outpoint(seed),
        sequence,
    }
}

fn rbf_tx(txid_seed: u64, inputs: Vec<RbfInput>, fee_sat: u64, vsize: u64) -> RbfTransaction {
    RbfTransaction {
        txid: outpoint(txid_seed).txid,
        inputs,
        fee: Amount::from_sat(fee_sat),
        vsize: NonZeroU64::new(vsize).expect("test vsize is nonzero"),
    }
}

/// An RbfTransaction view of a real transaction: txid and vsize come from
/// the engine, the fee is supplied by the test.
fn rbf_view(tx: &bitcoin::Transaction, fee_sat: u64) -> RbfTransaction {
    RbfTransaction {
        txid: tx.compute_txid(),
        inputs: tx
            .input
            .iter()
            .map(|input| RbfInput {
                previous_output: input.previous_output,
                sequence: input.sequence,
            })
            .collect(),
        fee: Amount::from_sat(fee_sat),
        vsize: NonZeroU64::new(u64::try_from(tx.vsize()).expect("vsize fits u64"))
            .expect("a parsed transaction has positive vsize"),
    }
}

/// The sequences that signal replaceability per BIP 125, in the two paths:
/// the reserved explicit value 0xfffffffd and legacy values below the
/// non-signal boundary 0xfffffffe. Source: BIP 125
/// (https://github.com/bitcoin/bips/blob/master/bip-0125.mediawiki,
/// "Implementation details").
#[rstest]
#[trace]
#[case::explicit(Sequence(0xFFFF_FFFD), Some(SignalPath::Explicit))]
#[case::legacy_zero(Sequence(0), Some(SignalPath::Legacy))]
#[case::legacy_low(Sequence(0x0000_0001), Some(SignalPath::Legacy))]
#[case::legacy_boundary_minus_one(Sequence(0xFFFF_FFFC), Some(SignalPath::Legacy))]
#[case::non_signal_boundary(Sequence(0xFFFF_FFFE), None)]
#[case::final_seq(Sequence::MAX, None)]
fn signal_detection_covers_both_paths(
    #[case] sequence: Sequence,
    #[case] path: Option<SignalPath>,
) {
    let tx = rbf_tx(
        1,
        vec![rbf_input(0xA0, Sequence::MAX), rbf_input(0xA1, sequence)],
        1,
        100,
    );
    let expected = match path {
        Some(path) => ReplaceabilitySignal::Signaled { path },
        None => ReplaceabilitySignal::NotSignaled,
    };
    assert_eq!(tx.replaceability_signal(), expected);
}

#[test]
fn explicit_wins_when_both_paths_appear() {
    let tx = rbf_tx(
        1,
        vec![
            rbf_input(0xA0, Sequence(0)),           // legacy path
            rbf_input(0xA1, Sequence(0xFFFF_FFFD)), // explicit path
        ],
        1,
        100,
    );
    assert_eq!(
        tx.replaceability_signal(),
        ReplaceabilitySignal::Signaled {
            path: SignalPath::Explicit
        }
    );
}

/// A candidate spending exactly what `replaced`'s first transaction spends
/// (no new inputs), at a fee the test chooses. The replaced set must signal
/// explicitly for this to be a full BIP 125 pass.
fn candidate_for(replaced: &[RbfTransaction], fee_sat: u64, vsize: u64) -> RbfTransaction {
    rbf_tx(0xFF, replaced[0].inputs.clone(), fee_sat, vsize)
}

/// The smallest fee that satisfies both BIP 125 fee rules at
/// `incremental` sat/vbyte: strictly above the combined replaced fee, and
/// at least that plus the incremental relay fee times the candidate's
/// vsize.
fn minimum_qualifying_fee(
    replaced: &[RbfTransaction],
    candidate_vsize: u64,
    incremental: u64,
) -> u64 {
    let replaced_fee: u64 = replaced.iter().map(|tx| tx.fee.to_sat()).sum();
    replaced_fee + incremental * candidate_vsize + 1
}

#[test]
fn replaced_tx_must_signal_rule() {
    // Pass: the replaced transaction signals explicitly.
    let replaced = rbf_tx(1, vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))], 1_000, 500);
    let candidate = candidate_for(std::slice::from_ref(&replaced), 1_100, 100);
    assert_eq!(
        check_replacement(&candidate, &[replaced], &BTreeSet::new(), 1),
        RbfVerdict::Allowed
    );

    // Failure: the replaced transaction's sequences are all final, so it did
    // not opt in to replacement (BIP 125 signaling rule).
    let not_signaled = rbf_tx(2, vec![rbf_input(0xA0, Sequence::MAX)], 1_000, 500);
    let candidate = candidate_for(std::slice::from_ref(&not_signaled), 1_100, 100);
    assert_eq!(
        check_replacement(&candidate, &[not_signaled], &BTreeSet::new(), 1),
        RbfVerdict::Rejected {
            failures: vec![RbfRuleFailure::ReplacedTxNotSignaled {
                txids: vec![outpoint(2).txid],
            }],
        }
    );
}

#[test]
fn conflicts_non_empty_rule() {
    let candidate = rbf_tx(
        0xFF,
        vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))],
        1_100,
        100,
    );
    // With an empty replaced set there is no fee baseline: the event fails
    // on the conflicts rule alone.
    assert_eq!(
        check_replacement(&candidate, &[], &BTreeSet::new(), 1),
        RbfVerdict::Rejected {
            failures: vec![RbfRuleFailure::NoConflicts],
        }
    );
}

#[test]
fn absolute_fee_rule_is_strict() {
    let replaced = rbf_tx(1, vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))], 1_000, 500);
    // Equal fee does not qualify (BIP 125: strictly higher); the minimum
    // qualifying fee is the replaced fee plus one satoshi.
    let candidate = candidate_for(std::slice::from_ref(&replaced), 1_000, 100);
    // An equal fee fails BOTH fee rules at once: the absolute rule (strictly
    // higher) and the bandwidth rule at 100 vbytes and 1 sat/vbyte.
    assert_eq!(
        check_replacement(
            &candidate,
            std::slice::from_ref(&replaced),
            &BTreeSet::new(),
            1
        ),
        RbfVerdict::Rejected {
            failures: vec![
                RbfRuleFailure::AbsoluteFee {
                    candidate_fee_sat: 1_000,
                    minimum_fee_sat: 1_001,
                },
                RbfRuleFailure::FeeRate {
                    candidate_fee_sat: 1_000,
                    minimum_fee_sat: 1_100,
                },
            ],
        }
    );
    // One satoshi more clears the absolute rule and, at one vbyte, the
    // bandwidth rule too.
    let candidate = candidate_for(std::slice::from_ref(&replaced), 1_001, 1);
    assert_eq!(
        check_replacement(&candidate, &[replaced], &BTreeSet::new(), 1),
        RbfVerdict::Allowed
    );
}

#[test]
fn fee_rate_rule_pays_for_own_bandwidth() {
    // Replaced fee 1000; candidate vsize 200; incremental fee 1 sat/vbyte
    // (Core default): the candidate must pay at least 1000 + 200 = 1200.
    let replaced = rbf_tx(1, vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))], 1_000, 500);
    // Absolutely higher, but short of the bandwidth requirement.
    let candidate = candidate_for(std::slice::from_ref(&replaced), 1_100, 200);
    assert_eq!(
        check_replacement(
            &candidate,
            std::slice::from_ref(&replaced),
            &BTreeSet::new(),
            1
        ),
        RbfVerdict::Rejected {
            failures: vec![RbfRuleFailure::FeeRate {
                candidate_fee_sat: 1_100,
                minimum_fee_sat: 1_200,
            }],
        }
    );
    // Exactly the requirement clears the rate rule (>= on the rate) and the
    // absolute rule with it.
    let candidate = candidate_for(std::slice::from_ref(&replaced), 1_200, 200);
    assert_eq!(
        check_replacement(&candidate, &[replaced], &BTreeSet::new(), 1),
        RbfVerdict::Allowed
    );
}

#[test]
fn conflict_count_rule_at_the_bip_bound() {
    // 100 replaced transactions is exactly the bound and passes (BIP 125:
    // at most 100); 101 fails with the count.
    let replaced_set: Vec<RbfTransaction> = (0..MAX_REPLACED_TRANSACTIONS)
        .map(|index| {
            rbf_tx(
                u64::try_from(index).expect("test index fits u64"),
                vec![rbf_input(
                    u64::try_from(index).expect("test index fits u64"),
                    Sequence(0xFFFF_FFFD),
                )],
                1,
                1,
            )
        })
        .collect();
    let candidate = candidate_for(
        &replaced_set,
        minimum_qualifying_fee(&replaced_set, 1, 1),
        1,
    );
    assert_eq!(
        check_replacement(&candidate, &replaced_set, &BTreeSet::new(), 1),
        RbfVerdict::Allowed
    );

    let too_many: Vec<RbfTransaction> = (0..=MAX_REPLACED_TRANSACTIONS)
        .map(|index| {
            rbf_tx(
                u64::try_from(index).expect("test index fits u64"),
                vec![rbf_input(
                    u64::try_from(index).expect("test index fits u64"),
                    Sequence(0xFFFF_FFFD),
                )],
                1,
                1,
            )
        })
        .collect();
    let candidate = candidate_for(&too_many, minimum_qualifying_fee(&too_many, 1, 1), 1);
    assert_eq!(
        check_replacement(&candidate, &too_many, &BTreeSet::new(), 1),
        RbfVerdict::Rejected {
            failures: vec![RbfRuleFailure::ConflictCount {
                count: MAX_REPLACED_TRANSACTIONS + 1,
                max: MAX_REPLACED_TRANSACTIONS,
            }],
        }
    );
}

#[test]
fn no_new_unconfirmed_inputs_rule() {
    // The candidate spends one outpoint the replaced tx spends, plus one
    // the caller reports confirmed: both allowed.
    let replaced = rbf_tx(1, vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))], 1_000, 500);
    let candidate = rbf_tx(
        0xFF,
        vec![
            rbf_input(0xA0, Sequence(0xFFFF_FFFD)),
            rbf_input(0xB0, Sequence(0xFFFF_FFFD)),
        ],
        1_100,
        1,
    );
    let mut confirmed = BTreeSet::new();
    confirmed.insert(outpoint(0xB0));
    assert_eq!(
        check_replacement(&candidate, std::slice::from_ref(&replaced), &confirmed, 1),
        RbfVerdict::Allowed
    );

    // A third input with unknown state counts as unconfirmed (the strict
    // direction: missing knowledge rejects, never allows).
    let candidate = rbf_tx(
        0xFF,
        vec![
            rbf_input(0xA0, Sequence(0xFFFF_FFFD)),
            rbf_input(0xC0, Sequence(0xFFFF_FFFD)),
        ],
        1_100,
        1,
    );
    assert_eq!(
        check_replacement(&candidate, &[replaced], &confirmed, 1),
        RbfVerdict::Rejected {
            failures: vec![RbfRuleFailure::NewUnconfirmedInputs {
                outpoints: vec![outpoint(0xC0)],
            }],
        }
    );
}

#[test]
fn all_failures_are_reported_together_in_rule_order() {
    // A signaling replaced transaction with a too-low candidate fee and a
    // new unconfirmed input: every failing rule reports, none shadows
    // another.
    let replaced = rbf_tx(1, vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))], 1_000, 500);
    let candidate = rbf_tx(0xFF, vec![rbf_input(0xC0, Sequence(0xFFFF_FFFD))], 100, 200);
    assert_eq!(
        check_replacement(&candidate, &[replaced], &BTreeSet::new(), 1),
        RbfVerdict::Rejected {
            failures: vec![
                RbfRuleFailure::AbsoluteFee {
                    candidate_fee_sat: 100,
                    minimum_fee_sat: 1_001,
                },
                RbfRuleFailure::FeeRate {
                    candidate_fee_sat: 100,
                    minimum_fee_sat: 1_200,
                },
                RbfRuleFailure::NewUnconfirmedInputs {
                    outpoints: vec![outpoint(0xC0)],
                },
            ],
        }
    );
}

#[rstest]
#[trace]
fn randomized_engine_agrees_on_signaling(random_seed: u64) {
    // The engine's `is_explicitly_rbf` (any input sequence below the
    // non-signal boundary; the engine's name is narrower than its
    // predicate) must agree with our detection's Signaled verdict on
    // random transactions, and the path must match the explicit value's
    // presence.
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let input_count = random_range(&mut rng, 1..=3usize);
        let tx = random_transaction(&mut rng, input_count, 1);
        let view = rbf_view(&tx, random_u64(&mut rng) % 1_000);
        let any_explicit = tx
            .input
            .iter()
            .any(|input| input.sequence == Sequence(0xFFFF_FFFD));
        match view.replaceability_signal() {
            ReplaceabilitySignal::Signaled { path } => {
                assert!(tx.is_explicitly_rbf());
                assert_eq!(path == SignalPath::Explicit, any_explicit);
            }
            ReplaceabilitySignal::NotSignaled => {
                assert!(!tx.is_explicitly_rbf());
            }
        }
    }
}

#[rstest]
#[trace]
fn randomized_valid_replacement_is_always_allowed(random_seed: u64) {
    // A replacement valid by construction stays Allowed across random fee,
    // size, and conflict-set shapes: rule evaluation must not depend on
    // anything but the rule data.
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let replaced_count = random_range(&mut rng, 1..=5usize);
        let replaced: Vec<RbfTransaction> = (0..replaced_count)
            .map(|index| {
                rbf_tx(
                    u64::try_from(index).expect("test index fits u64"),
                    vec![rbf_input(
                        u64::try_from(index).expect("test index fits u64"),
                        Sequence(0xFFFF_FFFD),
                    )],
                    random_u64(&mut rng) % 10_000,
                    random_range(&mut rng, 1..=1_000u64),
                )
            })
            .collect();
        let candidate_vsize = random_range(&mut rng, 1..=1_000u64);
        let fee = minimum_qualifying_fee(&replaced, candidate_vsize, 1);
        let candidate = candidate_for(&replaced, fee, candidate_vsize);
        assert_eq!(
            check_replacement(&candidate, &replaced, &BTreeSet::new(), 1),
            RbfVerdict::Allowed
        );
    }
}

#[rstest]
#[trace]
fn randomized_fee_raise_clears_only_the_fee_rules(random_seed: u64) {
    // A fee equal to the replaced fee fails the absolute rule; raising it
    // to the BIP floor clears exactly the fee rules and nothing else can
    // appear.
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let replaced = rbf_tx(
            1,
            vec![rbf_input(0xA0, Sequence(0xFFFF_FFFD))],
            random_u64(&mut rng) % 10_000,
            random_range(&mut rng, 1..=1_000u64),
        );
        let candidate_vsize = random_range(&mut rng, 1..=1_000u64);
        let too_low = replaced.fee.to_sat();
        let candidate = candidate_for(std::slice::from_ref(&replaced), too_low, candidate_vsize);
        match check_replacement(
            &candidate,
            std::slice::from_ref(&replaced),
            &BTreeSet::new(),
            1,
        ) {
            RbfVerdict::Rejected { failures } => {
                assert!(failures.contains(&RbfRuleFailure::AbsoluteFee {
                    candidate_fee_sat: u128::from(too_low),
                    minimum_fee_sat: u128::from(too_low) + 1,
                }));
            }
            RbfVerdict::Allowed => panic!("an equal fee must fail the absolute rule"),
        }
        let fee_floor = minimum_qualifying_fee(std::slice::from_ref(&replaced), candidate_vsize, 1);
        let candidate = candidate_for(std::slice::from_ref(&replaced), fee_floor, candidate_vsize);
        assert_eq!(
            check_replacement(
                &candidate,
                std::slice::from_ref(&replaced),
                &BTreeSet::new(),
                1
            ),
            RbfVerdict::Allowed
        );
    }
}

#[test]
fn documented_constants_match_their_sources() {
    // Bitcoin Core src/policy/policy.h: DEFAULT_INCREMENTAL_RELAY_FEE is
    // 1000 sat/kvB, which is one satoshi per vbyte.
    assert_eq!(DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE, 1);
    // BIP 125 "Implementation details": at most 100 replaced transactions.
    assert_eq!(MAX_REPLACED_TRANSACTIONS, 100);
}
