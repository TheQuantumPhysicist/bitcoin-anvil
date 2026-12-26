//! The combined-reduction planner behind the over-assigned
//! suggestions panel: when no single payment covers the shortfall,
//! this module proposes plans that reduce SEVERAL payments at once
//! and together cover the whole shortfall. Pure arithmetic over
//! integer satoshis (D-1-5): no DOM, no state, fully unit-tested.

use crate::support::grouped;
use bitcoin::Amount;
use bitcoin::ScriptBuf;
use serde::Serialize;

/// One payment's reducible capacity: the output's zero-based position
/// in the transaction, its current amount, and the most it can give
/// up without dropping below its own script's dust floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibleReduction {
    pub index: u64,
    pub current_sats: u64,
    pub capacity_sats: u64,
}

/// One payment's reduction inside a plan: the output's position, the
/// amount before, and the exact amount after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReductionStep {
    pub index: u64,
    pub current_sats: u64,
    pub proposed_sats: u64,
}

impl ReductionStep {
    /// The sat amount this step removes from its payment. The
    /// planner never proposes above a payment's current amount, so
    /// the subtraction holds; a hypothetical inverted step saturates
    /// to no cut instead of panicking (the card shows what the plan
    /// gives, never a negative figure).
    pub const fn cut_sats(&self) -> u64 {
        match self.current_sats.checked_sub(self.proposed_sats) {
            Some(cut) => cut,
            None => 0,
        }
    }
}

/// One combined plan: the reductions over several payments that
/// together cover the full shortfall. The steps are in transaction
/// order, and their reductions sum to exactly the shortfall (a plan
/// is all-or-nothing: applying it rebalances the draft in one step).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReductionPlan {
    pub steps: Vec<ReductionStep>,
}

/// One step's rendered line on the plan card: the payment's label,
/// the amount before and after, and the cut. Every field is the
/// line's final text; the UI only stamps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStepView {
    pub label: String,
    pub delta: String,
    pub cut: String,
}

/// One plan card's rendered strings: the title, the step lines, the
/// total, and the Apply button's accessible label. Composed once
/// here so the tests pin the card's exact words; the UI only
/// renders them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCardView {
    pub title: String,
    pub steps: Vec<PlanStepView>,
    pub total: String,
    pub apply_aria: String,
}

/// One combined plan's card strings over the shortfall it covers.
/// The figures are the plan's own exact satoshis, grouped for the
/// display only (D-1-5: the value stays the integer).
pub fn plan_card_view(shortfall_sats: u64, plan: &ReductionPlan) -> PlanCardView {
    let steps = plan
        .steps
        .iter()
        .map(|step| PlanStepView {
            label: format!("Output #{}", step.index),
            delta: format!(
                "{} \u{2192} {} sats",
                grouped(step.current_sats),
                grouped(step.proposed_sats)
            ),
            cut: format!("-{} sats", grouped(step.cut_sats())),
        })
        .collect();
    PlanCardView {
        title: format!("Reduce {} payments", plan.steps.len()),
        steps,
        total: format!("Total reduction: {} sats", grouped(shortfall_sats)),
        apply_aria: format!(
            "Reduce {} payments, covering the full {} sat shortfall",
            plan.steps.len(),
            grouped(shortfall_sats)
        ),
    }
}

/// The planner's outcome, typed so no caller peels an Option or a
/// flag: either the capacity covers the shortfall (ranked plans, at
/// least one and at most three) or even the maxed combination falls
/// short (the uncovered remainder, what another input must supply).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReductionOutcome {
    Plans(Vec<ReductionPlan>),
    Insufficient { uncovered_sats: u64 },
}

/// One script's dust floor: the engine's standardness policy over the
/// UNCHANGED script (the floor does not move with the amount), the
/// output's `minimal_non_dust` value. Every reduction shape (the
/// single entries, the combined plans, the last output's adjustment)
/// reads its floor through this one seam, so they can never disagree
/// about the bound.
pub fn dust_floor_sats(script_pubkey: &ScriptBuf) -> u64 {
    match anvil_core::standardness_dust(&bitcoin::TxOut {
        value: Amount::ZERO,
        script_pubkey: script_pubkey.clone(),
    }) {
        anvil_core::DustCheck::Dust { minimal_non_dust } => minimal_non_dust.to_sat(),
        // The policy only reports NotDust at a zero floor, where the
        // capacity is the whole amount.
        anvil_core::DustCheck::NotDust => 0,
    }
}

/// One output's reducible capacity against its actual script's dust
/// floor: max(0, amount - floor). The floor is the engine's
/// standardness policy over the output's UNCHANGED script, and each
/// script kind carries its own (a P2PKH output floors at 546 sats, a
/// P2WPKH one lower), so two payments of the same amount can hold
/// different capacities. `None` marks an output with nothing to give
/// (its amount already sits at or below the floor): not eligible.
pub fn eligible_capacity(
    index: u64,
    current_sats: u64,
    script_pubkey: &ScriptBuf,
) -> Option<EligibleReduction> {
    let capacity_sats = current_sats.saturating_sub(dust_floor_sats(script_pubkey));
    if capacity_sats == 0 {
        return None;
    }
    Some(EligibleReduction {
        index,
        current_sats,
        capacity_sats,
    })
}

/// The planner: each eligible output in transaction order is the
/// starting point (it reduces first, by as much as its capacity or
/// the shortfall allows); the remaining capacity is then consumed in
/// descending-capacity order, ties by transaction order, and the
/// final output touched takes only what remains necessary. Identical
/// plans (the same per-output reductions) dedupe to their first
/// generation. The ranking prefers fewest payments changed, then the
/// smallest maximum individual reduction, then transaction order. The
/// list caps at three: enough real alternatives, never a wall.
///
/// A plan always completes: the capacity check inside (the sum of
/// every eligible output's capacity, against the shortfall) precedes
/// generation, and the fill consumes full capacities until the
/// shortfall is met, so an incomplete plan is never produced.
pub fn plan_reductions(shortfall_sats: u64, eligible: &[EligibleReduction]) -> ReductionOutcome {
    // The sum cannot overflow: every capacity is below 2^64 and the
    // slice's length is far below 2^64, so the total is below 2^128.
    let total_capacity: u128 = eligible
        .iter()
        .map(|entry| u128::from(entry.capacity_sats))
        .sum();
    if u128::from(shortfall_sats) > total_capacity {
        // Both sides fit u64 here: the capacity is below the
        // shortfall, which is a u64.
        let uncovered_sats = u128::from(shortfall_sats) - total_capacity;
        return ReductionOutcome::Insufficient {
            uncovered_sats: u64::try_from(uncovered_sats)
                .expect("the uncovered remainder is below the u64 shortfall"),
        };
    }

    // The fill order once: capacity descending, ties by transaction
    // order. The starting output is skipped inside the loop (its own
    // capacity already went in first).
    let mut fill_order: Vec<&EligibleReduction> = eligible.iter().collect();
    fill_order.sort_by(|a, b| {
        b.capacity_sats
            .cmp(&a.capacity_sats)
            .then_with(|| a.index.cmp(&b.index))
    });

    let mut plans: Vec<ReductionPlan> = Vec::new();
    let mut seen: Vec<Vec<(u64, u64)>> = Vec::new();
    for start in eligible {
        let mut need_sats = shortfall_sats;
        // (index, current, proposed), in take order.
        let mut taken: Vec<(u64, u64, u64)> = Vec::new();
        let start_take = need_sats.min(start.capacity_sats);
        taken.push((
            start.index,
            start.current_sats,
            start.current_sats - start_take,
        ));
        need_sats -= start_take;
        for other in &fill_order {
            if need_sats == 0 {
                break;
            }
            if other.index == start.index {
                continue;
            }
            let take = need_sats.min(other.capacity_sats);
            taken.push((other.index, other.current_sats, other.current_sats - take));
            need_sats -= take;
        }
        // The capacity check above guarantees the fill completes; the
        // guard keeps a partial plan (a NEVER) from ever escaping.
        if need_sats > 0 {
            continue;
        }
        taken.sort_by_key(|(index, _current, _proposed)| *index);
        let key: Vec<(u64, u64)> = taken
            .iter()
            .map(|(index, _current, proposed)| (*index, *proposed))
            .collect();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        plans.push(ReductionPlan {
            steps: taken
                .into_iter()
                .map(|(index, current_sats, proposed_sats)| ReductionStep {
                    index,
                    current_sats,
                    proposed_sats,
                })
                .collect(),
        });
    }

    // The rank key: fewest payments changed, then the smallest
    // maximum individual reduction, then transaction order (the
    // steps' index sequence; the steps are index-sorted). A stable
    // sort keeps full ties in generation order, which is transaction
    // order of the starting point.
    let rank = |plan: &ReductionPlan| -> (usize, u64, Vec<u64>) {
        let max_cut = plan
            .steps
            .iter()
            .map(|step| step.current_sats - step.proposed_sats)
            .max()
            .expect("every plan reduces at least its starting payment");
        (
            plan.steps.len(),
            max_cut,
            plan.steps.iter().map(|step| step.index).collect(),
        )
    };
    plans.sort_by_key(|a| rank(a));
    plans.truncate(3);
    ReductionOutcome::Plans(plans)
}

/// The last payment's end states inside the suggestions panel: the
/// only outcomes the ROWS cannot express. Every adjustment story is
/// a row now (each Address output is directly adjustable), so the
/// one-press remainder and removal cards are gone; what stays is the
/// honest end -- even without the last payment the remaining
/// payments plus the SMALLER fee exceed the inputs -- and the note
/// when no Address payment exists at all. Pure arithmetic over
/// integer satoshis (D-1-5): no DOM, no state, fully unit-tested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "last_output", rename_all = "snake_case")]
pub enum LastOutputAdjustment {
    /// Even without the last output the remaining payments plus the
    /// smaller fee exceed the inputs by `uncovered_sats`: another
    /// input is the only way out.
    PaymentsExceedInputs { uncovered_sats: u64 },
    /// No Address payment exists; the rows list is empty for a
    /// reason.
    NoEligibleOutput,
}

/// The draft facts behind the last payment's end state: the sums,
/// and the fee at the door's selected milli-rate basis (ceil(rate x
/// size) through the one fee seam) over the size WITHOUT the last
/// output -- the removal's smaller draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalFacts {
    pub sum_inputs_sats: u64,
    /// The outputs' sum EXCLUDING the last payment itself.
    pub sum_other_outputs_sats: u64,
    pub fee_without_last_sats: u64,
}

/// This shortfall includes the smaller fee after removing the last
/// payment. Only the current balance establishes a payment deficit.
pub fn last_output_adjustment(facts: RemovalFacts) -> Option<LastOutputAdjustment> {
    // Signed i128 so a negative balance (the removal covers the
    // draft) rides the same arithmetic instead of saturating: every
    // term is a u64, so the sums fit.
    let after_removal = i128::from(facts.sum_other_outputs_sats)
        + i128::from(facts.fee_without_last_sats)
        - i128::from(facts.sum_inputs_sats);
    if after_removal > 0 {
        Some(LastOutputAdjustment::PaymentsExceedInputs {
            uncovered_sats: u64::try_from(after_removal)
                .expect("the uncovered remainder is positive here"),
        })
    } else {
        // The removal would balance (or leave room): the rows carry
        // the story, no end-state card.
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A 25-byte P2PKH scriptPubKey (the committed test vector's
    /// form): its floor is the engine's own minimal_non_dust value.
    fn p2pkh_script() -> ScriptBuf {
        ScriptBuf::from_hex("76a91411223344556677889900aabbccddeeff0011223388")
            .expect("a 25-byte P2PKH script")
    }

    /// A P2WPKH scriptPubKey (BIP 141): a witness program of the
    /// canonical form, carrying a LOWER dust floor than P2PKH.
    fn p2wpkh_script() -> ScriptBuf {
        ScriptBuf::from_hex("001411223344556677889900aabbccddeeff00112233")
            .expect("a 22-byte P2WPKH script")
    }

    fn eligible_at(index: u64, current_sats: u64, capacity_sats: u64) -> EligibleReduction {
        EligibleReduction {
            index,
            current_sats,
            capacity_sats,
        }
    }

    /// The end-state decision's facts fixture: named sums and the
    /// removal's smaller fee, so each test's numbers read as the case
    /// they prove.
    fn facts(
        sum_inputs_sats: u64,
        sum_other_outputs_sats: u64,
        fee_without_last_sats: u64,
    ) -> RemovalFacts {
        RemovalFacts {
            sum_inputs_sats,
            sum_other_outputs_sats,
            fee_without_last_sats,
        }
    }

    fn steps_of(plans: &[ReductionPlan]) -> Vec<Vec<(u64, u64)>> {
        plans
            .iter()
            .map(|plan| {
                plan.steps
                    .iter()
                    .map(|step| (step.index, step.proposed_sats))
                    .collect()
            })
            .collect()
    }

    /// The capacity reads each script's OWN floor from the engine:
    /// the same amount over P2PKH and P2WPKH gives different
    /// capacities, and an amount at or below the floor is not
    /// eligible at all. The floor values derive from the engine's
    /// minimal_non_dust (the provenance law), not hand constants.
    #[test]
    fn capacity_uses_each_scripts_own_dust_floor() {
        let p2pkh_floor = p2pkh_script().minimal_non_dust().to_sat();
        let p2wpkh_floor = p2wpkh_script().minimal_non_dust().to_sat();
        assert!(
            p2wpkh_floor < p2pkh_floor,
            "the fixture scripts' floors differ"
        );
        let p2pkh = eligible_capacity(0, 10_000, &p2pkh_script())
            .expect("the amount is far above the floor");
        let p2wpkh = eligible_capacity(1, 10_000, &p2wpkh_script())
            .expect("the amount is far above the floor");
        assert_eq!(p2pkh.capacity_sats, 10_000 - p2pkh_floor);
        assert_eq!(p2wpkh.capacity_sats, 10_000 - p2wpkh_floor);
        // At the floor exactly: nothing to give, not eligible.
        assert!(eligible_capacity(2, p2pkh_floor, &p2pkh_script()).is_none());
        // Below the floor: the same.
        assert!(eligible_capacity(3, p2pkh_floor - 1, &p2pkh_script()).is_none());
    }

    /// Two payments, no single one covers: each output is the
    /// starting point once, the fill consumes the remaining capacity
    /// in descending-capacity order, the final output takes only what
    /// remains necessary, and every step line reads in transaction
    /// order. Both plans reduce to exactly the shortfall.
    #[test]
    fn multi_output_plans_cover_the_shortfall_with_ordered_steps() {
        // Capacities 700 and 500 against a 900 shortfall: no single
        // payment covers, both starts complete.
        let eligible = vec![eligible_at(0, 1_246, 700), eligible_at(1, 1_046, 500)];
        let outcome = plan_reductions(900, &eligible);
        let plans = match outcome {
            ReductionOutcome::Plans(plans) => plans,
            other => panic!("expected plans, got {other:?}"),
        };
        assert_eq!(plans.len(), 2);
        // Start at output 0 (capacity 700): it gives its full 700,
        // output 1 covers the remaining 200.
        assert!(steps_of(&plans).contains(&vec![(0, 546), (1, 846)]));
        // Start at output 1 (capacity 500): it gives its full 500,
        // output 0 covers the remaining 400.
        assert!(steps_of(&plans).contains(&vec![(0, 846), (1, 546)]));
        for plan in &plans {
            // The steps are in transaction order.
            let indexes: Vec<u64> = plan.steps.iter().map(|step| step.index).collect();
            let mut sorted = indexes.clone();
            sorted.sort();
            assert_eq!(indexes, sorted);
            // The reductions sum to exactly the shortfall.
            let total: u64 = plan
                .steps
                .iter()
                .map(|step| step.current_sats - step.proposed_sats)
                .sum();
            assert_eq!(total, 900);
        }
    }

    /// The rank: fewest payments changed first, then the smallest
    /// maximum individual reduction, then transaction order. A plan
    /// spreading the reduction over more payments can still win when
    /// its largest single cut is smaller.
    #[test]
    fn the_rank_prefers_fewest_payments_then_the_smallest_maximum_cut() {
        // Capacities 700, 600, 100 against 800: starting at output 0
        // gives {0: 700, 1: 100} (max cut 700); starting at output 1
        // gives {1: 600, 0: 200} (max cut 600); starting at output 2
        // gives {2: 100, 0: 700} (max cut 700). All length two, so
        // the smallest maximum cut wins: output 1's plan first.
        let eligible = vec![
            eligible_at(0, 1_246, 700),
            eligible_at(1, 1_146, 600),
            eligible_at(2, 646, 100),
        ];
        let outcome = plan_reductions(800, &eligible);
        let plans = match outcome {
            ReductionOutcome::Plans(plans) => plans,
            other => panic!("expected plans, got {other:?}"),
        };
        let cuts: Vec<u64> = plans
            .iter()
            .map(|plan| {
                plan.steps
                    .iter()
                    .map(|step| step.current_sats - step.proposed_sats)
                    .max()
                    .expect("a plan has steps")
            })
            .collect();
        let mut sorted = cuts.clone();
        sorted.sort();
        assert_eq!(cuts, sorted, "the plans rank by ascending maximum cut");
        // The winner: output 1's start (its plan's largest single cut
        // is 600, the others' are 700).
        assert_eq!(steps_of(&plans)[0], vec![(0, 1_046), (1, 546)]);
    }

    /// Equal capacities make two starting points generate the SAME
    /// plan (each gives its full capacity); the duplicate is dropped
    /// and one plan survives.
    #[test]
    fn identical_plans_dedupe_to_one() {
        let eligible = vec![eligible_at(0, 1_046, 500), eligible_at(1, 1_046, 500)];
        let outcome = plan_reductions(1_000, &eligible);
        let plans = match outcome {
            ReductionOutcome::Plans(plans) => plans,
            other => panic!("expected plans, got {other:?}"),
        };
        assert_eq!(plans.len(), 1);
        assert_eq!(steps_of(&plans)[0], vec![(0, 546), (1, 546)]);
    }

    /// When even the maxed combination (every eligible payment at its
    /// dust floor) cannot cover the shortfall, the planner reports
    /// the uncovered remainder: what another input must supply.
    #[test]
    fn the_insufficient_case_names_the_uncovered_remainder() {
        let eligible = vec![eligible_at(0, 1_246, 700), eligible_at(1, 1_046, 500)];
        let outcome = plan_reductions(1_400, &eligible);
        assert_eq!(
            outcome,
            ReductionOutcome::Insufficient {
                uncovered_sats: 1_400 - 1_200
            }
        );
        // No eligible payment at all: the whole shortfall is
        // uncovered.
        let outcome = plan_reductions(300, &[]);
        assert_eq!(
            outcome,
            ReductionOutcome::Insufficient {
                uncovered_sats: 300
            }
        );
    }

    /// The cap: more distinct starting points than three still lists
    /// at most three plans, the ranked top three.
    #[test]
    fn the_plan_list_caps_at_three() {
        let eligible = vec![
            eligible_at(0, 5_000, 4_000),
            eligible_at(1, 4_000, 3_000),
            eligible_at(2, 3_000, 2_000),
            eligible_at(3, 2_000, 1_000),
        ];
        let outcome = plan_reductions(2_500, &eligible);
        let plans = match outcome {
            ReductionOutcome::Plans(plans) => plans,
            other => panic!("expected plans, got {other:?}"),
        };
        assert_eq!(plans.len(), 3);
    }

    // --- the last output's end states: the only outcomes the rows
    // cannot express ----------------------------------------------

    /// A removal that still leaves a shortfall names it: the
    /// payments alone plus the SMALLER fee exceed the inputs (the
    /// 300-sat fee drop cannot cover the 300-sat gap beyond it:
    /// 9,900 + 300 - 10,000 = 200). The honest end, no buttons.
    #[test]
    fn a_removal_that_still_leaves_a_shortfall_names_it() {
        assert_eq!(
            last_output_adjustment(facts(10_000, 9_900, 300)),
            Some(LastOutputAdjustment::PaymentsExceedInputs {
                uncovered_sats: 200
            })
        );
    }

    /// A removal that balances (or leaves room) is NO end-state
    /// card: the rows carry the story (the last row's own honest
    /// line). Covers the exact balance and the fee drop over-covering
    /// the gap.
    #[rstest]
    #[case::exact_balance(1_000, 900, 100)]
    // 900 + 100 - 1,000 = 0: the removal balances exactly.
    #[case::room_to_spare(1_000, 900, 66)]
    // 900 + 66 - 1,000 < 0: the removal leaves room.
    fn a_balancing_removal_is_no_end_state_card(
        #[case] sum_inputs_sats: u64,
        #[case] sum_other_outputs_sats: u64,
        #[case] fee_without_last_sats: u64,
    ) {
        assert_eq!(
            last_output_adjustment(facts(
                sum_inputs_sats,
                sum_other_outputs_sats,
                fee_without_last_sats
            )),
            None
        );
    }

    /// The shared floor seam: the same script the capacity planner
    /// reads reads the same floor (the fixtures' P2PKH and P2WPKH
    /// scripts, each at its own `minimal_non_dust`).
    #[test]
    fn the_floor_seam_reads_each_scripts_own_minimal_non_dust() {
        assert_eq!(
            dust_floor_sats(&p2pkh_script()),
            p2pkh_script().minimal_non_dust().to_sat()
        );
        assert_eq!(
            dust_floor_sats(&p2wpkh_script()),
            p2wpkh_script().minimal_non_dust().to_sat()
        );
    }
}
