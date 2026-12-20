//! BIP 125 opt-in full replace-by-fee analysis as pure functions.
//!
//! - Inputs are plain data (outpoints, sequences, fees, sizes): the CLI
//!   layer builds them from parsed transactions and its mempool view; this
//!   module never touches transaction bytes.
//! - Signal detection covers both BIP 125 signaling paths: the reserved
//!   explicit signal value and the legacy path (any sequence below the
//!   non-signal boundary).
//! - Every rule returns typed failures (`RbfRuleFailure`), never bools: one
//!   variant per rule, each carrying exactly its own evidence, so adding a
//!   rule forces every consumer to decide.
//! - All fee arithmetic runs in u128 so overflow is unrepresentable: a fee
//!   sum and a policy-rate-times-vsize product are u64-scale quantities
//!   whose products and sums fit u128 with a wide margin.

use bitcoin::{Amount, OutPoint, Sequence, Txid};
use core::num::NonZeroU64;
use std::collections::BTreeSet;

/// The explicit RBF signaling value BIP 125 reserves (sequence 0xfffffffd).
///
/// The engine carries the same value as `Sequence::ENABLE_RBF_NO_LOCKTIME`;
/// the local name states the BIP 125 reading (explicit signaling) rather
/// than the engine's BIP 68 composite one.
const EXPLICIT_SIGNAL_SEQUENCE: Sequence = Sequence(0xFFFF_FFFD);

/// BIP 125's fixed anti-DoS bound: a replacement event may replace at most
/// 100 transactions in the mempool.
pub const MAX_REPLACED_TRANSACTIONS: usize = 100;

/// Bitcoin Core's default incremental relay fee (`src/policy/policy.h`,
/// `DEFAULT_INCREMENTAL_RELAY_FEE` of 1000 sat/kvB): one satoshi per vbyte,
/// the extra rate a replacement must add to pay for its own bandwidth
/// (BIP 125).
pub const DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE: u64 = 1;

/// One input of a plain-data transaction: the outpoint it spends and its
/// sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RbfInput {
    /// The unspent output this input spends.
    pub previous_output: OutPoint,
    /// The input's sequence, which may signal replaceability (BIP 125).
    pub sequence: Sequence,
}

/// A plain-data transaction view for RBF analysis.
///
/// The CLI builds this from a parsed transaction (txid, inputs, fee from
/// the supplied prevout values, vsize from the engine) plus its mempool
/// view; nothing here parses bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbfTransaction {
    /// The transaction's txid, naming it in verdicts.
    pub txid: Txid,
    /// Inputs, in transaction order.
    pub inputs: Vec<RbfInput>,
    /// Fee in satoshis (an `Amount` is unsigned, so a negative fee is
    /// unrepresentable).
    pub fee: Amount,
    /// Virtual size in vbytes; nonzero by type, so division by zero is
    /// unrepresentable.
    pub vsize: NonZeroU64,
}

impl RbfTransaction {
    /// This transaction's replaceability signal (BIP 125): explicit when
    /// any input carries the reserved signal value, legacy when any other
    /// input is below the non-signal boundary (explicit wins when both
    /// appear). The signaling predicate itself is the engine's
    /// `Sequence::is_rbf`.
    pub fn replaceability_signal(&self) -> ReplaceabilitySignal {
        let signaling: Vec<Sequence> = self
            .inputs
            .iter()
            .map(|input| input.sequence)
            .filter(|sequence| sequence.is_rbf())
            .collect();
        if signaling.contains(&EXPLICIT_SIGNAL_SEQUENCE) {
            ReplaceabilitySignal::Signaled {
                path: SignalPath::Explicit,
            }
        } else if !signaling.is_empty() {
            ReplaceabilitySignal::Signaled {
                path: SignalPath::Legacy,
            }
        } else {
            ReplaceabilitySignal::NotSignaled
        }
    }
}

/// A transaction's replaceability signal, per BIP 125.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceabilitySignal {
    /// At least one input signals replaceability.
    Signaled {
        /// Which signaling path detected it.
        path: SignalPath,
    },
    /// No input signals; the transaction does not opt in to replacement.
    NotSignaled,
}

/// The BIP 125 signaling path a detection took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalPath {
    /// The reserved explicit signal value (sequence 0xfffffffd).
    Explicit,
    /// Any other signaling sequence: the legacy path, where every sequence
    /// below the non-signal boundary signals (the pre-BIP-125 convention).
    Legacy,
}

/// One failed BIP 125 replacement rule, with that rule's evidence.
///
/// One variant per rule; every consumer matches exhaustively, so a rule
/// added to the check set fails the build until each consumer decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbfRuleFailure {
    /// BIP 125 signaling: every replaced transaction must signal
    /// replaceability (direct detection only; see the module TODO).
    ReplacedTxNotSignaled {
        /// The txids of the replaced transactions that did not signal.
        txids: Vec<Txid>,
    },
    /// The replacement replaces nothing: an empty replaced set is not a
    /// replacement event.
    NoConflicts,
    /// Absolute fee: the candidate must pay strictly more than the replaced
    /// transactions' combined fee.
    AbsoluteFee {
        /// The candidate's fee in satoshis.
        candidate_fee_sat: u128,
        /// The smallest qualifying fee: the combined replaced fee plus one
        /// satoshi.
        minimum_fee_sat: u128,
    },
    /// Fee rate: the candidate must also cover its own bandwidth at the
    /// incremental relay fee, on top of the replaced fees.
    FeeRate {
        /// The candidate's fee in satoshis.
        candidate_fee_sat: u128,
        /// The smallest qualifying fee: the combined replaced fee plus the
        /// incremental relay fee times the candidate's vsize.
        minimum_fee_sat: u128,
    },
    /// Conflict count: at most `max` transactions may be replaced in one
    /// event (BIP 125's anti-DoS bound).
    ConflictCount {
        /// How many transactions the event replaces.
        count: usize,
        /// The BIP 125 bound.
        max: usize,
    },
    /// New unconfirmed inputs: every candidate input must be spent by a
    /// replaced transaction or be confirmed.
    NewUnconfirmedInputs {
        /// The candidate inputs that satisfy neither condition.
        outpoints: Vec<OutPoint>,
    },
}

/// The BIP 125 decision for one replacement event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbfVerdict {
    /// Every rule passes; the replacement is valid per BIP 125.
    Allowed,
    /// At least one rule fails; every failure is reported, in rule order.
    Rejected {
        /// The failed rules with their evidence.
        failures: Vec<RbfRuleFailure>,
    },
}

// TODO(rbf-inheritance):
// - Reason: BIP 125 also grants replaceability through inheritance (an
//   unconfirmed child of a signaling transaction is replaceable), but that
//   detection needs mempool ancestry this plain-data shape does not carry;
//   guessing it here would fabricate policy decisions.
// - Plan: when the CLI wires this, accept the caller-verified inherited-
//   signaling txids as an additional input and treat them as signaled.

/// The full BIP 125 replacement check over plain data.
///
/// `confirmed_outpoints` carries the caller's knowledge of which outpoints
/// are already confirmed; a candidate input that is neither confirmed nor
/// spent by a replaced transaction is a new unconfirmed input. The strict
/// direction is deliberate: an outpoint with unknown state counts as
/// unconfirmed, so missing knowledge rejects, never allows.
///
/// `incremental_relay_fee_sat_per_vbyte` is the node's incremental relay
/// fee in whole satoshis per vbyte (see the default constant); the rule
/// arithmetic is exact integers with no rounding.
///
/// Pure function.
pub fn check_replacement(
    candidate: &RbfTransaction,
    replaced: &[RbfTransaction],
    confirmed_outpoints: &BTreeSet<OutPoint>,
    incremental_relay_fee_sat_per_vbyte: u64,
) -> RbfVerdict {
    let mut failures = Vec::new();

    let mut not_signaled = Vec::new();
    for tx in replaced {
        match tx.replaceability_signal() {
            ReplaceabilitySignal::Signaled { path: _ } => {}
            ReplaceabilitySignal::NotSignaled => not_signaled.push(tx.txid),
        }
    }
    if !not_signaled.is_empty() {
        failures.push(RbfRuleFailure::ReplacedTxNotSignaled {
            txids: not_signaled,
        });
    }

    if replaced.is_empty() {
        failures.push(RbfRuleFailure::NoConflicts);
    }

    if replaced.len() > MAX_REPLACED_TRANSACTIONS {
        failures.push(RbfRuleFailure::ConflictCount {
            count: replaced.len(),
            max: MAX_REPLACED_TRANSACTIONS,
        });
    }

    let replaced_fee_sat: u128 = replaced.iter().map(|tx| u128::from(tx.fee.to_sat())).sum();
    // The fee rules compare against the replaced transactions' combined
    // fee; with an empty replaced set there is no baseline and the event
    // fails on the conflicts rule alone.
    if !replaced.is_empty() {
        let candidate_fee_sat = u128::from(candidate.fee.to_sat());
        let candidate_vsize = u128::from(candidate.vsize.get());
        let bandwidth_fee_sat = u128::from(incremental_relay_fee_sat_per_vbyte) * candidate_vsize;
        if candidate_fee_sat <= replaced_fee_sat {
            failures.push(RbfRuleFailure::AbsoluteFee {
                candidate_fee_sat,
                minimum_fee_sat: replaced_fee_sat + 1,
            });
        }
        if candidate_fee_sat < replaced_fee_sat + bandwidth_fee_sat {
            failures.push(RbfRuleFailure::FeeRate {
                candidate_fee_sat,
                minimum_fee_sat: replaced_fee_sat + bandwidth_fee_sat,
            });
        }
    }

    let spent_by_replaced: BTreeSet<OutPoint> = replaced
        .iter()
        .flat_map(|tx| tx.inputs.iter().map(|input| input.previous_output))
        .collect();
    let new_unconfirmed: BTreeSet<OutPoint> = if replaced.is_empty() {
        // No replaced transactions means no replacement event and no
        // baseline for the input rule; the conflicts failure says it all.
        BTreeSet::new()
    } else {
        candidate
            .inputs
            .iter()
            .map(|input| input.previous_output)
            .filter(|outpoint| {
                !spent_by_replaced.contains(outpoint) && !confirmed_outpoints.contains(outpoint)
            })
            .collect()
    };
    if !new_unconfirmed.is_empty() {
        failures.push(RbfRuleFailure::NewUnconfirmedInputs {
            outpoints: new_unconfirmed.into_iter().collect(),
        });
    }

    if failures.is_empty() {
        RbfVerdict::Allowed
    } else {
        RbfVerdict::Rejected { failures }
    }
}

#[cfg(test)]
mod tests;
