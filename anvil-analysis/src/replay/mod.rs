//! Cross-chain replay exposure analysis (spec section 15, BTC/XBT).
//!
//! - Two transactions that spend the same outpoints are in a replay
//!   relationship on any two chains that share the UTXO set: a signature
//!   valid on one chain is valid on the other, so the second transaction
//!   can be rebroadcast to the first chain.
//! - The replay mark (the zero-value OP_RETURN output of the replay-mark
//!   seam) is the structural change that can break that relationship. Its
//!   presence is detected through the OP_RETURN seam's own construction,
//!   never re-implemented here.
//! - Verdicts are STRUCTURAL facts only. Whether the mark actually
//!   invalidates a transaction on the restrictive chain is a chain-rule
//!   question this offline analysis does not answer: the report names the
//!   profile pair, and no replay-protection claim is made until the
//!   chain-restriction rules are verified against pinned reference node
//!   implementations (docs/CHAIN_PROFILES.md, spec section 15).

use anvil_chain::ChainProfile;
use anvil_core::{REPLAY_MARK_DEFAULT_PAYLOAD, ScriptClass, classify, op_return_output};
use bitcoin::{Amount, OutPoint, Transaction, TxOut};
use std::collections::BTreeSet;

/// The replay analysis verdict for a transaction pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// The two transactions share no outpoints: independent spends, no
    /// replay relationship between them.
    Distinct,
    /// The two transactions are the same transaction (same txid): the same
    /// bytes on both chains, so rebroadcasting is a no-op.
    SameTx,
    /// Shared outpoints and the candidate carries no zero-value OP_RETURN
    /// mark: a signature valid on one chain replays on the other.
    ReplayablePair,
    /// Shared outpoints and the candidate carries at least one zero-value
    /// OP_RETURN mark. STRUCTURAL ONLY: this names the mark's presence; the
    /// chain-restriction effect that makes the pair unreplayable is a
    /// separate, unverified claim (see the module docs).
    Marked {
        /// Which marks the candidate carries.
        coverage: MarkCoverage,
    },
}

/// The candidate transaction's zero-value OP_RETURN marks, counted by
/// payload. A nonzero-value OP_RETURN is never a mark: it burns satoshis
/// instead of carrying the mark at zero cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkCoverage {
    /// Zero-value OP_RETURN outputs carrying the canonical mark payload.
    pub canonical_marks: usize,
    /// Zero-value OP_RETURN outputs carrying any other payload.
    pub other_marks: usize,
}

/// How the two transactions' output lists relate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputsRelation {
    /// Identical outputs in identical order.
    Identical,
    /// The candidate is the original's output list with outputs appended,
    /// common prefix preserved; each appended output is classified. This is
    /// the replay-mark recipe's shape: the same outputs plus the mark.
    Appended {
        /// The appended outputs in order.
        appended: Vec<AppendedOutput>,
    },
    /// Any other difference: reordered, removed, or modified outputs.
    Changed,
}

/// One appended output's shape, for the replay report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendedOutput {
    /// The canonical zero-value OP_RETURN replay mark.
    CanonicalMark,
    /// A zero-value OP_RETURN that is not the canonical mark.
    OtherOpReturn,
    /// Any other output, including a nonzero-value OP_RETURN.
    Other,
}

/// The replay exposure report: what the pair shares, how their outputs
/// differ, and the structural verdict. The CLI renders this; the profiles
/// name the compared chains and carry no verified rule data yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayExposure {
    /// The profile the first transaction belongs to.
    pub first_profile: ChainProfile,
    /// The profile the second (candidate) transaction belongs to.
    pub second_profile: ChainProfile,
    /// The outpoints both transactions spend, sorted and deduplicated.
    pub shared_outpoints: Vec<OutPoint>,
    /// How the output lists relate.
    pub outputs_relation: OutputsRelation,
    /// The structural verdict.
    pub verdict: ReplayVerdict,
}

/// The replay exposure of `second` (the candidate) against `first`, as seen
/// from the two named chain profiles.
///
/// Verdict precedence: txid equality (`SameTx`) first, since identical
/// bytes are one transaction on both chains; then shared outpoints
/// (`Distinct` when none); then the candidate's mark presence (`Marked`)
/// against the no-mark fallback (`ReplayablePair`).
///
/// Pure function.
pub fn replay_exposure(
    first: &Transaction,
    second: &Transaction,
    first_profile: ChainProfile,
    second_profile: ChainProfile,
) -> ReplayExposure {
    let shared_outpoints = shared_outpoints(first, second);
    if first.compute_txid() == second.compute_txid() {
        // Same txid proves the output lists identical (the txid commits to
        // them), so the relation is a fact, not a computation.
        return ReplayExposure {
            first_profile,
            second_profile,
            shared_outpoints,
            outputs_relation: OutputsRelation::Identical,
            verdict: ReplayVerdict::SameTx,
        };
    }
    if shared_outpoints.is_empty() {
        // No shared outpoint: independent spends, no replay relationship.
        return ReplayExposure {
            first_profile,
            second_profile,
            shared_outpoints,
            outputs_relation: outputs_relation(first, second),
            verdict: ReplayVerdict::Distinct,
        };
    }
    let outputs_relation = outputs_relation(first, second);
    let verdict = match mark_coverage(second) {
        Some(coverage) => ReplayVerdict::Marked { coverage },
        None => ReplayVerdict::ReplayablePair,
    };
    ReplayExposure {
        first_profile,
        second_profile,
        shared_outpoints,
        outputs_relation,
        verdict,
    }
}

/// The outpoints both transactions spend, sorted and deduplicated.
fn shared_outpoints(first: &Transaction, second: &Transaction) -> Vec<OutPoint> {
    let first_set: BTreeSet<OutPoint> = first
        .input
        .iter()
        .map(|input| input.previous_output)
        .collect();
    let second_set: BTreeSet<OutPoint> = second
        .input
        .iter()
        .map(|input| input.previous_output)
        .collect();
    first_set.intersection(&second_set).copied().collect()
}

/// How the two output lists relate: identical, prefix-plus-appended, or
/// changed.
fn outputs_relation(first: &Transaction, second: &Transaction) -> OutputsRelation {
    let first_outputs = &first.output;
    let second_outputs = &second.output;
    if first_outputs == second_outputs {
        return OutputsRelation::Identical;
    }
    // zip stops at the shorter list, so all() is exactly the common-prefix
    // test, with no indexing and no panic path.
    let is_prefix = first_outputs.len() < second_outputs.len()
        && first_outputs
            .iter()
            .zip(second_outputs.iter())
            .all(|(original, candidate)| original == candidate);
    if is_prefix {
        let canonical_mark = canonical_mark_output();
        let appended: Vec<AppendedOutput> = second_outputs
            .iter()
            .skip(first_outputs.len())
            .map(|txout| appended_output(txout, &canonical_mark))
            .collect();
        return OutputsRelation::Appended { appended };
    }
    OutputsRelation::Changed
}

/// The candidate's zero-value OP_RETURN marks; `None` when it carries none.
fn mark_coverage(candidate: &Transaction) -> Option<MarkCoverage> {
    let canonical_mark = canonical_mark_output();
    let mut coverage = MarkCoverage {
        canonical_marks: 0,
        other_marks: 0,
    };
    for txout in &candidate.output {
        match mark_of(txout, &canonical_mark) {
            Some(MarkKind::Canonical) => coverage.canonical_marks += 1,
            Some(MarkKind::Other) => coverage.other_marks += 1,
            None => {}
        }
    }
    if coverage.canonical_marks == 0 && coverage.other_marks == 0 {
        None
    } else {
        Some(coverage)
    }
}

/// One output's mark shape, if it is a zero-value OP_RETURN mark.
enum MarkKind {
    /// The canonical mark payload.
    Canonical,
    /// A zero-value OP_RETURN with any other payload.
    Other,
}

fn mark_of(txout: &TxOut, canonical_mark: &TxOut) -> Option<MarkKind> {
    // The mark recipe's shape: zero value, OP_RETURN script. A nonzero-value
    // OP_RETURN burns satoshis and is not a mark.
    if txout.value != Amount::ZERO || classify(&txout.script_pubkey) != ScriptClass::OpReturn {
        return None;
    }
    if txout == canonical_mark {
        Some(MarkKind::Canonical)
    } else {
        Some(MarkKind::Other)
    }
}

fn appended_output(txout: &TxOut, canonical_mark: &TxOut) -> AppendedOutput {
    match mark_of(txout, canonical_mark) {
        Some(MarkKind::Canonical) => AppendedOutput::CanonicalMark,
        Some(MarkKind::Other) => AppendedOutput::OtherOpReturn,
        None => AppendedOutput::Other,
    }
}

/// The canonical mark output, built once per analysis through the OP_RETURN
/// seam's own constructor.
fn canonical_mark_output() -> TxOut {
    let (output, _) = op_return_output(&REPLAY_MARK_DEFAULT_PAYLOAD, Amount::ZERO)
        // The canonical payload is 81 bytes, far below the seam's 255-byte
        // push cap, so construction cannot fail.
        .expect("canonical replay mark payload builds");
    output
}

#[cfg(test)]
mod tests;
