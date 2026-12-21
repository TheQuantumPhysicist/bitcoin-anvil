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
//! - The chain-restriction verdict implements the XBT profile's verified
//!   output-size restriction (Bitcoin Knots PR #359, `CheckOutputSizes`)
//!   exactly as the reference source does: the mark's 84-byte script
//!   exceeds XBT's 83-byte OP_RETURN consensus cap, so a marked
//!   transaction is consensus-invalid on XBT while on Bitcoin the same
//!   size is at most a standardness question. That is the evidence-backed
//!   restrictive-side half of the recipe.
//! - One limit of the analysis stays: whether a transaction's INPUTS exist
//!   on a chain is not decodable locally (it needs the chain's UTXO/tx
//!   data), so "the coin exists on both chains" is the caller's evidence,
//!   never this analysis's output. The report also stays silent on relay
//!   policy: a verdict of no consensus violation is not a claim that any
//!   node will relay or mine the transaction.

use anvil_chain::{ChainProfile, OutputSizeLimit};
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
    /// OP_RETURN mark. STRUCTURAL: this names the mark's presence; the
    /// mark's restrictive-side effect is the report's per-profile
    /// chain-rule verdicts (for an XBT counterpart, the 84-byte canonical
    /// mark is consensus-invalid there).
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

/// A transaction's verdict under a profile's chain-specific consensus
/// restrictions (spec section 15: whether a transaction violates
/// chain-specific consensus rules). Exhaustive, so a new restriction on a
/// profile must decide at every consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainRuleVerdict {
    /// The transaction violates the XBT profile's output-size restriction
    /// (the Knots reference's `CheckOutputSizes`, bitcoinknots/bitcoin PR
    /// #359): consensus-invalid on XBT, so it cannot confirm there. Today
    /// exactly one verified chain restriction exists (XBT's), and the
    /// variant names it; a second restricted profile adds its own variant.
    XbtRestrictionViolated {
        /// Index of the first violating output.
        output_index: usize,
        /// The violating scriptPubKey's full size in bytes, opcode and
        /// push framing included.
        size: usize,
        /// The limit it exceeds: 34 bytes, or 83 for OP_RETURN outputs.
        limit: usize,
    },
    /// No chain-specific consensus restriction rejects the transaction.
    /// Not a relay-policy claim: standardness is never consensus.
    Satisfied,
}

/// The replay exposure report: what the pair shares, how their outputs
/// differ, the structural verdict, and each side's chain-restriction
/// verdict. The CLI renders this; the profiles name the compared chains
/// and carry the profile data the chain-rule verdicts read.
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
    /// The first transaction's verdict under the first profile's
    /// chain-specific consensus restrictions; `Satisfied` on the
    /// Bitcoin-family profiles, which carry no such restriction.
    pub first_profile_rule_verdict: ChainRuleVerdict,
    /// The second (candidate) transaction's verdict under the second
    /// profile's chain-specific consensus restrictions; for a marked
    /// candidate against XBT this names the consensus violation that
    /// keeps the mark off that chain.
    pub second_profile_rule_verdict: ChainRuleVerdict,
}

/// The replay exposure of `second` (the candidate) against `first`, as seen
/// from the two named chain profiles.
///
/// Verdict precedence: txid equality (`SameTx`) first, since identical
/// bytes are one transaction on both chains; then shared outpoints
/// (`Distinct` when none); then the candidate's mark presence (`Marked`)
/// against the no-mark fallback (`ReplayablePair`). The per-profile
/// chain-restriction verdicts ride every report: they are per-transaction
/// facts, independent of the pair verdict.
///
/// Pure function.
pub fn replay_exposure(
    first: &Transaction,
    second: &Transaction,
    first_profile: ChainProfile,
    second_profile: ChainProfile,
) -> ReplayExposure {
    let shared_outpoints = shared_outpoints(first, second);
    let first_profile_rule_verdict = chain_rule_verdict(first, first_profile);
    let second_profile_rule_verdict = chain_rule_verdict(second, second_profile);
    if first.compute_txid() == second.compute_txid() {
        // Same txid proves the output lists identical (the txid commits to
        // them), so the relation is a fact, not a computation.
        return ReplayExposure {
            first_profile,
            second_profile,
            shared_outpoints,
            outputs_relation: OutputsRelation::Identical,
            verdict: ReplayVerdict::SameTx,
            first_profile_rule_verdict,
            second_profile_rule_verdict,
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
            first_profile_rule_verdict,
            second_profile_rule_verdict,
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
        first_profile_rule_verdict,
        second_profile_rule_verdict,
    }
}

/// The transaction's verdict under `profile`'s chain-specific consensus
/// restrictions. Profiles without such a restriction are `Satisfied` by
/// definition, not by check.
///
/// Pure function.
pub fn chain_rule_verdict(tx: &Transaction, profile: ChainProfile) -> ChainRuleVerdict {
    match profile.consensus_rules().output_size_limit {
        Some(limit) => check_output_sizes(tx, limit),
        None => ChainRuleVerdict::Satisfied,
    }
}

/// The OP_RETURN opcode byte, the classifier byte of the restriction.
const OP_RETURN_OPCODE: u8 = bitcoin::opcodes::all::OP_RETURN.to_u8();

/// Transcription of the Knots reference's `CheckOutputSizes`
/// (bitcoinknots/bitcoin PR #359, tx_verify.cpp, over consensus.h's
/// `MAX_OUTPUT_SCRIPT_SIZE`/`MAX_OUTPUT_DATA_SIZE`): every output's
/// scriptPubKey is at most `max_output_script_size` bytes except OP_RETURN
/// outputs at most `max_output_data_size`; an empty script carries no byte
/// to classify and passes; OP_RETURN is decided by the FIRST script byte
/// alone (the opcode byte, so a push merely FRAMING the OP_RETURN value is
/// not an OP_RETURN script); the compared size is the FULL scriptPubKey
/// length. The first violating output names the verdict, mirroring the
/// reference's `bad-txns-vout-script-toolarge` refusal.
fn check_output_sizes(tx: &Transaction, limit: OutputSizeLimit) -> ChainRuleVerdict {
    for (output_index, output) in tx.output.iter().enumerate() {
        let script = output.script_pubkey.as_bytes();
        let Some(&first_byte) = script.first() else {
            continue;
        };
        let max_size = if first_byte == OP_RETURN_OPCODE {
            limit.max_output_data_size
        } else {
            limit.max_output_script_size
        };
        if script.len() > max_size {
            return ChainRuleVerdict::XbtRestrictionViolated {
                output_index,
                size: script.len(),
                limit: max_size,
            };
        }
    }
    ChainRuleVerdict::Satisfied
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
