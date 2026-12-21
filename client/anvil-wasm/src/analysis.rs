//! Analysis surfaces over `anvil-analysis` + `anvil-core`'s fee seam:
//! BIP 125 replacement checks, CPFP package arithmetic, and
//! cross-chain replay exposure. Verdicts are typed enums carrying
//! their own evidence; the report formation renders them with the
//! consensus/relay-policy/unknown distinctions D-2-5 requires.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::parse_tx_hex;
use crate::tx::money_text;
use anvil_analysis::{
    LiftRequirement, Package, PackageTx, RbfRuleFailure, RbfTransaction, RbfVerdict, ReplayVerdict,
    check_replacement, effective_fee_rate, lift_requirement, replay_exposure,
};
use anvil_chain::ChainProfile;
use bitcoin::Amount;
use serde::{Deserialize, Serialize};

/// A transaction for the RBF analysis: the engine's `RbfTransaction`
/// is built from the parsed tx plus its fee and vsize, both of which
/// come from `anvil-core`'s own decode/fee seams (no parallel
/// arithmetic here).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RbfTxSpec {
    pub tx_hex: String,
}

fn rbf_transaction(
    spec: &RbfTxSpec,
    prevout_values_sats: &[Option<u64>],
) -> Result<RbfTransaction, WasmError> {
    let tx = parse_tx_hex(&spec.tx_hex)?;
    let prevouts: Vec<Option<Amount>> = prevout_values_sats
        .iter()
        .map(|value| value.map(Amount::from_sat))
        .collect();
    let estimate = anvil_core::fee(&tx, &prevouts).map_err(WasmError::rejected)?;
    let decode = anvil_core::decode_hex(&spec.tx_hex).map_err(WasmError::rejected)?;
    let fee_sat = match &estimate {
        anvil_core::FeeEstimate::Exact(amount) => amount.to_sat(),
        // The RBF fee rules are UNDECIDABLE without full fee
        // knowledge; the engine's verdict carries that refusal, so the
        // transaction object still needs a representable fee.
        anvil_core::FeeEstimate::Unknown { missing_count } => {
            return Err(WasmError::msg(format!(
                "the fee is unknown because {missing_count} input(s) lack their value; supply every input's exact previous output value"
            )));
        }
    };
    let vsize = crate::support::widen(decode.vsize);
    Ok(RbfTransaction {
        txid: tx.compute_txid(),
        inputs: tx
            .input
            .iter()
            .map(|input| anvil_analysis::RbfInput {
                previous_output: input.previous_output,
                sequence: input.sequence,
            })
            .collect(),
        fee: Amount::from_sat(fee_sat),
        vsize: std::num::NonZeroU64::new(vsize)
            .ok_or_else(|| WasmError::msg("a decoded transaction's vsize is never zero"))?,
    })
}

/// Arguments of the RBF replacement check, mirroring the CLI's
/// `anvil tx rbf-check` surface.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RbfCheckArgs {
    /// The candidate replacement.
    pub candidate: RbfTxSpec,
    /// The candidate's prevout values (all inputs).
    pub candidate_prevout_values_sats: Vec<Option<u64>>,
    /// The transactions the candidate replaces.
    pub replaced: Vec<RbfTxSpec>,
    /// Prevout values for the replaced transactions, per transaction.
    pub replaced_prevout_values_sats: Vec<Vec<Option<u64>>>,
    /// Outpoints known to be confirmed, `TXID:VOUT` form.
    pub confirmed_outpoints: Vec<String>,
    /// The incremental relay fee in whole sats/vbyte (Core default 1).
    pub incremental_relay_fee_sat_per_vbyte: u64,
}

fn parse_outpoint(text: &str) -> Result<bitcoin::OutPoint, WasmError> {
    text.parse()
        .map_err(|_| WasmError::msg(format!("outpoint {text:?} is not TXID:VOUT")))
}

// --- typed doors -----------------------------------------------------------

/// The BIP 125 replacement verdict for a candidate over named
/// transactions.
pub fn analysis_rbf_typed(args: &RbfCheckArgs) -> Result<RbfVerdict, WasmError> {
    let candidate = rbf_transaction(&args.candidate, &args.candidate_prevout_values_sats)?;
    let replaced: Result<Vec<RbfTransaction>, WasmError> = args
        .replaced
        .iter()
        .zip(&args.replaced_prevout_values_sats)
        .map(|(spec, values)| rbf_transaction(spec, values))
        .collect();
    let confirmed: Result<std::collections::BTreeSet<bitcoin::OutPoint>, WasmError> = args
        .confirmed_outpoints
        .iter()
        .map(|text| parse_outpoint(text))
        .collect();
    Ok(check_replacement(
        &candidate,
        &replaced?,
        &confirmed?,
        args.incremental_relay_fee_sat_per_vbyte,
    ))
}

/// A CPFP package member: a transaction plus its fee (computed from
/// its own prevout values by the same seams).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PackageTxSpec {
    pub tx_hex: String,
    pub prevout_values_sats: Vec<Option<u64>>,
}

fn package_tx(spec: &PackageTxSpec) -> Result<PackageTx, WasmError> {
    let tx = parse_tx_hex(&spec.tx_hex)?;
    let prevouts: Vec<Option<Amount>> = spec
        .prevout_values_sats
        .iter()
        .map(|value| value.map(Amount::from_sat))
        .collect();
    let estimate = anvil_core::fee(&tx, &prevouts).map_err(WasmError::rejected)?;
    let decode = anvil_core::decode_hex(&spec.tx_hex).map_err(WasmError::rejected)?;
    let fee_sat = match &estimate {
        anvil_core::FeeEstimate::Exact(amount) => amount.to_sat(),
        anvil_core::FeeEstimate::Unknown { missing_count } => {
            return Err(WasmError::msg(format!(
                "the fee is unknown because {missing_count} input(s) lack their value; supply every input's exact previous output value"
            )));
        }
    };
    let vsize = crate::support::widen(decode.vsize);
    Ok(PackageTx {
        fee: Amount::from_sat(fee_sat),
        vsize: std::num::NonZeroU64::new(vsize)
            .ok_or_else(|| WasmError::msg("a decoded transaction's vsize is never zero"))?,
    })
}

/// The CPFP verdict: the package's effective rate and the sponsor
/// side's exact lift requirement for the target rate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CpfpView {
    pub effective_fee_sat: u64,
    pub effective_vsize: u64,
    pub effective_rate_sat_per_vbyte: u64,
    /// Already at target, or the exact additional fee needed.
    pub lift: LiftView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "lift", rename_all = "snake_case")]
pub enum LiftView {
    AlreadyAtTarget,
    Requires { additional_fee_sats: u128 },
}

/// The replay exposure view: structural facts plus both chains' rule
/// verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplayView {
    pub shared_outpoints: Vec<String>,
    pub verdict: String,
}

fn chain_rule_sentence(verdict: &anvil_analysis::ChainRuleVerdict) -> String {
    match verdict {
        anvil_analysis::ChainRuleVerdict::Satisfied => "no chain-rule restriction violated".into(),
        anvil_analysis::ChainRuleVerdict::XbtRestrictionViolated {
            output_index,
            size,
            limit,
        } => format!(
            "output {output_index} ({size} bytes) exceeds this chain's OP_RETURN limit ({limit} bytes)"
        ),
    }
}

fn failure_sentence(failure: &RbfRuleFailure) -> String {
    match failure {
        RbfRuleFailure::ReplacedTxNotSignaled { txids } => format!(
            "{} does not signal replaceability (BIP 125 rule 1)",
            txids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        RbfRuleFailure::NoConflicts => {
            "the candidate replaces nothing: BIP 125 needs at least one conflicting transaction"
                .into()
        }
        RbfRuleFailure::AbsoluteFee {
            candidate_fee_sat,
            minimum_fee_sat,
        } => format!(
            "the candidate's fee ({} sats) is below the required minimum ({} sats): BIP 125 rule 3",
            candidate_fee_sat, minimum_fee_sat
        ),
        RbfRuleFailure::FeeRate {
            candidate_fee_sat,
            minimum_fee_sat,
        } => format!(
            "the candidate's fee rate ({} sats over its vsize) is below the required minimum ({} sats): BIP 125 rule 4",
            candidate_fee_sat, minimum_fee_sat
        ),
        RbfRuleFailure::ConflictCount { count, max } => {
            format!(
                "{count} conflicts exceed the {max}-transaction replacement limit: BIP 125 rule 2"
            )
        }
        RbfRuleFailure::NewUnconfirmedInputs { outpoints } => format!(
            "the candidate spends unconfirmed inputs no replaced transaction spends: {} (BIP 125 rule 5)",
            outpoints
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

// --- typed doors (continued) -----------------------------------------------

/// The CPFP verdict for a child-pays-parent package.
pub fn analysis_cpfp_typed(
    child: &PackageTxSpec,
    parents: &[PackageTxSpec],
    target_sat_per_vbyte: u64,
) -> Result<CpfpView, WasmError> {
    let child_tx = package_tx(child)?;
    let parent_txs: Vec<PackageTx> = parents.iter().map(package_tx).collect::<Result<_, _>>()?;
    // The report's totals rows: the same member fees the engine is
    // about to validate and sum, summed here for display (the engine's
    // totals() is private; this is the display copy of the same addends,
    // not a second arithmetic decision).
    let mut members = vec![child_tx];
    members.extend(parent_txs.iter().copied());
    let package = Package::ChildPaysParents {
        child: child_tx,
        parents: parent_txs,
    };
    let rate = effective_fee_rate(&package).map_err(WasmError::rejected)?;
    let lift = lift_requirement(&package, target_sat_per_vbyte).map_err(WasmError::rejected)?;
    let mut fee_sat = 0u128;
    let mut vsize = 0u128;
    for member in &members {
        fee_sat += u128::from(member.fee.to_sat());
        vsize += u128::from(member.vsize.get());
    }
    let fee_sat = u64::try_from(fee_sat)
        .map_err(|_| WasmError::msg("package fee exceeds u64; reject rather than truncate"))?;
    let vsize = u64::try_from(vsize)
        .map_err(|_| WasmError::msg("package vsize exceeds u64; reject rather than truncate"))?;
    Ok(CpfpView {
        effective_fee_sat: fee_sat,
        effective_vsize: vsize,
        effective_rate_sat_per_vbyte: rate.sat_per_vbyte_floor(),
        lift: match lift {
            LiftRequirement::AlreadyAtTarget => LiftView::AlreadyAtTarget,
            LiftRequirement::Requires { additional_fee_sat } => LiftView::Requires {
                additional_fee_sats: additional_fee_sat,
            },
        },
    })
}

/// The replay exposure of two transactions under two profiles.
pub fn analysis_replay_typed(
    tx_hex_a: &str,
    profile_a: ChainProfile,
    tx_hex_b: &str,
    profile_b: ChainProfile,
) -> Result<anvil_analysis::ReplayExposure, WasmError> {
    let a = parse_tx_hex(tx_hex_a)?;
    let b = parse_tx_hex(tx_hex_b)?;
    Ok(replay_exposure(&a, &b, profile_a, profile_b))
}

// --- report formation ------------------------------------------------------

/// The RBF verdict as an inspection report: per-rule failures named,
/// undecided fee knowledge distinguished from rejection.
pub fn rbf_report(verdict: &RbfVerdict) -> InspectionReport {
    let (badge, conclusion, reason, next_action) = match verdict {
        RbfVerdict::Allowed => (
            Badge::new(BadgeKind::Verified, "Replacement valid"),
            "The candidate satisfies every BIP 125 rule against the named transactions.".into(),
            "Signaling, conflict count, fee increments, and no-new-unconfirmed-inputs all check out.".into(),
            "Verify the replacement transaction, then broadcast it.".into(),
        ),
        RbfVerdict::Rejected { failures: _ } => (
            Badge::new(BadgeKind::Rejected, "Replacement invalid"),
            "The candidate violates at least one BIP 125 rule.".into(),
            "Every violated rule is named in the rows; a node would refuse the replacement.".into(),
            "Fix the named rules (fee, signaling, or new inputs) and re-check.".into(),
        ),
    };
    let rows: Vec<Row> = match verdict {
        RbfVerdict::Allowed => vec![Row::text("Rules", "all BIP 125 rules pass")],
        RbfVerdict::Rejected { failures } => failures
            .iter()
            .map(|failure| Row::text("Failed rule", failure_sentence(failure)))
            .collect(),
    };
    InspectionReport {
        heading: "RBF replacement check".into(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence: vec![],
            next_action,
        },
    }
}

/// The CPFP verdict as an inspection report.
pub fn cpfp_report(view: &CpfpView, target_sat_per_vbyte: u64) -> InspectionReport {
    let (lift_text, next_action) = match &view.lift {
        LiftView::AlreadyAtTarget => (
            format!("the package already pays at least {target_sat_per_vbyte} sat/vB"),
            "No sponsor fee is needed; verify the child before broadcasting.".into(),
        ),
        LiftView::Requires {
            additional_fee_sats,
        } => (
            format!(
                "the sponsor side must add {additional_fee_sats} sats to reach {target_sat_per_vbyte} sat/vB"
            ),
            "Raise the child's fee by the exact amount, then verify both transactions.".into(),
        ),
    };
    InspectionReport {
        heading: "CPFP package analysis".into(),
        badge: Badge::new(BadgeKind::Verified, "Rate computed"),
        rows: vec![
            Row::text("Package fee", money_text(view.effective_fee_sat)),
            Row::number("Package vsize (vbytes)", view.effective_vsize),
            Row::text("Effective rate", format!("{} sat/vB", view.effective_rate_sat_per_vbyte)),
            Row::text("Target", format!("{target_sat_per_vbyte} sat/vB: {lift_text}")),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The package's effective fee rate is computed from exact member fees.".into(),
            reason: "Fees are inputs-minus-outputs per member, summed; the rate is the fee over the combined vsize.".into(),
            evidence: vec![lift_text],
            next_action,
        },
    }
}

/// The replay exposure as an inspection report.
pub fn replay_report(exposure: &anvil_analysis::ReplayExposure) -> InspectionReport {
    let shared = exposure
        .shared_outpoints
        .iter()
        .map(|outpoint| outpoint.to_string())
        .collect::<Vec<_>>();
    let verdict_text = match &exposure.verdict {
        ReplayVerdict::SameTx => "identical transaction".to_string(),
        ReplayVerdict::Distinct => "distinct transactions".to_string(),
        ReplayVerdict::ReplayablePair => "replayable pair: shared spendable inputs".to_string(),
        ReplayVerdict::Marked { coverage } => format!("marked ({coverage:?})").to_string(),
    };
    let (badge, conclusion, next_action) = match &exposure.verdict {
        ReplayVerdict::SameTx => (
            Badge::new(BadgeKind::Rejected, "Same transaction"),
            "The two hexes are the SAME transaction: replaying one replays both.".into(),
            "There is nothing to separate: it is one transaction on one chain.".into(),
        ),
        ReplayVerdict::ReplayablePair => (
            Badge::new(BadgeKind::Rejected, "Replayable"),
            "The transactions share inputs spendable on both chains: one can replay on the other's chain.".into(),
            "Apply the replay mark (an OP_RETURN recipe) to chain-restrict the transaction before signing.".into(),
        ),
        ReplayVerdict::Marked { coverage: _ } => (
            Badge::new(BadgeKind::Verified, "Marked"),
            "The mark is present and the exposure is assessed.".into(),
            "Verify the mark's coverage in the evidence, then sign.".into(),
        ),
        ReplayVerdict::Distinct => (
            Badge::new(BadgeKind::Verified, "Distinct"),
            "The transactions share no spendable inputs, so neither can replay the other.".into(),
            "No replay protection is needed between these two.".into(),
        ),
    };
    InspectionReport {
        heading: "Replay exposure".into(),
        badge,
        rows: vec![
            Row::text("Verdict class", verdict_text),
            Row::number("Shared outpoints", crate::support::widen(shared.len())),
        ],
        evidence: vec![EvidenceGroup::new(
            "Chain-rule verdicts",
            vec![
                Row::text("First chain", chain_rule_sentence(&exposure.first_profile_rule_verdict)),
                Row::text("Second chain", chain_rule_sentence(&exposure.second_profile_rule_verdict)),
            ],
        )],
        verdict: Verdict {
            conclusion,
            reason: "Replay risk exists only when the same UTXOs are spendable on both chains; the structural facts and each chain's restriction rules decide.".into(),
            evidence: shared,
            next_action,
        },
    }
}
