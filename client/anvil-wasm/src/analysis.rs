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
    LiftRequirement, Package, PackageTx, RbfRuleFailure, RbfTransaction, RbfVerdict,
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

pub fn unique_inputs(
    tx: &bitcoin::Transaction,
) -> Result<std::collections::BTreeSet<bitcoin::OutPoint>, WasmError> {
    let mut spent = std::collections::BTreeSet::new();
    for input in &tx.input {
        let point = input.previous_output;
        if !spent.insert(point) {
            return Err(WasmError::msg(format!(
                "Duplicate input {point}. Each outpoint can be spent only once."
            )));
        }
    }
    Ok(spent)
}

fn rbf_transaction(
    tx: &bitcoin::Transaction,
    prevout_values_sats: &[Option<u64>],
) -> Result<RbfTransaction, WasmError> {
    let prevouts: Vec<Option<Amount>> = prevout_values_sats
        .iter()
        .map(|value| value.map(Amount::from_sat))
        .collect();
    let estimate = anvil_core::fee(tx, &prevouts).map_err(WasmError::rejected)?;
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
    let vsize = crate::support::widen(tx.vsize());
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
pub struct RbfView {
    verdict: RbfVerdict,
    facts: Vec<String>,
}

#[derive(Debug)]
pub enum PairError {
    OriginalTx(WasmError),
    OriginalValues(WasmError),
    ComparisonValues(WasmError),
    ComparisonTx(WasmError),
}

impl PairError {
    pub fn into_error(self) -> WasmError {
        match self {
            Self::OriginalTx(e)
            | Self::OriginalValues(e)
            | Self::ComparisonValues(e)
            | Self::ComparisonTx(e) => e,
        }
    }
}

pub fn analysis_rbf_typed(args: &RbfCheckArgs) -> Result<RbfView, PairError> {
    use PairError::{ComparisonTx, ComparisonValues, OriginalValues};
    if args.replaced.len() != args.replaced_prevout_values_sats.len() {
        return Err(OriginalValues(WasmError::msg(
            "Supply one amount list per original transaction.",
        )));
    }
    let checked = |spec: &RbfTxSpec| {
        let tx = parse_tx_hex(&spec.tx_hex)?;
        unique_inputs(&tx)?;
        Ok(tx)
    };
    let candidate = checked(&args.candidate).map_err(ComparisonTx)?;
    let originals = args
        .replaced
        .iter()
        .map(checked)
        .collect::<Result<Vec<_>, _>>()
        .map_err(PairError::OriginalTx)?;
    let candidate = rbf_transaction(&candidate, &args.candidate_prevout_values_sats)
        .map_err(ComparisonValues)?;
    let replaced: Vec<RbfTransaction> = originals
        .iter()
        .zip(&args.replaced_prevout_values_sats)
        .map(|(spec, values)| rbf_transaction(spec, values))
        .collect::<Result<_, _>>()
        .map_err(OriginalValues)?;
    let mut amounts = std::collections::BTreeMap::new();
    let mut facts = Vec::new();
    for (tx, values) in replaced.iter().zip(&args.replaced_prevout_values_sats) {
        for (input, value) in tx.inputs.iter().zip(values) {
            let point = input.previous_output;
            if let Some(previous) = amounts.insert(point, value)
                && previous != value
            {
                return Err(OriginalValues(WasmError::msg(format!(
                    "Conflicting amounts for {point} in originals."
                ))));
            }
        }
        facts.push(format!(
            "Original: {} sats over {} vB.",
            tx.fee.to_sat(),
            tx.vsize
        ));
    }
    for (input, value) in candidate
        .inputs
        .iter()
        .zip(&args.candidate_prevout_values_sats)
    {
        let point = input.previous_output;
        if amounts
            .get(&point)
            .is_some_and(|previous| *previous != value)
        {
            return Err(ComparisonValues(WasmError::msg(format!(
                "Conflicting amounts for {point}. Use the same previous output value in both transactions."
            ))));
        }
    }
    facts.push(format!(
        "Replacement: {} sats over {} vB. Incremental relay fee: {} sat/vB.",
        candidate.fee.to_sat(),
        candidate.vsize,
        args.incremental_relay_fee_sat_per_vbyte
    ));
    let confirmed: Result<std::collections::BTreeSet<bitcoin::OutPoint>, WasmError> = args
        .confirmed_outpoints
        .iter()
        .map(|text| parse_outpoint(text))
        .collect();
    let verdict = check_replacement(
        &candidate,
        &replaced,
        &confirmed.map_err(ComparisonTx)?,
        args.incremental_relay_fee_sat_per_vbyte,
    );
    Ok(RbfView { verdict, facts })
}

/// A CPFP package member: a transaction plus its fee (computed from
/// its own prevout values by the same seams).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PackageTxSpec {
    pub tx_hex: String,
    pub prevout_values_sats: Vec<Option<u64>>,
}

fn package_tx(spec: &PackageTxSpec, tx: &bitcoin::Transaction) -> Result<PackageTx, WasmError> {
    let prevouts: Vec<Option<Amount>> = spec
        .prevout_values_sats
        .iter()
        .map(|value| value.map(Amount::from_sat))
        .collect();
    let estimate = anvil_core::fee(tx, &prevouts).map_err(WasmError::rejected)?;
    let fee_sat = match &estimate {
        anvil_core::FeeEstimate::Exact(amount) => amount.to_sat(),
        anvil_core::FeeEstimate::Unknown { missing_count } => {
            return Err(WasmError::msg(format!(
                "the fee is unknown because {missing_count} input(s) lack their value; supply every input's exact previous output value"
            )));
        }
    };
    let vsize = crate::support::widen(tx.vsize());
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
    pub member_fees: Vec<String>,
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
pub struct ReplayView {
    exposure: anvil_analysis::ReplayExposure,
    identity: &'static str,
    facts: Vec<String>,
    rules: Vec<Row>,
}

fn chain_rule_sentence(
    verdict: &anvil_analysis::ChainRuleVerdict,
    tx: &bitcoin::Transaction,
) -> String {
    match verdict {
        anvil_analysis::ChainRuleVerdict::Satisfied => {
            "No modeled output-size restriction violated".into()
        }
        anvil_analysis::ChainRuleVerdict::XbtRestrictionViolated {
            output_index,
            size,
            limit,
        } => {
            let kind = if tx.output[*output_index].script_pubkey.is_op_return() {
                "OP_RETURN"
            } else {
                "ordinary scriptPubKey"
            };
            // The zero-based output index IS the displayed index (the
            // shared label seam; Bitcoin convention).
            format!(
                "{} ({size} bytes) exceeds the XBT {kind} limit ({limit} bytes)",
                crate::tx::human_index_label("Output", *output_index)
            )
        }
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
            "the model treats these new inputs as unconfirmed: {} (BIP 125 rule 5)",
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
) -> Result<CpfpView, PairError> {
    use PairError::{ComparisonTx, ComparisonValues, OriginalValues};
    let spending = parse_tx_hex(&child.tx_hex).map_err(ComparisonTx)?;
    let mut spent = unique_inputs(&spending).map_err(ComparisonTx)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut parent_txs = Vec::with_capacity(parents.len());
    for parent in parents {
        let funding = parse_tx_hex(&parent.tx_hex).map_err(PairError::OriginalTx)?;
        let id = funding.compute_txid();
        if !seen.insert(id) {
            return Err(ComparisonTx(WasmError::msg(format!(
                "Duplicate parent {id}."
            ))));
        }
        for point in unique_inputs(&funding).map_err(PairError::OriginalTx)? {
            if !spent.insert(point) {
                return Err(ComparisonTx(WasmError::msg(format!(
                    "Conflicting package spend: multiple transactions spend {point}."
                ))));
            }
        }
        let mut linked = false;
        for (index, input) in spending.input.iter().enumerate() {
            let point = input.previous_output;
            if point.txid != id {
                continue;
            }
            linked = true;
            // usize's index: a vout beyond the target's pointer width
            // cannot name a slot in the parent's outputs; the same
            // honest error as an out-of-range index.
            let vout_index = usize::try_from(point.vout).map_err(|_| {
                ComparisonTx(WasmError::msg(format!(
                    "Child input {index} references nonexistent parent output {point}."
                )))
            })?;
            let output = funding.output.get(vout_index).ok_or_else(|| {
                ComparisonTx(WasmError::msg(format!(
                    "Child input {index} references nonexistent parent output {point}."
                )))
            })?;
            let expected = output.value.to_sat();
            if child.prevout_values_sats.get(index) != Some(&Some(expected)) {
                return Err(ComparisonValues(WasmError::msg(format!(
                    "Child input {index} must match parent output {point}: {expected} sats."
                ))));
            }
        }
        if !linked {
            return Err(ComparisonTx(WasmError::msg(format!(
                "The child does not spend parent {id}."
            ))));
        }
        parent_txs.push(funding);
    }
    let parent_txs = parents
        .iter()
        .zip(&parent_txs)
        .map(|(spec, tx)| package_tx(spec, tx).map_err(OriginalValues))
        .collect::<Result<_, _>>()?;
    let child_tx = package_tx(child, &spending).map_err(ComparisonValues)?;
    package_view(child_tx, parent_txs, target_sat_per_vbyte).map_err(ComparisonTx)
}

fn package_view(
    child_tx: PackageTx,
    parent_txs: Vec<PackageTx>,
    target_sat_per_vbyte: u64,
) -> Result<CpfpView, WasmError> {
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
    let member_fees = members
        .iter()
        .enumerate()
        .map(|(i, member)| {
            let role = if i == 0 { "Child" } else { "Parent" };
            format!(
                "{role}: {} sats over {} vB.",
                member.fee.to_sat(),
                member.vsize
            )
        })
        .collect();
    Ok(CpfpView {
        member_fees,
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
) -> Result<ReplayView, WasmError> {
    let names = match (profile_a, profile_b) {
        (ChainProfile::Mainnet, ChainProfile::Xbt) => ["BTC mainnet", "XBT"],
        (ChainProfile::Xbt, ChainProfile::Mainnet) => ["XBT", "BTC mainnet"],
        _ => {
            return Err(WasmError::msg(
                "Replay comparison requires BTC mainnet and XBT.",
            ));
        }
    };
    let a = parse_tx_hex(tx_hex_a)?;
    let b = parse_tx_hex(tx_hex_b)?;
    let identity = if a == b {
        "Identical transactions including witnesses"
    } else if a.compute_txid() == b.compute_txid() {
        "Same TXID, different witnesses"
    } else {
        "Different TXIDs"
    };
    let (canonical, _) =
        anvil_core::op_return_output(&anvil_core::REPLAY_MARK_DEFAULT_PAYLOAD, Amount::ZERO)
            .map_err(WasmError::rejected)?;
    let mut facts = Vec::new();
    let mut rules = Vec::new();
    if let Some(limits) = ChainProfile::Xbt.consensus_rules().output_size_limit {
        rules.push(Row::text(
            "XBT limits",
            format!(
                "Full script size: ordinary scriptPubKey {} bytes; OP_RETURN {} bytes.",
                limits.max_output_script_size, limits.max_output_data_size
            ),
        ));
    }
    for (label, tx, intended) in [("A", &a, names[0]), ("B", &b, names[1])] {
        let marks = tx
            .output
            .iter()
            .filter(|o| o.value == Amount::ZERO && o.script_pubkey.is_op_return())
            .count();
        let exact = tx.output.iter().filter(|o| **o == canonical).count();
        facts.push(format!("Transaction {label} ({intended}): {marks} zero-value OP_RETURN outputs, {exact} canonical marks."));
        for (profile, name) in [
            (ChainProfile::Mainnet, "BTC mainnet"),
            (ChainProfile::Xbt, "XBT"),
        ] {
            let rule = anvil_analysis::chain_rule_verdict(tx, profile);
            rules.push(Row::text(
                format!("Transaction {label} under {name} rules"),
                chain_rule_sentence(&rule, tx),
            ));
            match rule {
                anvil_analysis::ChainRuleVerdict::Satisfied => {}
                anvil_analysis::ChainRuleVerdict::XbtRestrictionViolated { output_index: _, size: _, limit: _ } => facts.push(if intended == "XBT" {
                    format!("Transaction {label} violates its intended XBT rules.")
                } else {
                    format!("Transaction {label}: BTC mainnet → XBT replay blocked by the XBT output limit.")
                }),
            }
        }
    }
    Ok(ReplayView {
        exposure: replay_exposure(&a, &b, profile_a, profile_b),
        identity,
        facts,
        rules,
    })
}

// --- report formation ------------------------------------------------------

/// The RBF verdict as an inspection report: per-rule failures named,
/// undecided fee knowledge distinguished from rejection.
pub fn rbf_report(view: &RbfView) -> InspectionReport {
    let verdict = &view.verdict;
    let (badge, conclusion, reason, next_action) = match verdict {
        RbfVerdict::Allowed => (
            Badge::new(BadgeKind::Verified, "Offline model passes"),
            "The candidate satisfies every BIP 125 rule against the named transactions.".into(),
            "The supplied transactions pass the offline comparison.",
            "Verify the replacement and check acceptance with your node.".into(),
        ),
        RbfVerdict::Rejected { failures: _ } => (
            Badge::new(BadgeKind::Rejected, "Offline model fails"),
            "The candidate fails at least one modeled BIP 125 rule.".into(),
            "The failed rules are listed above. This is not an observed node rejection.",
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
            reason: format!(
                "{reason} Live confirmation information is unavailable. The model conservatively treats new inputs as unconfirmed unless explicitly supplied as confirmed."
            ),
            evidence: view.facts.clone(),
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
            evidence: view.member_fees.iter().cloned().chain([lift_text]).collect(),
            next_action,
        },
    }
}

/// The replay exposure as an inspection report.
pub fn replay_report(view: &ReplayView) -> InspectionReport {
    let shared = &view.exposure.shared_outpoints;
    let mut evidence = view.facts.clone();
    evidence.extend(
        shared
            .iter()
            .map(|point| format!("Shared outpoint: {point}")),
    );
    InspectionReport {
        heading: "Replay exposure".into(),
        badge: Badge::new(BadgeKind::Unknown, "Replayability unknown"),
        rows: vec![
            Row::text("Structure", view.identity),
            Row::number("Shared outpoints", crate::support::widen(shared.len())),
        ],
        evidence: vec![EvidenceGroup::new(
            "Chain-rule verdicts",
            view.rules.clone(),
        )],
        verdict: Verdict {
            conclusion: "Overall replayability is unknown.".into(),
            reason: "Overlap and mark presence do not prove protection or spendability. Only the modeled output restriction was checked, not UTXO availability or signatures. BTC → XBT blocking does not establish reverse protection or BTC relay acceptance.".into(),
            evidence,
            next_action: "Check each transaction’s intended chain, UTXOs, signatures and rules on both chains before proceeding.".into(),
        },
    }
}
