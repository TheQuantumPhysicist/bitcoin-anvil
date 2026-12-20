//! `anvil tx rbf-check`: the BIP 125 replacement check over raw
//! transactions, wired to anvil-analysis's pure rule engine.
//!
//! - Every operand (candidate, replaced set) is parsed here; the analysis
//!   library receives plain data only: txid, inputs, vsize from the engine,
//!   fees from the supplied `--prevout` values.
//! - Full prevout coverage over the WHOLE event (candidate + every replaced
//!   transaction) is what makes the fee rules decidable: the library's
//!   plain-data shape has no unknown-fee state, so with partial coverage
//!   the verdict renders `fee_undecidable` naming the missing outpoints
//!   instead of a guessed check.
//! - Confirmation knowledge enters through `--confirmed`: an outpoint the
//!   caller does not name counts as unconfirmed (the library's strict
//!   direction: missing knowledge rejects, never allows).
//! - Every verdict is an ANALYSIS result and exits 0, allowed and rejected
//!   alike; a malformed transaction is a data error (3).

use crate::cli::{Format, RbfCheckArgs};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{RbfCheckReport, RbfFailureReport, RbfVerdictReport};
use anvil_analysis::{RbfInput, RbfRuleFailure, RbfTransaction, RbfVerdict, check_replacement};
use bitcoin::{Amount, OutPoint, Transaction};
use std::collections::BTreeSet;

/// Runs one `anvil tx rbf-check <CANDIDATE_TX|-> --replaced TX... [...]`
/// invocation.
pub fn run(args: RbfCheckArgs) -> Result<Output, CliError> {
    let candidate = super::parse_tx_operand(&args.candidate_tx)?;
    let replaced = args
        .replaced
        .iter()
        .map(|spec| super::parse_tx_operand(spec))
        .collect::<Result<Vec<_>, CliError>>()?;
    let values = crate::commands::prevout_values(&args.prevout)?;
    let confirmed = confirmed_outpoints(&args.confirmed)?;

    let candidate_row = super::analysis_row(&candidate, &values)?;
    let replaced_rows = replaced
        .iter()
        .map(|tx| super::analysis_row(tx, &values))
        .collect::<Result<Vec<_>, CliError>>()?;

    let candidate_fee = super::row_fee(&candidate_row);
    let replaced_fees: Option<Vec<Amount>> = replaced_rows.iter().map(super::row_fee).collect();
    let missing = missing_prevouts(&candidate, &replaced, &values);

    let verdict = match (candidate_fee, replaced_fees) {
        (Some(candidate_fee), Some(replaced_fees)) => {
            let replaced_views: Vec<RbfTransaction> = replaced
                .iter()
                .zip(replaced_fees)
                .map(|(tx, fee)| rbf_view(tx, fee))
                .collect();
            let verdict = check_replacement(
                &rbf_view(&candidate, candidate_fee),
                &replaced_views,
                &confirmed,
                args.incremental_relay,
            );
            verdict_report(verdict)?
        }
        // Any unknown fee in the event leaves the fee rules undecided, and
        // the non-fee rules run only inside the same library call, so the
        // whole verdict says undecidable instead of a partial answer.
        (None, _) | (_, None) => RbfVerdictReport::FeeUndecidable {
            missing_prevouts: missing
                .iter()
                .map(|outpoint| outpoint.to_string())
                .collect(),
        },
    };

    let report = RbfCheckReport {
        profile: args.profile.to_string(),
        incremental_relay_sat_per_vbyte: args.incremental_relay,
        candidate: candidate_row,
        replaced: replaced_rows,
        verdict,
    };
    let stdout = match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::rbf_check(&report),
    };
    Ok(Output::stdout_only(stdout))
}

/// The analysis library's plain-data view of one parsed transaction: txid,
/// inputs, and vsize from the engine; the fee from the supplied prevout
/// values (the caller has already established coverage).
fn rbf_view(tx: &Transaction, fee: Amount) -> RbfTransaction {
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
        fee,
        vsize: super::analysis_vsize(tx),
    }
}

/// The missing prevout outpoints across the whole event, sorted and
/// deduplicated (the same outpoint often funds the candidate and several
/// replaced transactions).
fn missing_prevouts(
    candidate: &Transaction,
    replaced: &[Transaction],
    values: &std::collections::HashMap<OutPoint, Amount>,
) -> BTreeSet<OutPoint> {
    let mut missing = super::missing_prevouts(candidate, values);
    for tx in replaced {
        missing.extend(super::missing_prevouts(tx, values));
    }
    missing.into_iter().collect()
}

/// Outpoints the caller knows are confirmed, from `TXID:VOUT` specs.
fn confirmed_outpoints(specs: &[String]) -> Result<BTreeSet<OutPoint>, CliError> {
    specs
        .iter()
        .map(|spec| crate::commands::parse_outpoint(spec))
        .collect()
}

/// Mirrors the library's typed verdict into the report enum; the fee
/// evidence leaves the library as u128 arithmetic headroom and is checked
/// into exact satoshis, never truncated.
fn verdict_report(verdict: RbfVerdict) -> Result<RbfVerdictReport, CliError> {
    match verdict {
        RbfVerdict::Allowed => Ok(RbfVerdictReport::Allowed),
        RbfVerdict::Rejected { failures } => {
            let mut rendered = Vec::with_capacity(failures.len());
            for failure in &failures {
                rendered.push(failure_report(failure)?);
            }
            Ok(RbfVerdictReport::Rejected { failures: rendered })
        }
    }
}

/// Mirrors one typed rule failure with exactly its own evidence.
fn failure_report(failure: &RbfRuleFailure) -> Result<RbfFailureReport, CliError> {
    match failure {
        RbfRuleFailure::ReplacedTxNotSignaled { txids } => {
            Ok(RbfFailureReport::ReplacedTxNotSignaled {
                txids: txids.iter().map(|txid| txid.to_string()).collect(),
            })
        }
        RbfRuleFailure::NoConflicts => Ok(RbfFailureReport::NoConflicts),
        RbfRuleFailure::AbsoluteFee {
            candidate_fee_sat,
            minimum_fee_sat,
        } => Ok(RbfFailureReport::AbsoluteFee {
            candidate_fee_sat: super::evidence_sats(*candidate_fee_sat)?,
            minimum_fee_sat: super::evidence_sats(*minimum_fee_sat)?,
        }),
        RbfRuleFailure::FeeRate {
            candidate_fee_sat,
            minimum_fee_sat,
        } => Ok(RbfFailureReport::FeeRate {
            candidate_fee_sat: super::evidence_sats(*candidate_fee_sat)?,
            minimum_fee_sat: super::evidence_sats(*minimum_fee_sat)?,
        }),
        RbfRuleFailure::ConflictCount { count, max } => Ok(RbfFailureReport::ConflictCount {
            count: *count,
            max: *max,
        }),
        RbfRuleFailure::NewUnconfirmedInputs { outpoints } => {
            Ok(RbfFailureReport::NewUnconfirmedInputs {
                outpoints: outpoints
                    .iter()
                    .map(|outpoint| outpoint.to_string())
                    .collect(),
            })
        }
    }
}

#[cfg(test)]
mod tests;
