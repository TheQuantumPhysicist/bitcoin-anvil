//! `anvil tx cpfp`: child-pays-for-parent package fee analysis, wired to
//! anvil-analysis's exact integer arithmetic.
//!
//! - The package shape is the CLI's own: one paying child over the named
//!   parents (`Package::ChildPaysParents`); clap requires at least one
//!   `--parent`, so the library's empty-side error cannot fire.
//! - Member fees come from the supplied `--prevout` values; without full
//!   coverage over child AND parents the package fee is unknown and the
//!   verdict renders `fee_unknown` naming the missing outpoints -- never a
//!   fabricated rate.
//! - The verdict carries the package's effective fee rate (exact
//!   satoshis over vbytes, floor rounding named by the engine's
//!   `FeeRate`) and the exact lift requirement for the target.
//! - Every verdict is an ANALYSIS result and exits 0; a malformed
//!   transaction is a data error (3).

use crate::cli::{CpfpArgs, Format};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{CpfpCheckReport, CpfpVerdictReport, LiftReport, PackageRateReport};
use anvil_analysis::{LiftRequirement, Package, PackageTx, effective_fee_rate, lift_requirement};
use bitcoin::Transaction;

/// Runs one `anvil tx cpfp <CHILD_TX|-> --parent TX... --target N [...]`
/// invocation.
pub fn run(args: CpfpArgs) -> Result<Output, CliError> {
    let child = super::parse_tx_operand(&args.child_tx)?;
    let parents = args
        .parents
        .iter()
        .map(|spec| super::parse_tx_operand(spec))
        .collect::<Result<Vec<_>, CliError>>()?;
    let values = crate::commands::prevout_values(&args.prevout)?;

    let child_row = super::analysis_row(&child, &values)?;
    let parent_rows = parents
        .iter()
        .map(|tx| super::analysis_row(tx, &values))
        .collect::<Result<Vec<_>, CliError>>()?;

    let child_fee = super::row_fee(&child_row);
    let parent_fees: Option<Vec<_>> = parent_rows.iter().map(super::row_fee).collect();
    let missing = missing_prevouts(&child, &parents, &values);

    let verdict = match (child_fee, parent_fees) {
        (Some(child_fee), Some(parent_fees)) => {
            let package = Package::ChildPaysParents {
                child: package_tx(child_fee, &child),
                parents: parents
                    .iter()
                    .zip(parent_fees)
                    .map(|(tx, fee)| package_tx(fee, tx))
                    .collect(),
            };
            // clap requires at least one --parent, so the empty-side
            // rejection cannot fire; the sum overflow surfaces as a data
            // error (invalid money is refused, never clamped).
            let rate = effective_fee_rate(&package).map_err(CliError::data)?;
            let lift = lift_requirement(&package, args.target).map_err(CliError::data)?;
            CpfpVerdictReport::Analyzed {
                effective_fee_rate: rate_report(&rate),
                lift: lift_report(lift)?,
            }
        }
        // Any unknown member fee leaves the package rate and the lift
        // undecided; the missing outpoints name exactly what to supply.
        (None, _) | (_, None) => CpfpVerdictReport::FeeUnknown {
            missing_prevouts: missing
                .iter()
                .map(|outpoint| outpoint.to_string())
                .collect(),
        },
    };

    let report = CpfpCheckReport {
        profile: args.profile.to_string(),
        target_sat_per_vbyte: args.target,
        child: child_row,
        parents: parent_rows,
        verdict,
    };
    let stdout = match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::cpfp(&report),
    };
    Ok(Output::stdout_only(stdout))
}

/// One package member: fee from the supplied prevout values, vsize from
/// the engine.
fn package_tx(fee: bitcoin::Amount, tx: &Transaction) -> PackageTx {
    PackageTx {
        fee,
        vsize: super::analysis_vsize(tx),
    }
}

/// The missing prevout outpoints across the whole package, sorted and
/// deduplicated.
fn missing_prevouts(
    child: &Transaction,
    parents: &[Transaction],
    values: &std::collections::HashMap<bitcoin::OutPoint, bitcoin::Amount>,
) -> std::collections::BTreeSet<bitcoin::OutPoint> {
    let mut missing = super::missing_prevouts(child, values);
    for tx in parents {
        missing.extend(super::missing_prevouts(tx, values));
    }
    missing.into_iter().collect()
}

/// The engine's exact rate as a report row: sats over vbytes plus the
/// named floor rounding.
fn rate_report(rate: &anvil_core::FeeRate) -> PackageRateReport {
    PackageRateReport {
        fee_sats: rate.satoshis(),
        vsize: rate.virtual_bytes(),
        sat_per_vbyte_floor: rate.sat_per_vbyte_floor(),
    }
}

/// Mirrors the library's typed lift requirement; the additional fee leaves
/// the library as u128 arithmetic headroom and is checked into exact
/// satoshis, never truncated.
fn lift_report(lift: LiftRequirement) -> Result<LiftReport, CliError> {
    match lift {
        LiftRequirement::AlreadyAtTarget => Ok(LiftReport::AlreadyAtTarget),
        LiftRequirement::Requires { additional_fee_sat } => Ok(LiftReport::Requires {
            additional_fee_sat: super::evidence_sats(additional_fee_sat)?,
        }),
    }
}

#[cfg(test)]
mod tests;
