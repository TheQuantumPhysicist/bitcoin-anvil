//! `anvil tx replay-check`: the replay-mark recipe's verification step,
//! wired to anvil-analysis's structural replay exposure.
//!
//! - Two raw transactions, two profile labels: the library reports whether
//!   they are one transaction (SameTx), independent spends (Distinct), a
//!   replayable pair (shared outpoints, no mark), or a marked candidate.
//! - Profiles are report CONTEXT only: the analysis is structural and
//!   reads no rule data. The default `--against-profile` is Mainnet, the
//!   Bitcoin counterpart of every current profile; the chosen pair is
//!   echoed in the report, never guessed silently.
//! - Verdicts are STRUCTURAL facts and exit 0; whether the mark actually
//!   invalidates a transaction on the restrictive chain is a chain-rule
//!   question no local analysis answers (DESIGN.md Chain profiles). A
//!   malformed transaction is a data error (3).

use crate::cli::{Format, ReplayCheckArgs};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{
    AppendedOutputReport, MarkCoverageReport, OutputsRelationReport, ReplayCheckReport,
    ReplayVerdictReport,
};
use anvil_analysis::{AppendedOutput, MarkCoverage, OutputsRelation, ReplayVerdict};
use anvil_chain::ChainProfile;

/// The default `--against-profile`: the Bitcoin counterpart of every
/// current profile (all are Bitcoin-family chains).
const DEFAULT_AGAINST_PROFILE: ChainProfile = ChainProfile::Mainnet;

/// Runs one `anvil tx replay-check <TX_A|-> <TX_B|-> --profile NAME [...]`
/// invocation.
pub fn run(args: ReplayCheckArgs) -> Result<Output, CliError> {
    // Standard input can be read once per process: two `-` operands would
    // silently compare empty data.
    crate::commands::single_stdin_operand(&[&args.tx_a, &args.tx_b])?;
    let tx_a = super::parse_tx_operand(&args.tx_a)?;
    let tx_b = super::parse_tx_operand(&args.tx_b)?;
    let against = args.against_profile.unwrap_or(DEFAULT_AGAINST_PROFILE);

    let exposure = anvil_analysis::replay_exposure(&tx_a, &tx_b, args.profile, against);
    let report = exposure_report(&exposure);
    let stdout = match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::replay_check(&report),
    };
    Ok(Output::stdout_only(stdout))
}

/// Mirrors the library's exposure report into the serializable DTO:
/// exhaustively, so an upstream verdict or relation addition fails the
/// build here too.
fn exposure_report(exposure: &anvil_analysis::ReplayExposure) -> ReplayCheckReport {
    ReplayCheckReport {
        first_profile: exposure.first_profile.to_string(),
        second_profile: exposure.second_profile.to_string(),
        shared_outpoints: exposure
            .shared_outpoints
            .iter()
            .map(|outpoint| outpoint.to_string())
            .collect(),
        outputs_relation: outputs_relation(&exposure.outputs_relation),
        verdict: verdict(&exposure.verdict),
    }
}

fn outputs_relation(relation: &OutputsRelation) -> OutputsRelationReport {
    match relation {
        OutputsRelation::Identical => OutputsRelationReport::Identical,
        OutputsRelation::Appended { appended } => OutputsRelationReport::Appended {
            appended: appended
                .iter()
                .map(|output| appended_output(*output))
                .collect(),
        },
        OutputsRelation::Changed => OutputsRelationReport::Changed,
    }
}

fn appended_output(output: AppendedOutput) -> AppendedOutputReport {
    match output {
        AppendedOutput::CanonicalMark => AppendedOutputReport::CanonicalMark,
        AppendedOutput::OtherOpReturn => AppendedOutputReport::OtherOpReturn,
        AppendedOutput::Other => AppendedOutputReport::Other,
    }
}

fn verdict(verdict: &ReplayVerdict) -> ReplayVerdictReport {
    match verdict {
        ReplayVerdict::Distinct => ReplayVerdictReport::Distinct,
        ReplayVerdict::SameTx => ReplayVerdictReport::SameTx,
        ReplayVerdict::ReplayablePair => ReplayVerdictReport::ReplayablePair,
        ReplayVerdict::Marked { coverage } => ReplayVerdictReport::Marked {
            coverage: mark_coverage(coverage),
        },
    }
}

fn mark_coverage(coverage: &MarkCoverage) -> MarkCoverageReport {
    MarkCoverageReport {
        canonical_marks: coverage.canonical_marks,
        other_marks: coverage.other_marks,
    }
}

#[cfg(test)]
mod tests;
