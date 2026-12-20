//! `anvil tx dust`: the standardness dust verdict for every output of one
//! raw transaction, in output order.
//!
//! - The verdict is the engine's `standardness_dust` seam (Core's
//!   `GetDustThreshold` at the default 3 sat/vByte relay fee);
//!   standardness, not consensus: a dust output is consensus-valid but
//!   Core's default relay policy will not forward it.
//! - Money is exact integer satoshis end to end; a dust verdict names the
//!   output's minimum non-dust value, never a rounded approximation.

use crate::cli::{Format, TxDustArgs};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{DustReport, DustRowReport};

/// Runs one `anvil tx dust <TX|-> --profile NAME` invocation: the
/// per-output verdict report, human on stdout or JSON with `--format json`.
/// Every verdict is a fact (exit 0); malformed input is a data error (3).
pub fn run(args: TxDustArgs) -> Result<Output, CliError> {
    let raw = super::raw_tx(&args.tx)?;
    let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let outputs = tx
        .output
        .iter()
        .enumerate()
        .map(|(index, output)| DustRowReport {
            index,
            value_sat: output.value.to_sat(),
            verdict: anvil_core::standardness_dust(output).into(),
        })
        .collect();
    let report = DustReport {
        profile: args.profile.to_string(),
        outputs,
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::dust(&report),
    }))
}

#[cfg(test)]
mod tests;
