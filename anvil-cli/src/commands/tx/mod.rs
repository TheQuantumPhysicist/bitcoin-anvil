//! `anvil tx ...`: decode, validate, diff, and edit dispatch. Decoding,
//! validity layering, diffing, and the edit operations themselves come from
//! anvil-core; this module adapts parsed arguments to those seams and formats
//! the results.

pub mod cpfp;
pub mod dust;
pub mod edit;
pub mod rbf_check;
pub mod replay_check;
pub mod replay_mark;
pub mod to_psbt;

use crate::cli::{Format, TxCommand, TxDecodeArgs, TxDiffArgs, TxSubcommand, TxValidateArgs};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{AnalysisTxRow, DecodeEnvelope, FeeReport, ValidityEnvelope};
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, Transaction};
use core::num::NonZeroU64;
use std::collections::HashMap;

/// Runs one `anvil tx ...` invocation.
pub fn run(command: TxCommand) -> Result<Output, CliError> {
    match command.subcommand {
        TxSubcommand::Decode(args) => decode(args),
        TxSubcommand::Validate(args) => validate(args),
        TxSubcommand::Diff(args) => diff(args),
        TxSubcommand::Dust(args) => dust::run(args),
        TxSubcommand::Edit(args) => edit::run(args),
        TxSubcommand::ReplayMark(args) => replay_mark::run(args),
        TxSubcommand::ToPsbt(args) => to_psbt::run(args),
        TxSubcommand::RbfCheck(args) => rbf_check::run(args),
        TxSubcommand::Cpfp(args) => cpfp::run(args),
        TxSubcommand::ReplayCheck(args) => replay_check::run(args),
    }
}

/// Hex input argument to raw bytes: `-` reads standard input; malformed hex
/// is a data failure (exit code 3).
pub fn raw_tx(arg: &str) -> Result<Vec<u8>, CliError> {
    let text = super::read_input(arg)?;
    Vec::from_hex(&text).map_err(CliError::data)
}

/// `anvil tx decode`: structured facts, optionally with the byte-structure
/// view and the fee view over supplied prevout values. Never a validity
/// claim.
pub fn decode(args: TxDecodeArgs) -> Result<Output, CliError> {
    let raw = raw_tx(&args.tx)?;
    let report = anvil_core::decode(&raw).map_err(CliError::data)?;
    // Each view parses the transaction only when requested: structure needs
    // its counts, fee needs its inputs and vsize.
    let structure = if args.structure {
        let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
        Some(anvil_core::structure(&tx, &raw).map_err(CliError::data)?)
    } else {
        None
    };
    let fee = if args.prevout.is_empty() {
        None
    } else {
        let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
        Some(fee_report(&tx, &args.prevout)?)
    };
    let stdout = match args.format {
        Format::Json => match (structure.as_ref(), fee) {
            (None, None) => output::json(&report)?,
            _ => output::json(&DecodeEnvelope {
                transaction: &report,
                structure: structure.as_ref(),
                fee,
            })?,
        },
        Format::Human => {
            crate::human::decode(&report, args.profile, structure.as_ref(), fee.as_ref())
        }
    };
    Ok(Output::stdout_only(stdout))
}

/// `anvil tx validate`: layered status (parse, structure, signature
/// material). Exit code 3 when any checked layer reports an error; the report
/// still prints so scripts can consume the verdict.
pub fn validate(args: TxValidateArgs) -> Result<Output, CliError> {
    let hex_input = super::read_input(&args.tx)?;
    let report = anvil_core::validity_hex(&hex_input);
    // The fee question only exists for a transaction that parsed: with no
    // parsed inputs there is nothing to cover, so for unparseable input the
    // parse error in the report is the answer and no fee view is attached.
    // Prevout specs themselves are still validated (data errors below).
    let fee = if args.prevout.is_empty() {
        None
    } else {
        match Vec::from_hex(&hex_input)
            .map_err(CliError::data)
            .and_then(|raw| anvil_core::parse_tx(&raw).map_err(CliError::data))
        {
            Ok(tx) => Some(fee_report(&tx, &args.prevout)?),
            Err(_) => None,
        }
    };
    let stdout = match args.format {
        Format::Json => match fee {
            Some(fee) => output::json(&ValidityEnvelope {
                validity: &report,
                fee,
            })?,
            None => output::json(&report)?,
        },
        Format::Human => crate::human::validity(&report, Some(args.profile), fee.as_ref()),
    };
    let exit_code = if has_error_layer(&report) {
        output::EXIT_VALIDATION_FAILED
    } else {
        output::EXIT_OK
    };
    Ok(Output::with_verdict(stdout, String::new(), exit_code))
}

/// Whether any checked validity layer reported an error. Unchecked layers are
/// `NotReached`, not failures; signature `Unknown` is material the layer
/// cannot interpret, not an error claim.
fn has_error_layer(report: &anvil_core::ValidityReport) -> bool {
    parse_is_error(&report.parse) || structure_is_error(&report.structure)
}

/// Exhaustive parse-layer failure check so an upstream status addition is a
/// compile error here, never a silently ignored verdict.
fn parse_is_error(parse: &anvil_core::ParseStatus) -> bool {
    match parse {
        anvil_core::ParseStatus::Error(_) => true,
        anvil_core::ParseStatus::Ok => false,
    }
}

/// Exhaustive structural-layer failure check, same rule as `parse_is_error`.
fn structure_is_error(structure: &anvil_core::StructuralStatus) -> bool {
    match structure {
        anvil_core::StructuralStatus::Error { reason: _ } => true,
        anvil_core::StructuralStatus::Ok | anvil_core::StructuralStatus::NotReached => false,
    }
}

/// `anvil tx diff`: field-level diff of two transactions. A non-empty diff is
/// a successful result, not a failure.
pub fn diff(args: TxDiffArgs) -> Result<Output, CliError> {
    // Standard input can be read once per process, so at most one operand
    // may be `-`; both would silently diff empty data.
    if args.tx_a == "-" && args.tx_b == "-" {
        return Err(CliError::msg("only one diff operand may be `-`"));
    }
    let raw_a = raw_tx(&args.tx_a)?;
    let raw_b = raw_tx(&args.tx_b)?;
    let tx_a = anvil_core::parse_tx(&raw_a).map_err(CliError::data)?;
    let tx_b = anvil_core::parse_tx(&raw_b).map_err(CliError::data)?;
    let report = anvil_core::diff(&tx_a, &tx_b);
    let stdout = match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::diff(&report),
    };
    Ok(Output::stdout_only(stdout))
}

/// The fee view for one parsed transaction over the `--prevout` specs: exact
/// fee plus floor rate when the specs cover every input, unknown-with-missing
/// count otherwise. Built on the shared fee seam; nothing is fabricated.
fn fee_report(tx: &Transaction, specs: &[String]) -> Result<FeeReport, CliError> {
    let values = super::prevout_values(specs)?;
    let prevouts: Vec<Option<Amount>> = tx
        .input
        .iter()
        .map(|input| values.get(&input.previous_output).copied())
        .collect();
    super::fee_view(tx, &prevouts)
}

/// One transaction operand: hex, or `-` for standard input. Malformed hex
/// and a failed parse are data errors (3). Shared by the analysis commands
/// (`rbf-check`, `cpfp`, `replay-check`).
fn parse_tx_operand(arg: &str) -> Result<Transaction, CliError> {
    let raw = raw_tx(arg)?;
    anvil_core::parse_tx(&raw).map_err(CliError::data)
}

/// One transaction's analysis row: identity, engine vsize, and the fee view
/// over the supplied prevout values (exact or unknown-with-missing-count,
/// never fabricated). Shared by `rbf-check` and `cpfp`.
fn analysis_row(
    tx: &Transaction,
    values: &HashMap<OutPoint, Amount>,
) -> Result<AnalysisTxRow, CliError> {
    let prevouts: Vec<Option<Amount>> = tx
        .input
        .iter()
        .map(|input| values.get(&input.previous_output).copied())
        .collect();
    Ok(AnalysisTxRow {
        txid: tx.compute_txid().to_string(),
        vsize: tx.vsize(),
        fee: crate::commands::fee_view(tx, &prevouts)?,
    })
}

/// The row's exact fee when the prevout coverage made it decidable; `None`
/// when unknown. The caller reports the gap, never a guessed fee.
fn row_fee(row: &AnalysisTxRow) -> Option<Amount> {
    match row.fee {
        FeeReport::Exact {
            fee_sats,
            sat_per_vbyte_floor: _,
        } => Some(Amount::from_sat(fee_sats)),
        FeeReport::Unknown { missing_count: _ } => None,
    }
}

/// The transaction's inputs whose prevout value was not supplied: the gap
/// that keeps every fee rule undecided. Shared by `rbf-check` and `cpfp`.
fn missing_prevouts(tx: &Transaction, values: &HashMap<OutPoint, Amount>) -> Vec<OutPoint> {
    tx.input
        .iter()
        .map(|input| input.previous_output)
        .filter(|outpoint| !values.contains_key(outpoint))
        .collect()
}

/// The transaction's vsize as the nonzero type the analysis library uses.
/// A parsed transaction always has positive vsize (version, counts, and
/// locktime alone exceed one vbyte).
fn analysis_vsize(tx: &Transaction) -> NonZeroU64 {
    NonZeroU64::new(u64::try_from(tx.vsize()).expect("a parsed transaction's vsize fits u64"))
        .expect("a parsed transaction has positive vsize")
}

/// Satoshi evidence from the analysis library's u128 arithmetic: exact
/// money fits u64 by consensus (the money cap); a value beyond it can only
/// come from an absurd parameter product and is refused loudly, never
/// truncated.
fn evidence_sats(value: u128) -> Result<u64, CliError> {
    u64::try_from(value).map_err(|_| {
        CliError::msg(format!(
            "fee evidence {value} sat exceeds the representable satoshi range"
        ))
    })
}

/// Indices of inputs that carry signature material in the source transaction,
/// per anvil-core's validity layer. Both `Signed` and `Unknown` carry material
/// (interpretable or not), so both are tracked; `Unsigned` is not. When the
/// signature layer was not reached, all inputs are tracked: over-reporting an
/// invalidation is conservative, under-reporting would hide one. Shared by
/// `tx edit` and `tx replay-mark`.
fn tracked_signatures(hex_input: &str, tx: &Transaction) -> Result<Vec<usize>, CliError> {
    let report = anvil_core::validity_hex(hex_input);
    match &report.signatures {
        anvil_core::SignatureLayer::PerInput(statuses) => Ok(statuses
            .iter()
            .enumerate()
            .filter_map(|(index, status)| match status {
                anvil_core::SignatureStatus::Signed { evidence: _ }
                | anvil_core::SignatureStatus::Unknown { reason: _ } => Some(index),
                anvil_core::SignatureStatus::Unsigned => None,
            })
            .collect()),
        // The parse layer already rejected this input, so the edit above
        // fails before these indices are used; the conservative set keeps
        // the function total without pretending a verdict was reached.
        anvil_core::SignatureLayer::NotReached => Ok((0..tx.input.len()).collect()),
    }
}

#[cfg(test)]
mod tests;
