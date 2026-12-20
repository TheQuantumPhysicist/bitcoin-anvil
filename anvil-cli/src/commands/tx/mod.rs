//! `anvil tx ...`: decode, validate, diff, and edit dispatch. Decoding,
//! validity layering, diffing, and the edit operations themselves come from
//! anvil-core; this module adapts parsed arguments to those seams and formats
//! the results.

pub mod edit;

use crate::cli::{Format, TxCommand, TxDecodeArgs, TxDiffArgs, TxSubcommand, TxValidateArgs};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{DecodeEnvelope, FeeReport, ValidityEnvelope};
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, Transaction};
use std::collections::HashMap;
use std::str::FromStr as _;

/// Runs one `anvil tx ...` invocation.
pub fn run(command: TxCommand) -> Result<Output, CliError> {
    match command.subcommand {
        TxSubcommand::Decode(args) => decode(args),
        TxSubcommand::Validate(args) => validate(args),
        TxSubcommand::Diff(args) => diff(args),
        TxSubcommand::Edit(args) => edit::run(args),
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
        let values = prevout_values(&args.prevout)?;
        match Vec::from_hex(&hex_input)
            .map_err(CliError::data)
            .and_then(|raw| anvil_core::parse_tx(&raw).map_err(CliError::data))
        {
            Ok(tx) => Some(fee_from_values(&tx, &values)?),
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
        anvil_core::StructuralStatus::Error { .. } => true,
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

/// Parses a txid string (display order) as a data-level check.
fn parse_txid(txid: &str) -> Result<bitcoin::Txid, CliError> {
    bitcoin::Txid::from_str(txid).map_err(CliError::data)
}

/// One `--prevout TXID:VOUT:SATS` value: the amount of the output spent by
/// input (txid, vout). Malformed specs are data failures (exit code 3).
fn parse_prevout(spec: &str) -> Result<(OutPoint, Amount), CliError> {
    let mut fields = spec.split(':');
    let (Some(txid), Some(vout), Some(sats), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(CliError::msg(format!(
            "malformed --prevout {spec:?}: expected TXID:VOUT:SATS"
        )));
    };
    let txid = parse_txid(txid)?;
    let vout: u32 = vout.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed --prevout {spec:?}: vout {vout:?} is not a u32"
        ))
    })?;
    let sats: u64 = sats.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed --prevout {spec:?}: sats {sats:?} is not a u64"
        ))
    })?;
    if sats > Amount::MAX_MONEY.to_sat() {
        return Err(CliError::msg(format!(
            "malformed --prevout {spec:?}: {sats} sat exceeds the consensus cap of {} sat",
            Amount::MAX_MONEY.to_sat()
        )));
    }
    Ok((OutPoint::new(txid, vout), Amount::from_sat(sats)))
}

/// Outpoint values from the `--prevout` specs. Conflicting values for one
/// outpoint are a data error: the fee must not depend on which spec won.
fn prevout_values(specs: &[String]) -> Result<HashMap<OutPoint, Amount>, CliError> {
    let mut values = HashMap::new();
    for spec in specs {
        let (outpoint, amount) = parse_prevout(spec)?;
        match values.insert(outpoint, amount) {
            // Same value twice is harmless (idempotent); conflicting values
            // would make the fee depend on which spec won.
            Some(existing) if existing != amount => {
                return Err(CliError::msg(format!(
                    "conflicting --prevout values for {outpoint}: {existing} and {amount} sat"
                )));
            }
            _ => {}
        }
    }
    Ok(values)
}

/// The fee view for one parsed transaction over the `--prevout` specs: exact
/// fee plus floor rate when the specs cover every input, unknown-with-missing
/// count otherwise. Built on anvil-core's fee module; nothing is fabricated.
fn fee_report(tx: &Transaction, specs: &[String]) -> Result<FeeReport, CliError> {
    fee_from_values(tx, &prevout_values(specs)?)
}

/// The fee view over already-validated outpoint values.
fn fee_from_values(
    tx: &Transaction,
    values: &HashMap<OutPoint, Amount>,
) -> Result<FeeReport, CliError> {
    let prevouts: Vec<Option<Amount>> = tx
        .input
        .iter()
        .map(|input| values.get(&input.previous_output).copied())
        .collect();
    let estimate = anvil_core::fee(tx, &prevouts).map_err(CliError::data)?;
    Ok(match estimate {
        anvil_core::FeeEstimate::Exact(fee) => {
            // A parsed transaction always has positive vsize, so an exact fee
            // always carries a rate; `fee_rate`'s `None` guards callers that
            // bypass the parse.
            let rate = anvil_core::fee_rate(&estimate, tx.vsize())
                .expect("parsed transaction has positive vsize, so an exact fee always has a rate");
            FeeReport::Exact {
                fee_sats: fee.to_sat(),
                sat_per_vbyte_floor: rate.sat_per_vbyte_floor(),
            }
        }
        anvil_core::FeeEstimate::Unknown { missing_count } => FeeReport::Unknown { missing_count },
    })
}

#[cfg(test)]
mod tests;
