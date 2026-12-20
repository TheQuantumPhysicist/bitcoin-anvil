//! `anvil sighash explain`: what a signature over one input commits to.
//! Digest computation, decomposition, coverage, and verification come from
//! anvil-core's sighash module; this module adapts parsed arguments and
//! renders the report.
//!
//! - A computed digest is rendered with the algorithm, the decomposed sighash
//!   type, and per-field coverage (spec section 12).
//! - With `--sig`/`--pubkey`, the verification verdict joins the report. A
//!   verdict is signature-layer only (spec section 7): `Valid`/`Invalid` say
//!   nothing about consensus or policy; `NotVerifiable` renders as an
//!   explicit state -- material that cannot be interpreted is never claimed
//!   as a failure of the signature.
//! - A taproot digest without the prevout data it commits to renders as an
//!   explicit state naming what is missing; no digest is computed from
//!   partial data. Other sighash failures (bad index, invalid type, missing
//!   segwit prevouts) are data errors (exit 3).

use crate::cli::{Format, SighashCommand, SighashExplainArgs, SighashSubcommand};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::SighashExplainReport;
use bitcoin::hex::{DisplayHex as _, FromHex};
use bitcoin::{OutPoint, ScriptBuf, Transaction, TxOut};
use std::collections::HashMap;

/// Runs one `anvil sighash ...` invocation.
pub fn run(command: SighashCommand) -> Result<Output, CliError> {
    match command.subcommand {
        SighashSubcommand::Explain(args) => explain(args),
    }
}

/// `anvil sighash explain <TX-HEX|-> --input IDX --sighash-type NAME
/// [--prevout TXID:VOUT:SATS:SCRIPT ...] [--sig SIGHEX --pubkey KEY]`.
pub fn explain(args: SighashExplainArgs) -> Result<Output, CliError> {
    let hex_input = super::read_input(&args.tx)?;
    let raw = Vec::from_hex(&hex_input).map_err(CliError::data)?;
    let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let prevouts = align_prevouts(&tx, &args.prevout)?;
    let sighash_type = args.sighash_type.to_consensus_u32();
    let report = match anvil_core::explain(&tx, args.input, sighash_type, &prevouts) {
        Ok(explanation) => {
            let verdict = match (&args.sig, &args.pubkey) {
                // clap enforces both-or-neither (`requires`); the None pair
                // means no verification was requested.
                (Some(sig), Some(pubkey)) => {
                    let pubkey_bytes = Vec::from_hex(pubkey).map_err(CliError::data)?;
                    Some(
                        anvil_core::verify(
                            &tx,
                            args.input,
                            sighash_type,
                            sig,
                            &pubkey_bytes,
                            &prevouts,
                        )
                        .map_err(CliError::data)?,
                    )
                }
                (None, None) => None,
                (Some(_), None) | (None, Some(_)) => {
                    unreachable!("clap `requires` keeps --sig and --pubkey together")
                }
            };
            SighashExplainReport::Explained {
                explanation: Box::new(explanation),
                verdict,
            }
        }
        // A taproot signature commits to every prevout's amount and
        // scriptPubKey; without them the honest report is the state itself.
        Err(anvil_core::SighashError::TaprootNeedsPrevouts { input, missing }) => {
            SighashExplainReport::TaprootNeedsPrevouts { input, missing }
        }
        Err(error) => return Err(CliError::data(error)),
    };
    let stdout = match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::sighash_explain(&report),
    };
    // An `Invalid` verdict is a failed validation verdict (exit 3, report
    // still printed); `NotVerifiable` and the needs-prevouts state are
    // explicit not-checked states, not failures (spec section 7).
    let exit_code = match &report {
        SighashExplainReport::Explained {
            explanation: _,
            verdict: Some(anvil_core::SignatureValidity::Invalid { reason: _ }),
        } => output::EXIT_VALIDATION_FAILED,
        _ => output::EXIT_OK,
    };
    Ok(Output::with_verdict(stdout, String::new(), exit_code))
}

/// One `TXID:VOUT:SATS:SCRIPT-HEX` value: the full output an input spends.
/// The script is part of the spec because the digest commits to it; an
/// amount alone cannot produce an honest digest.
fn parse_prevout(spec: &str) -> Result<(OutPoint, TxOut), CliError> {
    let mut fields = spec.split(':');
    let (Some(txid), Some(vout), Some(sats), Some(script_hex), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err(CliError::msg(format!(
            "malformed --prevout {spec:?}: expected TXID:VOUT:SATS:SCRIPT (the digest commits to the scriptPubKey, so it is part of the spec)"
        )));
    };
    let txid = super::parse_txid(txid)?;
    let vout: u32 = vout.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed --prevout {spec:?}: vout {vout:?} is not a u32"
        ))
    })?;
    let value = super::parse_amount(&format!("--prevout {spec:?}"), sats)?;
    let script_pubkey = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
    Ok((
        OutPoint::new(txid, vout),
        TxOut {
            value,
            script_pubkey,
        },
    ))
}

/// Places the supplied prevouts at their outpoints' input positions; inputs
/// without a supplied prevout stay `None` so the library names exactly what
/// was missing instead of digesting partial data.
fn align_prevouts(tx: &Transaction, specs: &[String]) -> Result<Vec<Option<TxOut>>, CliError> {
    let mut supplied: HashMap<OutPoint, TxOut> = HashMap::new();
    for spec in specs {
        let (outpoint, txout) = parse_prevout(spec)?;
        match supplied.insert(outpoint, txout.clone()) {
            // Same output twice is harmless (idempotent); conflicting data
            // would make the digest depend on which spec won.
            Some(existing) if existing != txout => {
                return Err(CliError::msg(format!(
                    "conflicting --prevout values for {outpoint}: {} sat {} vs {} sat {}",
                    existing.value.to_sat(),
                    existing.script_pubkey.as_bytes().as_hex(),
                    txout.value.to_sat(),
                    txout.script_pubkey.as_bytes().as_hex()
                )));
            }
            _ => {}
        }
    }
    Ok(tx
        .input
        .iter()
        .map(|input| supplied.get(&input.previous_output).cloned())
        .collect())
}

#[cfg(test)]
mod tests;
