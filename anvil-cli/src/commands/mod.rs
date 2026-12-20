//! Command dispatch: one parsed clap invocation -> one finished output.

pub mod address;
pub mod key;
pub mod psbt;
pub mod script;
pub mod sighash;
pub mod tx;

use crate::cli::Command;
use crate::error::CliError;
use crate::output::Output;
use crate::reports::FeeReport;
use anvil_chain::ChainProfile;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, Txid};
use std::collections::HashMap;
use std::str::FromStr as _;

/// Runs one parsed command to its output.
pub fn dispatch(cli: crate::cli::Cli) -> Result<Output, CliError> {
    match cli.command {
        Command::Tx(tx) => tx::run(tx),
        Command::Script(script) => script::run(script),
        Command::Address(address) => address::run(address),
        Command::Key(key) => key::run(key),
        Command::Psbt(psbt) => psbt::run(psbt),
        Command::Sighash(sighash) => sighash::run(sighash),
    }
}

/// Resolves an input argument: `-` reads standard input (leading and
/// trailing whitespace trimmed), any other value is used verbatim. Serves
/// transaction/script hex AND key secrets alike: secrets are read from
/// standard input so they never sit in shell history or /proc cmdline (spec
/// section 18: never require secrets as command-line arguments).
pub fn read_input(arg: &str) -> Result<String, CliError> {
    if arg == "-" {
        read_trimmed(&mut std::io::stdin())
    } else {
        Ok(arg.to_owned())
    }
}

/// Reads everything from `reader` and trims surrounding whitespace: the exact
/// normalization `-` applies, extracted so tests can feed a reader without
/// owning the process's standard input.
fn read_trimmed(reader: &mut impl std::io::Read) -> Result<String, CliError> {
    let mut buffer = String::new();
    reader.read_to_string(&mut buffer)?;
    Ok(buffer.trim().to_owned())
}

/// Fails when more than one operand asks for standard input: it can be read
/// once per process, so a second `-` would silently diff empty data.
fn single_stdin_operand(operands: &[&str]) -> Result<(), CliError> {
    let stdin_count = operands.iter().filter(|operand| **operand == "-").count();
    if stdin_count > 1 {
        return Err(CliError::msg(format!(
            "only one operand may be `-`, got {stdin_count}"
        )));
    }
    Ok(())
}

/// Parses a txid string (display order) as a data-level check.
fn parse_txid(txid: &str) -> Result<Txid, CliError> {
    Txid::from_str(txid).map_err(CliError::data)
}

/// Output value in satoshis, guarded against the engine's consensus money
/// cap so an impossible amount never reaches an edit or a spec.
fn checked_amount(value_sats: u64) -> Result<Amount, CliError> {
    if value_sats > Amount::MAX_MONEY.to_sat() {
        return Err(CliError::msg(format!(
            "value {value_sats} sat exceeds the consensus cap of {} sat (21,000,000 BTC)",
            Amount::MAX_MONEY.to_sat()
        )));
    }
    Ok(Amount::from_sat(value_sats))
}

/// Satoshi amount from one decimal field of a larger spec; the context names
/// the whole spec in the error so failures point at the actual input.
fn parse_amount(context: &str, raw: &str) -> Result<Amount, CliError> {
    let value_sats: u64 = raw.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed {context}: {raw:?} is not a u64 satoshi amount"
        ))
    })?;
    checked_amount(value_sats)
}

/// The fee view over per-input prevout values, on anvil-core's fee seam:
/// exact fee plus floor sat/vbyte rate when every input is covered,
/// unknown-with-missing-count otherwise. Nothing is fabricated (spec 8).
fn fee_view(tx: &Transaction, prevouts: &[Option<Amount>]) -> Result<FeeReport, CliError> {
    let estimate = anvil_core::fee(tx, prevouts).map_err(CliError::data)?;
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

/// Outpoint values from `TXID:VOUT:SATS` specs (the `tx decode`/`tx validate`
/// `--prevout` form). Conflicting values for one outpoint are a data error:
/// the fee must not depend on which spec won.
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

/// One `TXID:VOUT:SATS` value: the amount of the output spent by input
/// (txid, vout). Malformed specs are data failures (exit code 3).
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
    let amount = parse_amount(&format!("--prevout {spec:?}"), sats)?;
    Ok((OutPoint::new(txid, vout), amount))
}

/// Resolves an `add-output` target: an address string first, then raw script
/// hex. An address is decoded through anvil-keys against the explicit profile
/// (spec section 20: a wrong-network address is a data error naming both
/// networks, never silently accepted); only a string that is not an address
/// at all falls back to script hex. Shared by `tx edit` and `psbt edit`.
fn script_pubkey_from_address_or_script(
    address_or_script: &str,
    profile: ChainProfile,
) -> Result<ScriptBuf, CliError> {
    match anvil_keys::address::decode_address(address_or_script, profile) {
        Ok(decoded) => Ok(decoded.to_address().script_pubkey()),
        // Not an address at all: the string may still be raw script hex.
        Err(anvil_keys::AddressError::Parse {
            input: _,
            source: _,
        }) => ScriptBuf::from_hex(address_or_script).map_err(CliError::data),
        Err(error) => Err(CliError::data(error)),
    }
}
