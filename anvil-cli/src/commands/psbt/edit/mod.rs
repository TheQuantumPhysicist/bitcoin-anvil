//! `anvil psbt edit`: one explicit edit operation per invocation, wired 1:1
//! to the anvil-psbt edit functions.
//!
//! - The output PSBT is always re-serialized from the library outcome;
//!   nothing here mutates PSBT fields directly.
//! - Every operation validates the PSBT shape and refuses finalized PSBTs
//!   before touching anything (library contract); the invalidation report
//!   (which signature metadata the edit invalidated, and why) and any edit
//!   warning (a nonzero OP_RETURN value) go to stderr as JSON when non-empty,
//!   the same channel `tx edit` uses.
//! - Input and output maps ride along untouched: a PSBT's UTXO data (the
//!   amounts the fee seam reads) is preserved by construction.

use crate::cli::{PsbtEditArgs, PsbtEditOp, PsbtSource};
use crate::commands::psbt::parse_psbt_text;
use crate::commands::{
    checked_amount, multisig_script_pubkey, read_input, replay_mark_payload,
    script_pubkey_from_address_or_script,
};
use crate::error::CliError;
use crate::output::{self, Output};
use bitcoin::absolute::LockTime;
use bitcoin::hex::FromHex;
use bitcoin::psbt;
use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};

/// Runs one `anvil psbt edit <op> --psbt <BASE64|HEX|->` invocation: edited
/// PSBT base64 on stdout, the invalidation/warning report as JSON on stderr
/// when non-empty.
pub fn run(args: PsbtEditArgs) -> Result<Output, CliError> {
    run_op(&args.op)
}

/// Dispatches one edit operation; every variant is destructured completely so
/// a new field or operation forces a decision here.
fn run_op(op: &PsbtEditOp) -> Result<Output, CliError> {
    match op {
        PsbtEditOp::AddInput {
            psbt_source,
            txid,
            vout,
            sequence,
        } => run_with(psbt_source, |psbt| {
            let previous_txid = crate::commands::parse_txid(txid)?;
            // The unsigned transaction of a PSBT carries no scriptSigs; the
            // input map (UTXO data, derivations) starts empty.
            let input = TxIn {
                previous_output: OutPoint::new(previous_txid, *vout),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(*sequence),
                witness: Witness::new(),
            };
            anvil_psbt::add_input(psbt, input, psbt::Input::default()).map_err(CliError::data)
        }),
        PsbtEditOp::AddOutput {
            psbt_source,
            profile,
            address_or_script,
            value_sats,
        } => run_with(psbt_source, |psbt| {
            let value = checked_amount(*value_sats)?;
            let script_pubkey = script_pubkey_from_address_or_script(address_or_script, *profile)?;
            anvil_psbt::add_output(
                psbt,
                TxOut {
                    value,
                    script_pubkey,
                },
                psbt::Output::default(),
            )
            .map_err(CliError::data)
        }),
        PsbtEditOp::AddScriptOutput {
            psbt_source,
            script_hex,
            value_sats,
        } => run_with(psbt_source, |psbt| {
            let value = checked_amount(*value_sats)?;
            let script_pubkey = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
            anvil_psbt::add_output(
                psbt,
                TxOut {
                    value,
                    script_pubkey,
                },
                psbt::Output::default(),
            )
            .map_err(CliError::data)
        }),
        PsbtEditOp::AddMultisigOutput {
            psbt_source,
            required,
            pubkeys,
            value_sats,
        } => run_with(psbt_source, |psbt| {
            let (script_pubkey, warnings) = multisig_script_pubkey(*required, pubkeys)?;
            let value = checked_amount(*value_sats)?;
            let mut outcome = anvil_psbt::add_output(
                psbt,
                TxOut {
                    value,
                    script_pubkey,
                },
                psbt::Output::default(),
            )
            .map_err(CliError::data)?;
            outcome.report.warnings = warnings;
            Ok(outcome)
        }),
        PsbtEditOp::RemoveInput { psbt_source, index } => run_with(psbt_source, |psbt| {
            anvil_psbt::remove_input(psbt, *index).map_err(CliError::data)
        }),
        PsbtEditOp::RemoveOutput { psbt_source, index } => run_with(psbt_source, |psbt| {
            anvil_psbt::remove_output(psbt, *index).map_err(CliError::data)
        }),
        PsbtEditOp::ReplaceInput {
            psbt_source,
            index,
            txid,
            vout,
            sequence,
        } => run_with(psbt_source, |psbt| {
            let previous_txid = crate::commands::parse_txid(txid)?;
            // The replacement starts like an added input: empty scriptSig
            // (a PSBT's unsigned transaction carries none) and an empty map.
            let input = TxIn {
                previous_output: OutPoint::new(previous_txid, *vout),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(*sequence),
                witness: Witness::new(),
            };
            replace_input(psbt, *index, input)
        }),
        PsbtEditOp::ReplaceOutput {
            psbt_source,
            index,
            script_hex,
            value_sats,
        } => run_with(psbt_source, |psbt| {
            let value = checked_amount(*value_sats)?;
            let script_pubkey = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
            replace_output(
                psbt,
                *index,
                TxOut {
                    value,
                    script_pubkey,
                },
            )
        }),
        PsbtEditOp::ReplayMark {
            psbt_source,
            payload,
        } => run_with(psbt_source, |psbt| {
            let payload = replay_mark_payload(payload)?;
            anvil_psbt::add_op_return(psbt, &payload).map_err(CliError::data)
        }),
        PsbtEditOp::SetValue {
            psbt_source,
            index,
            value_sats,
        } => run_with(psbt_source, |psbt| {
            let value = checked_amount(*value_sats)?;
            anvil_psbt::set_value(psbt, *index, value).map_err(CliError::data)
        }),
        PsbtEditOp::SetScriptPubkey {
            psbt_source,
            index,
            script_pubkey_hex,
        } => run_with(psbt_source, |psbt| {
            let script_pubkey = ScriptBuf::from_hex(script_pubkey_hex).map_err(CliError::data)?;
            anvil_psbt::set_script_pubkey(psbt, *index, script_pubkey).map_err(CliError::data)
        }),
        PsbtEditOp::SetRedeemScript {
            psbt_source,
            index,
            script_hex,
        } => run_with(psbt_source, |psbt| {
            let script = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
            anvil_psbt::set_redeem_script(psbt, *index, script).map_err(CliError::data)
        }),
        PsbtEditOp::SetWitnessScript {
            psbt_source,
            index,
            script_hex,
        } => run_with(psbt_source, |psbt| {
            let script = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
            anvil_psbt::set_witness_script(psbt, *index, script).map_err(CliError::data)
        }),
        PsbtEditOp::SetSequence {
            psbt_source,
            index,
            sequence,
        } => run_with(psbt_source, |psbt| {
            anvil_psbt::set_sequence(psbt, *index, Sequence::from_consensus(*sequence))
                .map_err(CliError::data)
        }),
        PsbtEditOp::SetLocktime {
            psbt_source,
            locktime,
        } => run_with(psbt_source, |psbt| {
            anvil_psbt::set_locktime(psbt, LockTime::from_consensus(*locktime))
                .map_err(CliError::data)
        }),
        PsbtEditOp::AddOpReturn {
            psbt_source,
            data_hex,
            value,
        } => run_with(psbt_source, |psbt| {
            let data = Vec::from_hex(data_hex).map_err(CliError::data)?;
            let value = match value {
                // Zero is the default: a nonzero value on an unspendable
                // output is unrecoverable (spec section 9).
                Some(value_sats) => checked_amount(*value_sats)?,
                None => bitcoin::Amount::ZERO,
            };
            anvil_psbt::add_op_return_with_value(psbt, &data, value).map_err(CliError::data)
        }),
    }
}

/// Replaces the input at `index` in one composed op: the transaction layer
/// through anvil-core's position-preserving replace, the replaced input's
/// map reset to the empty default (an added input's starting map: the old
/// map's UTXO and signature data belong to the replaced outpoint). The
/// report is the engine remove op's destroyed-metadata report, reused
/// verbatim, so ONE report covers the composed op -- a remove report
/// beside an add report would name two operations. It also carries the
/// shape/finalized refusals and the typed input bounds check.
fn replace_input(
    psbt: &psbt::Psbt,
    index: usize,
    input: TxIn,
) -> Result<anvil_psbt::PsbtEditOutcome, CliError> {
    let report = anvil_psbt::remove_input(psbt, index)
        .map_err(CliError::data)?
        .report;
    let outcome =
        anvil_core::replace_input(&psbt.unsigned_tx, index, input, &[]).map_err(CliError::data)?;
    let mut edited = psbt.clone();
    edited.unsigned_tx = outcome.transaction;
    // The one targeted write: the replaced input's own map entry.
    // anvil-psbt exposes no map-replace seam (the same reported gap as
    // the partial-signature insert in `psbt sign`); remove_input above
    // validated the maps aligned and `index` in range, so the entry
    // exists and the counts stay aligned by construction.
    *edited
        .inputs
        .get_mut(index)
        .expect("remove_input validated the maps aligned and the index in range") =
        psbt::Input::default();
    Ok(anvil_psbt::PsbtEditOutcome {
        psbt: edited,
        report,
    })
}

/// Replaces the output at `index` in one composed op: the transaction layer
/// through anvil-core's position-preserving replace, the replaced output's
/// map reset to the empty default (an added output's starting map). The
/// report is the engine remove op's invalidated-metadata report, reused
/// verbatim (ONE report for the composed op), with its shape/finalized
/// refusals and the typed output bounds check.
fn replace_output(
    psbt: &psbt::Psbt,
    index: usize,
    output: TxOut,
) -> Result<anvil_psbt::PsbtEditOutcome, CliError> {
    let report = anvil_psbt::remove_output(psbt, index)
        .map_err(CliError::data)?
        .report;
    let outcome = anvil_core::replace_output(&psbt.unsigned_tx, index, output, &[])
        .map_err(CliError::data)?;
    let mut edited = psbt.clone();
    edited.unsigned_tx = outcome.transaction;
    // The one targeted write (see replace_input): the maps stay aligned by
    // construction, so the entry exists.
    *edited
        .outputs
        .get_mut(index)
        .expect("remove_output validated the maps aligned and the index in range") =
        psbt::Output::default();
    Ok(anvil_psbt::PsbtEditOutcome {
        psbt: edited,
        report,
    })
}

/// Loads the PSBT named by `psbt_source` (base64/hex or `-` for standard
/// input), applies one edit closure, and prints the outcome: edited PSBT
/// base64 on stdout, the non-empty invalidation/warning report as JSON on
/// stderr.
fn run_with(
    psbt_source: &PsbtSource,
    edit: impl Fn(&psbt::Psbt) -> Result<anvil_psbt::PsbtEditOutcome, CliError>,
) -> Result<Output, CliError> {
    let text = read_input(&psbt_source.psbt)?;
    let psbt = parse_psbt_text(&text, psbt_source.encoding)?;
    let outcome = edit(&psbt)?;
    let stderr = if outcome.report.invalidated.is_empty() && outcome.report.warnings.is_empty() {
        String::new()
    } else {
        output::json(&outcome.report)?
    };
    Ok(Output::with_verdict(
        format!("{}\n", anvil_psbt::to_base64(&outcome.psbt)),
        stderr,
        output::EXIT_OK,
    ))
}

#[cfg(test)]
mod tests;
