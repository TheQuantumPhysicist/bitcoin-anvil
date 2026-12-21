//! `anvil tx edit`: one explicit edit operation per invocation, wired 1:1 to
//! the anvil-core edit functions.
//!
//! - The output transaction is always re-serialized from the core outcome;
//!   nothing here mutates transaction fields directly.
//! - Reordering is a caller-supplied permutation of ALL indices, applied as a
//!   composition of the core reorder moves; an implicit reorder is impossible
//!   by construction (every other op only appends, removes, or edits fields).
//! - The invalidation report tracks the inputs that carry signature material
//!   in the source transaction (per anvil-core's validity layer); when the
//!   layer is unreachable, all inputs are tracked conservatively. The report
//!   is a triage aid, never a signature-validity claim.

use crate::cli::{EditArgs, EditOp, TxSource};
use crate::commands::read_input;
use crate::error::CliError;
use crate::output::{self, Output};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

/// Runs one `anvil tx edit <op> --tx <HEX|->` invocation: edited hex on
/// stdout, the invalidation report as JSON on stderr when non-empty.
pub fn run(args: EditArgs) -> Result<Output, CliError> {
    run_op(&args.op)
}

/// Dispatches one edit operation; every variant is destructured completely so
/// a new field or operation forces a decision here.
fn run_op(op: &EditOp) -> Result<Output, CliError> {
    match op {
        EditOp::AddInput {
            tx_source,
            txid,
            vout,
            script_sig_hex,
            sequence,
        } => run_with(tx_source, |tx, tracked| {
            let previous_txid = crate::commands::parse_txid(txid)?;
            let script_sig = ScriptBuf::from_hex(script_sig_hex).map_err(CliError::data)?;
            let input = TxIn {
                previous_output: OutPoint::new(previous_txid, *vout),
                script_sig,
                sequence: Sequence::from_consensus(*sequence),
                witness: Witness::new(),
            };
            anvil_core::add_input(tx, input, tracked).map_err(CliError::data)
        }),
        EditOp::AddOutput {
            tx_source,
            profile,
            address_or_script,
            value_sats,
        } => run_with(tx_source, |tx, tracked| {
            let value = crate::commands::checked_amount(*value_sats)?;
            let script_pubkey =
                crate::commands::script_pubkey_from_address_or_script(address_or_script, *profile)?;
            anvil_core::add_output(
                tx,
                TxOut {
                    value,
                    script_pubkey,
                },
                tracked,
            )
            .map_err(CliError::data)
        }),
        EditOp::AddScriptOutput {
            tx_source,
            script_hex,
            value_sats,
        } => run_with(tx_source, |tx, tracked| {
            let value = crate::commands::checked_amount(*value_sats)?;
            let script_pubkey = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
            anvil_core::add_output(
                tx,
                TxOut {
                    value,
                    script_pubkey,
                },
                tracked,
            )
            .map_err(CliError::data)
        }),
        EditOp::AddMultisigOutput {
            tx_source,
            required,
            pubkeys,
            value_sats,
        } => run_with(tx_source, |tx, tracked| {
            let (script_pubkey, warnings) =
                crate::commands::multisig_script_pubkey(*required, pubkeys)?;
            let value = crate::commands::checked_amount(*value_sats)?;
            let mut outcome = anvil_core::add_output(
                tx,
                TxOut {
                    value,
                    script_pubkey,
                },
                tracked,
            )
            .map_err(CliError::data)?;
            outcome.report.warnings = warnings;
            Ok(outcome)
        }),
        EditOp::AddOpReturn {
            tx_source,
            data_hex,
            value,
        } => run_with(tx_source, |tx, tracked| {
            let data = Vec::from_hex(data_hex).map_err(CliError::data)?;
            let value = match value {
                // Zero is the default: a nonzero value on an unspendable
                // output is unrecoverable (spec section 9).
                Some(value_sats) => crate::commands::checked_amount(*value_sats)?,
                None => bitcoin::Amount::ZERO,
            };
            anvil_core::add_op_return_with_value(tx, &data, value, tracked).map_err(CliError::data)
        }),
        EditOp::RemoveInput { tx_source, index } => run_with(tx_source, |tx, tracked| {
            anvil_core::remove_input(tx, *index, tracked).map_err(CliError::data)
        }),
        EditOp::RemoveOutput { tx_source, index } => run_with(tx_source, |tx, tracked| {
            anvil_core::remove_output(tx, *index, tracked).map_err(CliError::data)
        }),
        EditOp::ReplaceInput {
            tx_source,
            index,
            txid,
            vout,
            script_sig_hex,
            sequence,
        } => run_with(tx_source, |tx, tracked| {
            let previous_txid = crate::commands::parse_txid(txid)?;
            let script_sig = ScriptBuf::from_hex(script_sig_hex).map_err(CliError::data)?;
            let input = TxIn {
                previous_output: OutPoint::new(previous_txid, *vout),
                script_sig,
                sequence: Sequence::from_consensus(*sequence),
                witness: Witness::new(),
            };
            anvil_core::replace_input(tx, *index, input, tracked).map_err(CliError::data)
        }),
        EditOp::ReplaceOutput {
            tx_source,
            index,
            script_hex,
            value_sats,
        } => run_with(tx_source, |tx, tracked| {
            let value = crate::commands::checked_amount(*value_sats)?;
            let script_pubkey = ScriptBuf::from_hex(script_hex).map_err(CliError::data)?;
            anvil_core::replace_output(
                tx,
                *index,
                TxOut {
                    value,
                    script_pubkey,
                },
                tracked,
            )
            .map_err(CliError::data)
        }),
        EditOp::ReorderInputs { tx_source, order } => run_with(tx_source, |tx, tracked| {
            apply_permutation(
                tx,
                order,
                tracked,
                tx.input.len(),
                "input",
                anvil_core::reorder_input,
            )
        }),
        EditOp::ReorderOutputs { tx_source, order } => run_with(tx_source, |tx, tracked| {
            apply_permutation(
                tx,
                order,
                tracked,
                tx.output.len(),
                "output",
                anvil_core::reorder_output,
            )
        }),
        EditOp::SetVersion {
            tx_source,
            new_version,
        } => run_with(tx_source, |tx, tracked| {
            anvil_core::set_version(tx, Version(*new_version), tracked).map_err(CliError::data)
        }),
        EditOp::SetLocktime {
            tx_source,
            locktime,
        } => run_with(tx_source, |tx, tracked| {
            anvil_core::set_locktime(tx, LockTime::from_consensus(*locktime), tracked)
                .map_err(CliError::data)
        }),
        EditOp::SetSequence {
            tx_source,
            index,
            sequence,
        } => run_with(tx_source, |tx, tracked| {
            anvil_core::set_sequence(tx, *index, Sequence::from_consensus(*sequence), tracked)
                .map_err(CliError::data)
        }),
    }
}

/// Loads the transaction named by `tx_source` (hex or `-` for standard
/// input), derives the tracked-signature list through the shared
/// `tx::tracked_signatures` seam, and applies one edit closure.
fn run_with(
    tx_source: &TxSource,
    edit: impl Fn(&Transaction, &[usize]) -> Result<anvil_core::EditOutcome, CliError>,
) -> Result<Output, CliError> {
    let hex_input = read_input(&tx_source.tx)?;
    let raw = Vec::from_hex(&hex_input).map_err(CliError::data)?;
    let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let tracked = super::tracked_signatures(&hex_input, &tx)?;
    let outcome = edit(&tx, &tracked)?;
    let edited_hex = bitcoin::consensus::serialize(&outcome.transaction)
        .as_hex()
        .to_string();
    let stderr =
        if outcome.report.invalidated_inputs.is_empty() && outcome.report.warnings.is_empty() {
            String::new()
        } else {
            output::json(&outcome.report)?
        };
    Ok(Output::with_verdict(
        format!("{edited_hex}\n"),
        stderr,
        output::EXIT_OK,
    ))
}

/// Applies an explicit permutation as a composition of anvil-core reorder
/// moves.
///
/// `order[p]` names the original index that becomes position `p`; the list
/// must be a permutation of `0..count`. The arrangement of original indices
/// is tracked explicitly, so each move targets the position that currently
/// holds the wanted element, and the tracked-signature list is remapped
/// through every move. Every move invalidates every tracked signature
/// (signatures commit to the outpoint order), so the composed report is the
/// last move's, with its indices remapped onto the final arrangement; an
/// identity permutation changes nothing and reports nothing.
fn apply_permutation(
    tx: &Transaction,
    order: &[usize],
    tracked: &[usize],
    count: usize,
    side: &str,
    move_op: impl Fn(
        &Transaction,
        usize,
        usize,
        &[usize],
    ) -> Result<anvil_core::EditOutcome, anvil_core::EditError>,
) -> Result<anvil_core::EditOutcome, CliError> {
    if order.len() != count {
        return Err(CliError::msg(format!(
            "{side} reorder needs exactly {count} index(es), got {}",
            order.len()
        )));
    }
    let mut seen = vec![false; count];
    for &index in order {
        if index >= count {
            return Err(CliError::msg(format!(
                "{side} reorder index {index} out of range for {count} {side}(s)"
            )));
        }
        if seen[index] {
            return Err(CliError::msg(format!(
                "{side} reorder index {index} appears twice; a reorder is a permutation, not a filter"
            )));
        }
        seen[index] = true;
    }

    // arrangement[position] = original index currently at that position.
    let mut arrangement: Vec<usize> = (0..count).collect();
    let mut current = tx.clone();
    let mut tracked_now = tracked.to_vec();
    let mut report = anvil_core::EditReport {
        invalidated_inputs: Vec::new(),
        warnings: Vec::new(),
    };
    for (target, &wanted) in order.iter().enumerate() {
        let from = arrangement
            .iter()
            .position(|&original| original == wanted)
            .expect("permutation validated above: every original index is in the arrangement exactly once");
        if from != target {
            let outcome = move_op(&current, from, target, &tracked_now).map_err(CliError::data)?;
            current = outcome.transaction;
            for index in &mut tracked_now {
                *index = index_after_move(*index, from, target);
            }
            let moved = arrangement.remove(from);
            arrangement.insert(target, moved);
            // Each move's report names every tracked signature; the last
            // move's covers them all. Its indices are the pre-move
            // positions, remapped once so they match the composed
            // transaction's final arrangement.
            report = outcome.report;
            for entry in &mut report.invalidated_inputs {
                entry.index = index_after_move(entry.index, from, target);
            }
        }
    }
    Ok(anvil_core::EditOutcome {
        transaction: current,
        report,
    })
}

/// New index of a tracked signature through a move (from -> to, others
/// shifting); mirrors the core reorder's index semantics.
fn index_after_move(index: usize, from: usize, to: usize) -> usize {
    if index == from {
        to
    } else if from < to && index > from && index <= to {
        index - 1
    } else if to < from && index >= to && index < from {
        index + 1
    } else {
        index
    }
}

#[cfg(test)]
mod tests;
