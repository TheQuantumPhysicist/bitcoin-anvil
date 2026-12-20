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

use super::parse_txid;
use crate::cli::{EditArgs, EditOp, TxSource};
use crate::commands::read_input;
use crate::error::CliError;
use crate::output::{self, Output};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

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
            let previous_txid = parse_txid(txid)?;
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
            let value = checked_value(*value_sats)?;
            let script_pubkey = script_pubkey_from_address_or_script(address_or_script, *profile)?;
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
        EditOp::RemoveInput { tx_source, index } => run_with(tx_source, |tx, tracked| {
            anvil_core::remove_input(tx, *index, tracked).map_err(CliError::data)
        }),
        EditOp::RemoveOutput { tx_source, index } => run_with(tx_source, |tx, tracked| {
            anvil_core::remove_output(tx, *index, tracked).map_err(CliError::data)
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
/// input), derives the tracked-signature list, and applies one edit closure.
fn run_with(
    tx_source: &TxSource,
    edit: impl Fn(&Transaction, &[usize]) -> Result<anvil_core::EditOutcome, CliError>,
) -> Result<Output, CliError> {
    let hex_input = read_input(&tx_source.tx)?;
    let raw = Vec::from_hex(&hex_input).map_err(CliError::data)?;
    let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let tracked = tracked_signatures(&hex_input, &tx)?;
    let outcome = edit(&tx, &tracked)?;
    let edited_hex = bitcoin::consensus::serialize(&outcome.transaction)
        .as_hex()
        .to_string();
    let stderr = if outcome.report.invalidated_inputs.is_empty() {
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

/// Input value in satoshis, guarded against the engine's consensus money cap
/// so an impossible amount never reaches an edit.
fn checked_value(value_sats: u64) -> Result<Amount, CliError> {
    if value_sats > Amount::MAX_MONEY.to_sat() {
        return Err(CliError::msg(format!(
            "value {value_sats} sat exceeds the consensus cap of {} sat (21,000,000 BTC)",
            Amount::MAX_MONEY.to_sat()
        )));
    }
    Ok(Amount::from_sat(value_sats))
}

/// Indices of inputs that carry signature material in the source transaction,
/// per anvil-core's validity layer. Both `Signed` and `Unknown` carry material
/// (interpretable or not), so both are tracked; `Unsigned` is not. When the
/// signature layer was not reached, all inputs are tracked: over-reporting an
/// invalidation is conservative, under-reporting would hide one.
fn tracked_signatures(hex_input: &str, tx: &Transaction) -> Result<Vec<usize>, CliError> {
    let report = anvil_core::validity_hex(hex_input);
    match &report.signatures {
        anvil_core::SignatureLayer::PerInput(statuses) => Ok(statuses
            .iter()
            .enumerate()
            .filter_map(|(index, status)| match status {
                anvil_core::SignatureStatus::Signed { .. }
                | anvil_core::SignatureStatus::Unknown { .. } => Some(index),
                anvil_core::SignatureStatus::Unsigned => None,
            })
            .collect()),
        // The parse layer already rejected this input, so the edit above
        // fails before these indices are used; the conservative set keeps
        // the function total without pretending a verdict was reached.
        anvil_core::SignatureLayer::NotReached => Ok((0..tx.input.len()).collect()),
    }
}

/// Applies an explicit permutation as a composition of anvil-core reorder
/// moves.
///
/// `order[p]` names the original index that becomes position `p`; the list
/// must be a permutation of `0..count`. The arrangement of original indices
/// is tracked explicitly, so each move targets the position that currently
/// holds the wanted element, and the tracked-signature list is remapped
/// through every move. Reports of the moves are empty by core contract
/// (reordering is user-committed), so the composed outcome's report is empty.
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
        }
    }
    Ok(anvil_core::EditOutcome {
        transaction: current,
        report: anvil_core::EditReport {
            invalidated_inputs: Vec::new(),
        },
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

/// Resolves `add-output`'s target: an address string first, then raw script
/// hex. An address is decoded through anvil-keys against the explicit profile
/// (spec section 20: a wrong-network address is a data error naming both
/// networks, never silently accepted); only a string that is not an address
/// at all falls back to script hex.
fn script_pubkey_from_address_or_script(
    address_or_script: &str,
    profile: anvil_chain::ChainProfile,
) -> Result<ScriptBuf, CliError> {
    match anvil_keys::address::decode_address(address_or_script, profile) {
        Ok(decoded) => Ok(decoded.to_address().script_pubkey()),
        // Not an address at all: the string may still be raw script hex.
        Err(anvil_keys::AddressError::Parse { .. }) => {
            ScriptBuf::from_hex(address_or_script).map_err(CliError::data)
        }
        Err(error) => Err(CliError::data(error)),
    }
}

#[cfg(test)]
mod tests;
