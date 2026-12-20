//! Structured field-level diff of two transactions (spec section 8:
//! "View a transaction diff").
//!
//! - `diff` is a pure function; the result carries only what changed, at
//!   input/output/field granularity.
//! - Money fields serialize as integer satoshis (see `serde_sats`).
//! - Added/removed are positional: inputs and outputs are compared by index;
//!   an index present in one side only is added or removed.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction};
use serde::Serialize;

/// Field-level diff of two transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransactionDiff {
    /// New version when it changed.
    pub version: Option<Version>,
    /// New locktime when it changed.
    pub lock_time: Option<LockTime>,
    /// Input-list diff.
    pub inputs: InputListDiff,
    /// Output-list diff.
    pub outputs: OutputListDiff,
}

/// Input-list diff: added, removed, and changed inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputListDiff {
    /// Indices present in the second transaction only.
    pub added: Vec<usize>,
    /// Indices present in the first transaction only.
    pub removed: Vec<usize>,
    /// Field-level changes at shared indices.
    pub changed: Vec<InputChanged>,
}

/// Field-level change of one input; only differing fields are `Some`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputChanged {
    /// Index of the changed input.
    pub index: usize,
    /// New outpoint when it changed.
    pub previous_output: Option<OutPoint>,
    /// New scriptSig when it changed.
    pub script_sig: Option<ScriptBuf>,
    /// New sequence when it changed.
    pub sequence: Option<Sequence>,
    /// New witness items when the stack changed.
    pub witness: Option<Vec<Vec<u8>>>,
}

/// Output-list diff: added, removed, and changed outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutputListDiff {
    /// Indices present in the second transaction only.
    pub added: Vec<usize>,
    /// Indices present in the first transaction only.
    pub removed: Vec<usize>,
    /// Field-level changes at shared indices.
    pub changed: Vec<OutputChanged>,
}

/// Field-level change of one output; only differing fields are `Some`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutputChanged {
    /// Index of the changed output.
    pub index: usize,
    /// New value when it changed.
    #[serde(serialize_with = "crate::serde_sats::option_amount_as_sat")]
    pub value: Option<bitcoin::Amount>,
    /// New scriptPubKey when it changed.
    pub script_pubkey: Option<ScriptBuf>,
}

/// Diff two transactions field by field. Pure function.
pub fn diff(a: &Transaction, b: &Transaction) -> TransactionDiff {
    TransactionDiff {
        version: if a.version == b.version {
            None
        } else {
            Some(b.version)
        },
        lock_time: if a.lock_time == b.lock_time {
            None
        } else {
            Some(b.lock_time)
        },
        inputs: diff_inputs(a, b),
        outputs: diff_outputs(a, b),
    }
}

/// Diff the input lists of two transactions.
fn diff_inputs(a: &Transaction, b: &Transaction) -> InputListDiff {
    let shared = a.input.len().min(b.input.len());
    let changed = (0..shared)
        .filter_map(|index| input_changed(index, &a.input[index], &b.input[index]))
        .collect();
    InputListDiff {
        added: (shared..b.input.len()).collect(),
        removed: (shared..a.input.len()).collect(),
        changed,
    }
}

/// Field-level change of one input pair, if any field differs.
fn input_changed(index: usize, a: &bitcoin::TxIn, b: &bitcoin::TxIn) -> Option<InputChanged> {
    let previous_output = if a.previous_output == b.previous_output {
        None
    } else {
        Some(b.previous_output)
    };
    let script_sig = if a.script_sig == b.script_sig {
        None
    } else {
        Some(b.script_sig.clone())
    };
    let sequence = if a.sequence == b.sequence {
        None
    } else {
        Some(b.sequence)
    };
    let witness_items_a: Vec<Vec<u8>> = a.witness.iter().map(<[u8]>::to_vec).collect();
    let witness_items_b: Vec<Vec<u8>> = b.witness.iter().map(<[u8]>::to_vec).collect();
    let witness = if witness_items_a == witness_items_b {
        None
    } else {
        Some(witness_items_b)
    };
    let any_change = previous_output.is_some()
        || script_sig.is_some()
        || sequence.is_some()
        || witness.is_some();
    if any_change {
        Some(InputChanged {
            index,
            previous_output,
            script_sig,
            sequence,
            witness,
        })
    } else {
        None
    }
}

/// Diff the output lists of two transactions.
fn diff_outputs(a: &Transaction, b: &Transaction) -> OutputListDiff {
    let shared = a.output.len().min(b.output.len());
    let changed = (0..shared)
        .filter_map(|index| output_changed(index, &a.output[index], &b.output[index]))
        .collect();
    OutputListDiff {
        added: (shared..b.output.len()).collect(),
        removed: (shared..a.output.len()).collect(),
        changed,
    }
}

/// Field-level change of one output pair, if any field differs.
fn output_changed(index: usize, a: &bitcoin::TxOut, b: &bitcoin::TxOut) -> Option<OutputChanged> {
    let value = if a.value == b.value {
        None
    } else {
        Some(b.value)
    };
    let script_pubkey = if a.script_pubkey == b.script_pubkey {
        None
    } else {
        Some(b.script_pubkey.clone())
    };
    if value.is_some() || script_pubkey.is_some() {
        Some(OutputChanged {
            index,
            value,
            script_pubkey,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
