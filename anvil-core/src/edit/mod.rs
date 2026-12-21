//! Typed editing operations as pure functions (spec section 8).
//!
//! - Every operation takes a transaction and returns a NEW transaction plus
//!   an invalidation report; nothing mutates in place and no operation
//!   reorders anything implicitly.
//! - Reordering happens only through the explicit reorder operations, and a
//!   reorder is a user-committed statement of the new canonical order: the
//!   tool never reorders on its own. That rule governs the operation, not
//!   the report: the report still names every signature the move
//!   invalidated, so the user accepts the invalidations knowingly.
//! - Invalid operations (bad indices, out of range, monetary values
//!   outside the engine's consensus MAX_MONEY range) are typed errors,
//!   never panics and never silent corrections.
//! - The invalidation report is a triage aid over caller-supplied
//!   signature tracking; it is not a signature-validity claim. Every edited
//!   transaction must pass the validity layer before any trust decision
//!   (decode is not validation).

mod op_return;

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::{Amount, Sequence, Transaction, TxIn, TxOut};
pub use op_return::{
    OP_RETURN_PUSH_MAX, OP_RETURN_STANDARD_PAYLOAD_MAX, REPLAY_MARK_DEFAULT_PAYLOAD,
    add_op_return_with_value, op_return_output, replay_mark,
};
use serde::Serialize;
use thiserror::Error;

/// What one edit operation did: the new transaction and which tracked input
/// signatures it invalidated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditOutcome {
    /// The edited transaction.
    pub transaction: Transaction,
    /// Which tracked input signatures the edit invalidated.
    pub report: EditReport,
}

/// Which tracked input signatures an edit invalidated, with reasons.
///
/// "Tracked" means the caller supplied the indices of inputs that currently
/// carry signatures. The report never claims a signature is valid; it only
/// names which tracked signatures an edit destroyed or committed over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditReport {
    /// Tracked inputs whose signatures the edit invalidated.
    pub invalidated_inputs: Vec<InvalidatedInput>,
    /// Warnings the caller must surface (spec section 9: a nonzero value on
    /// an unspendable output cannot be recovered; a payload above a
    /// standardness limit is non-standard to relay). Empty unless the op
    /// constructs an output whose shape raises one.
    pub warnings: Vec<EditWarning>,
}

/// Non-fatal conditions an edit must surface (spec section 9: warn, never
/// refuse, a knowledgeable user). Shared vocabulary: the PSBT layer reports
/// the same variants, so callers see one vocabulary across both layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EditWarning {
    /// A nonzero value was assigned to an OP_RETURN output. An unspendable
    /// output's value is forever lost to the miners.
    NonzeroOpReturnValue,
    /// An OP_RETURN payload above the 80-byte standardness limit. The
    /// output is consensus-valid up to the push limit, but standard relay
    /// policy rejects it, so wallets and nodes may refuse to handle the
    /// transaction.
    NonstandardOpReturnPayload,
    /// A bare multisig output with more than 3 keys: consensus-valid, but
    /// standard relay policy rejects the output class above 3 keys.
    NonstandardBareMultisigKeys,
}

/// One tracked input's invalidated signature and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InvalidatedInput {
    /// Index of the input whose tracked signature was invalidated.
    pub index: usize,
    /// Why the edit invalidated it.
    pub reason: InvalidationReason,
}

/// Why an edit invalidated a tracked signature.
///
/// A signature commits to a sighash preimage that includes transaction
/// fields; an edit that changes committed data invalidates signatures that
/// cover it. Which fields a signature commits to depends on its sighash
/// type; the reasons here name the changed data conservatively for
/// SIGHASH_ALL-like coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum InvalidationReason {
    /// The output set changed. Every signature commits to the output
    /// set's values and serialization (except narrow ANYONECANPAY
    /// combinations); all tracked inputs are reported.
    OutputSetChanged,
    /// The input set changed. Every signature commits to the input
    /// vector's length and outpoint order (hashPrevouts / the txIn
    /// serialization), so any add, remove, replace, or reorder invalidates
    /// all tracked signatures.
    InputSetChanged,
    /// A committed transaction field was edited.
    FieldEdited(EditedField),
}

/// A transaction field an edit changed that signatures can commit to.
///
/// The last two variants are never produced by the transaction edit
/// operations here: they name script-map data that only the PSBT layer
/// (anvil-psbt) edits, kept in this enum so the invalidation vocabulary
/// stays shared instead of duplicated per layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EditedField {
    /// Transaction version (committed by segwit v0 and taproot sighash).
    Version,
    /// Locktime (committed when all sequences enable it).
    LockTime,
    /// An input's sequence (committed depending on sighash type).
    Sequence,
    /// A P2SH redeem script whose validation the signatures go through.
    RedeemScript,
    /// A P2WSH witness script whose validation the signatures go through.
    WitnessScript,
}

/// Edit operation failures: always an invalid operation, never invalid data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EditError {
    /// The input index is out of range.
    #[error("input index {index} out of range for {input_count} input(s)")]
    InputIndex {
        /// The rejected index.
        index: usize,
        /// Current input count.
        input_count: usize,
    },
    /// The output index is out of range.
    #[error("output index {index} out of range for {output_count} output(s)")]
    OutputIndex {
        /// The rejected index.
        index: usize,
        /// Current output count.
        output_count: usize,
    },
    /// OP_RETURN data exceeds the largest single-push encoding.
    #[error("OP_RETURN data of {len} bytes exceeds the {max} byte push limit")]
    OpReturnDataTooLong {
        /// Rejected data length.
        len: usize,
        /// Largest encodable length.
        max: usize,
    },
    /// An output value exceeds the engine's consensus money cap
    /// (`bitcoin::Amount::MAX_MONEY`, 21 million BTC in satoshis).
    #[error("output value of {sats} sat exceeds the consensus MAX_MONEY cap of {max_sats} sat")]
    ValueAboveMaxMoney {
        /// The rejected value in satoshis.
        sats: u64,
        /// The consensus cap in satoshis (`bitcoin::Amount::MAX_MONEY`).
        max_sats: u64,
    },
    /// The transaction's output-value sum exceeds MAX_MONEY: each output
    /// can sit inside the per-output cap while their sum leaves the
    /// consensus money range.
    #[error("output sum of {total_sats} sat exceeds the consensus MAX_MONEY cap of {max_sats} sat")]
    OutputSumAboveMaxMoney {
        /// The rejected sum in satoshis.
        total_sats: u128,
        /// The consensus cap in satoshis (`bitcoin::Amount::MAX_MONEY`).
        max_sats: u128,
    },
}

/// Add an input. Invalidates all tracked signatures: every signature
/// commits to the input vector's length and outpoint order (the sighash
/// preimage hashes the full txIn list), so appending an input moves
/// committed bytes under every tracked signature even though the existing
/// inputs' own fields are untouched.
///
/// Pure function. The added input must later be signed.
pub fn add_input(
    tx: &Transaction,
    input: TxIn,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let mut edited = tx.clone();
    edited.input.push(input);
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::InputSet, signed),
    })
}

/// Remove the input at `index`. Invalidates the tracked signatures of all
/// surviving inputs: the input vector they committed to is gone.
///
/// Pure function.
pub fn remove_input(
    tx: &Transaction,
    index: usize,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.input.len();
    if index >= count {
        return Err(EditError::InputIndex {
            index,
            input_count: count,
        });
    }
    let mut edited = tx.clone();
    edited.input.remove(index);
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::InputSet, signed),
    })
}

/// Replace the input at `index` with a new one. Invalidates the tracked
/// signatures of all inputs, including the replaced one.
///
/// Pure function.
pub fn replace_input(
    tx: &Transaction,
    index: usize,
    input: TxIn,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.input.len();
    if index >= count {
        return Err(EditError::InputIndex {
            index,
            input_count: count,
        });
    }
    let mut edited = tx.clone();
    edited.input[index] = input;
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::InputSet, signed),
    })
}

/// Move the input at `from` to position `to`, shifting the others.
///
/// An explicit reorder is user-committed (spec section 8: never reorder
/// automatically); that governs the operation, not the report. Every
/// signature commits to the outpoint order (hashPrevouts / the txIn
/// serialization), so the move invalidates all tracked signatures and the
/// report names them; the user may accept them knowingly. A same-index
/// reorder changes no byte and reports nothing. Pure function; other
/// inputs keep their relative order.
pub fn reorder_input(
    tx: &Transaction,
    from: usize,
    to: usize,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.input.len();
    if from >= count || to >= count {
        return Err(EditError::InputIndex {
            index: if from >= count { from } else { to },
            input_count: count,
        });
    }
    let mut edited = tx.clone();
    let moved = edited.input.remove(from);
    edited.input.insert(to, moved);
    validate_edited(&edited);
    let scope = if from == to {
        InvalidationScope::None
    } else {
        InvalidationScope::InputSet
    };
    Ok(EditOutcome {
        transaction: edited,
        report: report(scope, signed),
    })
}

/// Add an output. Invalidates all tracked signatures: every signature
/// commits to the output set. An output value, or the resulting
/// output-value sum, above the engine's consensus MAX_MONEY cap is
/// refused.
///
/// Pure function.
pub fn add_output(
    tx: &Transaction,
    output: TxOut,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    checked_output_value(output.value)?;
    let mut edited = tx.clone();
    edited.output.push(output);
    checked_output_sum(&edited.output)?;
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::OutputSet, signed),
    })
}

/// Remove the output at `index`. Invalidates all tracked signatures.
///
/// Pure function.
pub fn remove_output(
    tx: &Transaction,
    index: usize,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.output.len();
    if index >= count {
        return Err(EditError::OutputIndex {
            index,
            output_count: count,
        });
    }
    let mut edited = tx.clone();
    edited.output.remove(index);
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::OutputSet, signed),
    })
}

/// Replace the output at `index` with a new one. Invalidates all tracked
/// signatures. An output value, or the resulting output-value sum, above
/// the engine's consensus MAX_MONEY cap is refused.
///
/// Pure function.
pub fn replace_output(
    tx: &Transaction,
    index: usize,
    output: TxOut,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.output.len();
    if index >= count {
        return Err(EditError::OutputIndex {
            index,
            output_count: count,
        });
    }
    checked_output_value(output.value)?;
    let mut edited = tx.clone();
    edited.output[index] = output;
    checked_output_sum(&edited.output)?;
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::OutputSet, signed),
    })
}

/// Move the output at `from` to position `to`, shifting the others.
///
/// An explicit, user-committed reorder (see `reorder_input`); that governs
/// the operation, not the report. Every signature commits to the output
/// serialization, so the move invalidates all tracked signatures and the
/// report names them. A same-index reorder changes no byte and reports
/// nothing. Pure function; other outputs keep their relative order.
pub fn reorder_output(
    tx: &Transaction,
    from: usize,
    to: usize,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.output.len();
    if from >= count || to >= count {
        return Err(EditError::OutputIndex {
            index: if from >= count { from } else { to },
            output_count: count,
        });
    }
    let mut edited = tx.clone();
    let moved = edited.output.remove(from);
    edited.output.insert(to, moved);
    validate_edited(&edited);
    let scope = if from == to {
        InvalidationScope::None
    } else {
        InvalidationScope::OutputSet
    };
    Ok(EditOutcome {
        transaction: edited,
        report: report(scope, signed),
    })
}

/// Set the transaction version. Invalidates tracked signatures that commit
/// to the version (segwit v0 and taproot sighash do; legacy does not; all
/// are reported conservatively).
///
/// Pure function.
pub fn set_version(
    tx: &Transaction,
    version: Version,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let mut edited = tx.clone();
    edited.version = version;
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::Field(EditedField::Version), signed),
    })
}

/// Set the locktime. Invalidates all tracked signatures: locktime is
/// committed when all input sequences enable it (sighash-dependent; all are
/// reported conservatively).
///
/// Pure function.
pub fn set_locktime(
    tx: &Transaction,
    lock_time: LockTime,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let mut edited = tx.clone();
    edited.lock_time = lock_time;
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::Field(EditedField::LockTime), signed),
    })
}

/// Set the sequence of the input at `index`. Invalidates all tracked
/// signatures (sighash-dependent; all are reported conservatively).
///
/// Pure function.
pub fn set_sequence(
    tx: &Transaction,
    index: usize,
    sequence: Sequence,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let count = tx.input.len();
    if index >= count {
        return Err(EditError::InputIndex {
            index,
            input_count: count,
        });
    }
    let mut edited = tx.clone();
    edited.input[index].sequence = sequence;
    validate_edited(&edited);
    Ok(EditOutcome {
        transaction: edited,
        report: report(InvalidationScope::Field(EditedField::Sequence), signed),
    })
}

/// Which tracked signatures an invalidation scope covers.
enum InvalidationScope {
    /// No tracked signature is invalidated.
    None,
    /// All tracked signatures: the output set changed.
    OutputSet,
    /// All tracked signatures: the input set changed.
    InputSet,
    /// All tracked signatures: a committed field changed.
    Field(EditedField),
}

/// Build the report for one scope over the tracked signed inputs.
fn report(scope: InvalidationScope, signed: &[usize]) -> EditReport {
    let invalidated_inputs = match scope {
        InvalidationScope::None => Vec::new(),
        InvalidationScope::OutputSet => signed
            .iter()
            .copied()
            .map(|index| InvalidatedInput {
                index,
                reason: InvalidationReason::OutputSetChanged,
            })
            .collect(),
        InvalidationScope::InputSet => signed
            .iter()
            .copied()
            .map(|index| InvalidatedInput {
                index,
                reason: InvalidationReason::InputSetChanged,
            })
            .collect(),
        InvalidationScope::Field(field) => signed
            .iter()
            .copied()
            .map(|index| InvalidatedInput {
                index,
                reason: InvalidationReason::FieldEdited(field),
            })
            .collect(),
    };
    EditReport {
        invalidated_inputs,
        warnings: Vec::new(),
    }
}

/// Validate the edited transaction: it must still decode from its own
/// serialization. The engine's `Encodable`/`Decodable` are inverses for
/// `Transaction`, so failure would mean the edit corrupted the structure -
/// an invariant, hence the expect.
fn validate_edited(edited: &Transaction) {
    let raw = bitcoin::consensus::serialize(edited);
    bitcoin::consensus::deserialize::<Transaction>(&raw)
        .expect("engine round trip of a Transaction cannot fail after a typed edit");
}

/// Refuse an output value outside the engine's consensus money range:
/// `bitcoin::Amount::MAX_MONEY` is the cap no consensus-valid output value
/// may exceed (spec section 8: invalid monetary ranges are refused where
/// the edit is built, not left to the caller's boundary checks).
fn checked_output_value(value: Amount) -> Result<(), EditError> {
    if value > Amount::MAX_MONEY {
        return Err(EditError::ValueAboveMaxMoney {
            sats: value.to_sat(),
            max_sats: Amount::MAX_MONEY.to_sat(),
        });
    }
    Ok(())
}

/// Refuse an output set whose value sum exceeds MAX_MONEY: the
/// per-output cap alone still allows a transaction total above the
/// consensus money range. The sum accumulates in u128 so the accumulator
/// itself cannot overflow.
fn checked_output_sum(outputs: &[TxOut]) -> Result<(), EditError> {
    let total_sats = outputs
        .iter()
        .map(|output| u128::from(output.value.to_sat()))
        .sum();
    let max_sats = u128::from(Amount::MAX_MONEY.to_sat());
    if total_sats > max_sats {
        return Err(EditError::OutputSumAboveMaxMoney {
            total_sats,
            max_sats,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
