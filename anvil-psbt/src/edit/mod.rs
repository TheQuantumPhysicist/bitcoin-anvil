//! Pure typed edit operations on a PSBT (spec sections 8 and 10).
//!
//! - Every operation takes a PSBT and returns a NEW PSBT plus a report;
//!   nothing mutates in place and no operation reorders anything.
//! - Transaction-level work routes through the `anvil-core` edit ops (one
//!   seam, no duplication); PSBT-map work (redeem/witness scripts) happens
//!   here because no transaction-level op exists for map-only fields.
//! - Every operation validates the PSBT shape (maps aligned with the
//!   unsigned transaction) before and after the edit.
//! - The report names which PSBT signature metadata (partial signatures,
//!   final fields, taproot signatures) the edit invalidated, and why (spec
//!   section 8: clearly indicate which signatures are affected and why).
//! - Warnings use the shared `anvil-core` `EditWarning` vocabulary.
//! - Unknown and proprietary fields are preserved by construction: edits
//!   replace only the fields they target (pinned in the `metadata` module).

pub use anvil_core::EditWarning;
use anvil_core::{
    EditedField, InvalidationReason, add_input as core_add_input, add_output as core_add_output,
    remove_input as core_remove_input, remove_output as core_remove_output, replace_output,
    set_locktime as core_set_locktime, set_sequence as core_set_sequence,
};
use bitcoin::absolute::LockTime;
use bitcoin::psbt;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut};
use serde::Serialize;
use thiserror::Error;

/// What one edit operation did: the new PSBT and which signature metadata
/// it invalidated.
#[derive(Debug, Clone, PartialEq)]
pub struct PsbtEditOutcome {
    /// The edited PSBT.
    pub psbt: psbt::Psbt,
    /// Which signature metadata the edit invalidated.
    pub report: PsbtEditReport,
}

/// Which signature metadata an edit invalidated, with reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsbtEditReport {
    /// Inputs whose signature metadata the edit invalidated.
    pub invalidated: Vec<InvalidatedSignature>,
    /// Warnings the caller must surface (spec section 9: a nonzero value
    /// on an unspendable output cannot be recovered).
    pub warnings: Vec<EditWarning>,
}

/// One input's invalidated signature metadata and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InvalidatedSignature {
    /// Index of the input whose metadata was invalidated.
    pub index: usize,
    /// Which signature metadata on the input was invalidated.
    pub metadata: SignatureMetadata,
    /// Why the edit invalidated it. The reasons are the shared
    /// `anvil-core` vocabulary, extended with the script fields only the
    /// PSBT layer edits.
    pub reason: InvalidationReason,
}

/// The PSBT signature metadata kinds a signature-dependent edit destroys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SignatureMetadata {
    /// Partial signatures: they commit to the signed transaction's data.
    PartialSigs,
    /// Finalized scriptSig.
    FinalScriptSig,
    /// Finalized scriptWitness.
    FinalScriptWitness,
    /// Taproot key-spend signature.
    TapKeySig,
    /// Taproot script-spend signatures.
    TapScriptSigs,
}

/// Edit operation failures.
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
    /// The input and output maps do not line up with the unsigned
    /// transaction. Strict parses never produce this; it names a PSBT that
    /// was assembled by hand.
    #[error("PSBT maps are misaligned with the unsigned transaction")]
    MisalignedMaps,
    /// OP_RETURN data exceeds the largest single-push encoding.
    #[error("OP_RETURN data of {len} bytes exceeds the {max} byte push limit")]
    OpReturnDataTooLong {
        /// Rejected data length.
        len: usize,
        /// Largest encodable length.
        max: usize,
    },
    /// An output value exceeds the engine's consensus money cap
    /// (`bitcoin::Amount::MAX_MONEY`), mapped from the `anvil-core` op
    /// every amount-taking edit routes through.
    #[error("output value of {sats} sat exceeds the consensus MAX_MONEY cap of {max_sats} sat")]
    ValueAboveMaxMoney {
        /// The rejected value in satoshis.
        sats: u64,
        /// The consensus cap in satoshis (`bitcoin::Amount::MAX_MONEY`).
        max_sats: u64,
    },
    /// The edited transaction's output-value sum exceeds MAX_MONEY,
    /// mapped from the `anvil-core` op.
    #[error("output sum of {total_sats} sat exceeds the consensus MAX_MONEY cap of {max_sats} sat")]
    OutputSumAboveMaxMoney {
        /// The rejected sum in satoshis.
        total_sats: u128,
        /// The consensus cap in satoshis (`bitcoin::Amount::MAX_MONEY`).
        max_sats: u128,
    },
    /// The PSBT carries finalized script data. Finalization output is not
    /// an editing target; edits would silently desync it from the maps.
    #[error("PSBT carries finalized script data; finalized PSBTs are not an editing target")]
    FinalizedPsbt,
}

/// The `anvil-core` edit error vocabulary is shared: its index errors map
/// one-to-one onto this module's.
impl From<anvil_core::EditError> for EditError {
    fn from(error: anvil_core::EditError) -> Self {
        match error {
            anvil_core::EditError::InputIndex { index, input_count } => {
                EditError::InputIndex { index, input_count }
            }
            anvil_core::EditError::OutputIndex {
                index,
                output_count,
            } => EditError::OutputIndex {
                index,
                output_count,
            },
            anvil_core::EditError::OpReturnDataTooLong { len, max } => {
                EditError::OpReturnDataTooLong { len, max }
            }
            anvil_core::EditError::ValueAboveMaxMoney { sats, max_sats } => {
                EditError::ValueAboveMaxMoney { sats, max_sats }
            }
            anvil_core::EditError::OutputSumAboveMaxMoney {
                total_sats,
                max_sats,
            } => EditError::OutputSumAboveMaxMoney {
                total_sats,
                max_sats,
            },
        }
    }
}

/// Add an input: the transaction input through the `anvil-core` seam, the
/// PSBT input map appended to match. Invalidates every input's signature
/// metadata: signatures commit to the outpoint list.
pub fn add_input(
    psbt: &psbt::Psbt,
    input: TxIn,
    input_map: psbt::Input,
) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let outcome = core_add_input(&psbt.unsigned_tx, input, &[])?;
    let mut edited = with_transaction(psbt, outcome.transaction);
    edited.inputs.push(input_map);
    validate_shape(&edited)?;
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::InputSetChanged),
    })
}

/// Add an output: the transaction output through the `anvil-core` seam, the
/// PSBT output map appended to match. Invalidates every input's signature
/// metadata: signatures commit to the output set.
pub fn add_output(
    psbt: &psbt::Psbt,
    output: TxOut,
    output_map: psbt::Output,
) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let outcome = core_add_output(&psbt.unsigned_tx, output, &[])?;
    let mut edited = with_transaction(psbt, outcome.transaction);
    edited.outputs.push(output_map);
    validate_shape(&edited)?;
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::OutputSetChanged),
    })
}

/// Remove the input at `index`, transaction input and input map together.
/// The report enumerates every ORIGINAL input's signature metadata (the
/// removed input's own metadata is destroyed with it, the survivors'
/// committed outpoint list is gone), so a removal that discards a signed
/// input is always visible (spec section 8).
pub fn remove_input(psbt: &psbt::Psbt, index: usize) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let outcome = core_remove_input(&psbt.unsigned_tx, index, &[])?;
    let mut edited = with_transaction(psbt, outcome.transaction);
    edited.inputs.remove(index);
    validate_shape(&edited)?;
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::InputSetChanged),
    })
}

/// Remove the output at `index`, transaction output and output map
/// together. Invalidates every input's signature metadata: signatures
/// commit to the output set.
pub fn remove_output(psbt: &psbt::Psbt, index: usize) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let outcome = core_remove_output(&psbt.unsigned_tx, index, &[])?;
    let mut edited = with_transaction(psbt, outcome.transaction);
    edited.outputs.remove(index);
    validate_shape(&edited)?;
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::OutputSetChanged),
    })
}

/// Set the value of the output at `index` (satoshi-exact through
/// `Amount`). Invalidates every input's signature metadata: signatures
/// commit to the output set.
pub fn set_value(
    psbt: &psbt::Psbt,
    index: usize,
    value: Amount,
) -> Result<PsbtEditOutcome, EditError> {
    edit_output(psbt, index, |txout| TxOut {
        value,
        script_pubkey: txout.script_pubkey.clone(),
    })
}

/// Replace the scriptPubKey of the output at `index`. Invalidates every
/// input's signature metadata: signatures commit to the output set.
pub fn set_script_pubkey(
    psbt: &psbt::Psbt,
    index: usize,
    script_pubkey: ScriptBuf,
) -> Result<PsbtEditOutcome, EditError> {
    edit_output(psbt, index, |txout| TxOut {
        value: txout.value,
        script_pubkey,
    })
}

/// Set the redeem script of the input at `index`. Invalidates only that
/// input's signature metadata: signatures commit to the scripts their
/// validation goes through.
pub fn set_redeem_script(
    psbt: &psbt::Psbt,
    index: usize,
    redeem_script: ScriptBuf,
) -> Result<PsbtEditOutcome, EditError> {
    edit_input_map(
        psbt,
        index,
        InvalidationReason::FieldEdited(EditedField::RedeemScript),
        |input| psbt::Input {
            redeem_script: Some(redeem_script.clone()),
            ..input.clone()
        },
    )
}

/// Set the witness script of the input at `index`. Invalidates only that
/// input's signature metadata: signatures commit to the scripts their
/// validation goes through.
pub fn set_witness_script(
    psbt: &psbt::Psbt,
    index: usize,
    witness_script: ScriptBuf,
) -> Result<PsbtEditOutcome, EditError> {
    edit_input_map(
        psbt,
        index,
        InvalidationReason::FieldEdited(EditedField::WitnessScript),
        |input| psbt::Input {
            witness_script: Some(witness_script.clone()),
            ..input.clone()
        },
    )
}

/// Set the sequence of the input at `index` through the `anvil-core` seam.
/// Invalidates every input's signature metadata: sequences are committed
/// (sighash dependent, reported conservatively).
pub fn set_sequence(
    psbt: &psbt::Psbt,
    index: usize,
    sequence: Sequence,
) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let outcome = core_set_sequence(&psbt.unsigned_tx, index, sequence, &[])?;
    let edited = with_transaction(psbt, outcome.transaction);
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::FieldEdited(EditedField::Sequence)),
    })
}

/// Set the locktime through the `anvil-core` seam. Invalidates every
/// input's signature metadata: locktime is committed (sighash dependent,
/// reported conservatively).
pub fn set_locktime(psbt: &psbt::Psbt, locktime: LockTime) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let outcome = core_set_locktime(&psbt.unsigned_tx, locktime, &[])?;
    let edited = with_transaction(psbt, outcome.transaction);
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::FieldEdited(EditedField::LockTime)),
    })
}

/// Add a zero-value OP_RETURN output carrying `data` (spec section 24).
/// Zero value is the default because a nonzero value on an unspendable
/// output is unrecoverable; use [`add_op_return_with_value`] to override.
pub fn add_op_return(psbt: &psbt::Psbt, data: &[u8]) -> Result<PsbtEditOutcome, EditError> {
    add_op_return_with_value(psbt, data, Amount::ZERO)
}

/// Add an OP_RETURN output carrying `data` with an explicit value.
///
/// The output and its warnings come from `anvil-core`'s canonical
/// `op_return_output` construction: an OP_RETURN output is unspendable by
/// consensus (a nonzero value is unrecoverable and warned), the script is
/// the engine's minimal push (data up to 75 bytes direct, up to 255 bytes
/// an `OP_PUSHDATA1`; the spec section 24 acceptance case: 81 data bytes
/// make an 84-byte script), and a payload above the 80-byte standardness
/// limit adds a second warning (spec section 9: surface it, never refuse
/// it).
pub fn add_op_return_with_value(
    psbt: &psbt::Psbt,
    data: &[u8],
    value: Amount,
) -> Result<PsbtEditOutcome, EditError> {
    let (output, warnings) = anvil_core::op_return_output(data, value)?;
    let mut outcome = add_output(psbt, output, psbt::Output::default())?;
    outcome.report.warnings = warnings;
    Ok(outcome)
}

fn edit_output(
    psbt: &psbt::Psbt,
    index: usize,
    transform: impl FnOnce(&TxOut) -> TxOut,
) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let txout = psbt
        .unsigned_tx
        .output
        .get(index)
        .ok_or(EditError::OutputIndex {
            index,
            output_count: psbt.unsigned_tx.output.len(),
        })?;
    let outcome = replace_output(&psbt.unsigned_tx, index, transform(txout), &[])?;
    let edited = with_transaction(psbt, outcome.transaction);
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: report(psbt, InvalidationReason::OutputSetChanged),
    })
}

fn edit_input_map(
    psbt: &psbt::Psbt,
    index: usize,
    reason: InvalidationReason,
    transform: impl FnOnce(&psbt::Input) -> psbt::Input,
) -> Result<PsbtEditOutcome, EditError> {
    validate_shape(psbt)?;
    let input_map = psbt.inputs.get(index).ok_or(EditError::InputIndex {
        index,
        input_count: psbt.inputs.len(),
    })?;
    let mut edited = psbt.clone();
    edited.inputs[index] = transform(input_map);
    validate_shape(&edited)?;
    Ok(PsbtEditOutcome {
        psbt: edited,
        report: PsbtEditReport {
            invalidated: signature_metadata(index, input_map, reason),
            warnings: Vec::new(),
        },
    })
}

fn with_transaction(psbt: &psbt::Psbt, transaction: bitcoin::Transaction) -> psbt::Psbt {
    psbt::Psbt {
        unsigned_tx: transaction,
        version: psbt.version,
        xpub: psbt.xpub.clone(),
        proprietary: psbt.proprietary.clone(),
        unknown: psbt.unknown.clone(),
        inputs: psbt.inputs.clone(),
        outputs: psbt.outputs.clone(),
    }
}

/// Every signature metadata entry on every input, with one shared reason.
fn report(psbt: &psbt::Psbt, reason: InvalidationReason) -> PsbtEditReport {
    let invalidated = psbt
        .inputs
        .iter()
        .enumerate()
        .flat_map(|(index, input)| signature_metadata(index, input, reason))
        .collect();
    PsbtEditReport {
        invalidated,
        warnings: Vec::new(),
    }
}

/// Every signature metadata entry present on one input, with one reason.
fn signature_metadata(
    index: usize,
    input: &psbt::Input,
    reason: InvalidationReason,
) -> Vec<InvalidatedSignature> {
    let mut entries = Vec::new();
    if !input.partial_sigs.is_empty() {
        entries.push(InvalidatedSignature {
            index,
            metadata: SignatureMetadata::PartialSigs,
            reason,
        });
    }
    if input.final_script_sig.is_some() {
        entries.push(InvalidatedSignature {
            index,
            metadata: SignatureMetadata::FinalScriptSig,
            reason,
        });
    }
    if input.final_script_witness.is_some() {
        entries.push(InvalidatedSignature {
            index,
            metadata: SignatureMetadata::FinalScriptWitness,
            reason,
        });
    }
    if input.tap_key_sig.is_some() {
        entries.push(InvalidatedSignature {
            index,
            metadata: SignatureMetadata::TapKeySig,
            reason,
        });
    }
    if !input.tap_script_sigs.is_empty() {
        entries.push(InvalidatedSignature {
            index,
            metadata: SignatureMetadata::TapScriptSigs,
            reason,
        });
    }
    entries
}

fn validate_shape(psbt: &psbt::Psbt) -> Result<(), EditError> {
    if psbt.inputs.len() != psbt.unsigned_tx.input.len()
        || psbt.outputs.len() != psbt.unsigned_tx.output.len()
    {
        return Err(EditError::MisalignedMaps);
    }
    for input in &psbt.inputs {
        if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
            return Err(EditError::FinalizedPsbt);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
