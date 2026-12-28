//! Construct a PSBT from an unsigned transaction: BIP 174's creator role,
//! the seam the raw-transaction workflows hand off through.
//!
//! - The constructor records ONLY what is knowable from the transaction
//!   itself: the global unsigned transaction plus one empty input map and
//!   one empty output map per input/output. BIP 174 gives the creator that
//!   knows the UTXOs the OPTION to add them; a raw unsigned transaction
//!   carries none, so none is recorded and none is invented.
//! - Strict about the unsigned shape: an input with a scriptSig or witness
//!   data is refused. A PSBT's unsigned transaction carries neither --
//!   signatures and final fields belong to the signer and finalizer, and a
//!   "constructor" that accepted them would smuggle signed data past the
//!   workbench's parse/inspect layers.
//! - Segwit and taproot inputs cannot be signed from this PSBT until an
//!   updater supplies the witness/non-witness UTXO data (BIP 174's
//!   updater role); `inspect`'s missing-for-signing report names it per
//!   input. That is the honest boundary, not a defect.

use bitcoin::Transaction;
use bitcoin::psbt;
use thiserror::Error;

/// Constructor failures.
#[derive(Debug, Error)]
pub enum ConstructError {
    /// Input `index` still carries a scriptSig: a PSBT's unsigned
    /// transaction never does (BIP 174).
    #[error(
        "input {index} carries a scriptSig; an unsigned transaction must have empty scriptSigs"
    )]
    InputHasScriptSig {
        /// The offending input index.
        index: usize,
    },
    /// Input `index` still carries witness data: witness material belongs
    /// to the finalized transaction, never the unsigned form.
    #[error(
        "input {index} carries witness data; an unsigned transaction must have empty witnesses"
    )]
    InputHasWitness {
        /// The offending input index.
        index: usize,
    },
    /// The engine rejected the transaction shape. Unreachable through this
    /// constructor (the per-input checks above cover the engine's own
    /// unsigned-shape rules); carried so an upstream rule addition
    /// surfaces as a typed error instead of being swallowed.
    #[error("engine rejected the unsigned transaction: {0}")]
    Engine(#[from] psbt::Error),
}

/// Creates a PSBT from an unsigned transaction (BIP 174's creator role).
/// The PSBT's maps start empty; see the module docs for the UTXO boundary.
pub fn from_unsigned_tx(tx: &Transaction) -> Result<psbt::Psbt, ConstructError> {
    for (index, input) in tx.input.iter().enumerate() {
        if !input.script_sig.is_empty() {
            return Err(ConstructError::InputHasScriptSig { index });
        }
        if !input.witness.is_empty() {
            return Err(ConstructError::InputHasWitness { index });
        }
    }
    psbt::Psbt::from_unsigned_tx(tx.clone()).map_err(ConstructError::from)
}

/// What the carry did: the rebuilt PSBT, how many of the built
/// transaction's inputs received a base map, and how many of those
/// matches carry page-applied material the map's final fields do not
/// hold. Extraction re-derives a matched input from the MAPS, so a
/// diverged input's exported wire form differs from the page's built
/// hex -- the count is the honest account of that, never a silent
/// drop.
pub struct CarryOutcome {
    /// The rebuilt PSBT.
    pub psbt: psbt::Psbt,
    /// Built inputs that received a base map.
    pub carried: usize,
    /// Carried inputs whose built scriptSig/witness differs from the
    /// map's final material.
    pub diverged: usize,
}

/// Rebuilds `tx` as a PSBT while carrying the per-input maps of a
/// base PSBT (the updater handoff a loaded PSBT already carries):
/// each built input whose previous outpoint matches a base input
/// receives the base's whole map -- witness/non-witness UTXO,
/// redeem/witness scripts, derivations, partial signatures, final
/// material. Unmatched built inputs start empty (the constructor's
/// boundary: nothing invented), and a duplicate outpoint in `tx`
/// consumes the base's map once, so the second copy stays empty
/// rather than double-carrying one input's facts.
///
/// This is the seam the workbench's PSBT export needs: an edit over
/// a loaded PSBT (an added OP_RETURN output, a value change) must
/// export as THE SAME PSBT edited, not as a creator-form skeleton
/// that drops every script a signer supplied.
pub fn carry_input_maps(
    base: &psbt::Psbt,
    tx: &Transaction,
) -> Result<CarryOutcome, ConstructError> {
    // BIP 174: the PSBT's unsigned transaction carries no scriptSigs
    // and no witnesses -- the material lives in the per-input maps'
    // final fields, which the carried maps already hold. A built
    // transaction whose evidence applies that material (the load
    // round trip's own normalization) strips it back out here rather
    // than being refused as a signed shape.
    let mut unsigned = tx.clone();
    for txin in &mut unsigned.input {
        txin.script_sig = bitcoin::ScriptBuf::new();
        txin.witness = bitcoin::Witness::default();
    }
    let mut carried = from_unsigned_tx(&unsigned)?;
    let mut carried_count = 0usize;
    let mut diverged_count = 0usize;
    let mut base_maps: Vec<(bitcoin::OutPoint, &psbt::Input)> = base
        .unsigned_tx
        .input
        .iter()
        .zip(&base.inputs)
        .map(|(txin, input)| (txin.previous_output, input))
        .collect();
    // The comparison reads the BUILT argument's inputs (tx), never
    // the stripped copy: the stripped form is empty by construction,
    // so a comparison against it could only ever report zero.
    for (txin, input) in tx.input.iter().zip(&mut carried.inputs) {
        if let Some(position) = base_maps
            .iter()
            .position(|(point, _)| *point == txin.previous_output)
        {
            let (_, base_input) = base_maps.remove(position);
            // The honesty account: the page's built hex carries THIS
            // serialization's material; extraction re-derives from
            // the MAP's final fields. A mismatch means the export
            // and the built hex differ -- counted, never silently
            // dropped.
            let map_sig = base_input.final_script_sig.clone().unwrap_or_default();
            let map_witness = base_input.final_script_witness.clone().unwrap_or_default();
            if txin.script_sig != map_sig || txin.witness != map_witness {
                diverged_count += 1;
            }
            *input = base_input.clone();
            carried_count += 1;
        }
    }
    Ok(CarryOutcome {
        psbt: carried,
        carried: carried_count,
        diverged: diverged_count,
    })
}

#[cfg(test)]
mod tests;
