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

#[cfg(test)]
mod tests;
