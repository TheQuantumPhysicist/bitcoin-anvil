//! Recording one signer's partial signature into a PSBT input, verified
//! against the recomputed digest (spec sections 8 and 10).
//!
//! - The keep/verify/insert decision lives here, in one tested place: the
//!   CLI's signer produces a signature and hands it over; whether it lands
//!   in the map, and with what warnings, is workbench policy.
//! - Verification goes through anvil-core's `verify` seam (digest
//!   recomputed over the unsigned transaction plus the PSBT's UTXO and
//!   redeem metadata), never a reimplementation. A P2SH input's digest is
//!   visible to that classifier only with the redeem script pushed into
//!   the scriptSig, so the digest-visible form carries it (the final
//!   form's script shape; no algorithm commits to scriptSigs).
//! - P2WSH and P2SH-P2WSH partial signatures have no digest-visible form
//!   here (the witness script rides the witness, which stays empty until
//!   finalization): recomputation fails with a typed error naming the
//!   input, and nothing is recorded.

use anvil_core::{ScriptClass, SignatureValidity, classify};
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt;
use bitcoin::script::PushBytesBuf;
use bitcoin::{ScriptBuf, Transaction, TxOut};
use serde::Serialize;
use thiserror::Error;

/// What recording one partial signature did.
#[derive(Debug, Clone, PartialEq)]
pub struct PartialSignatureOutcome {
    /// The PSBT with the signature recorded; the input PSBT is untouched.
    pub psbt: psbt::Psbt,
    /// Whether the signature was newly inserted. `false` means an entry
    /// for this key was already present and is kept unchanged.
    pub signature_added: bool,
    /// Typed warnings raised while recording.
    pub warnings: Vec<PartialSignatureWarning>,
}

/// Warnings from recording a partial signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::Display)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum PartialSignatureWarning {
    /// The pre-existing partial signature kept for this key does not
    /// verify against the input's recomputed digest. It is kept (not this
    /// crate's data to delete) and reported: nothing may present it as
    /// spendable.
    KeptSignatureNotVerifying,
}

/// Failures from recording a partial signature.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PartialSignatureError {
    /// The input index is out of range.
    #[error("input index {index} out of range for {input_count} input(s)")]
    InputIndex {
        /// The rejected index.
        index: usize,
        /// Current input count.
        input_count: usize,
    },
    /// The input and output maps do not line up with the unsigned
    /// transaction. Strict parses never produce this; it names a PSBT
    /// that was assembled by hand.
    #[error("PSBT maps are misaligned with the unsigned transaction")]
    MisalignedMaps,
    /// The input has no UTXO, so no digest exists to verify against.
    #[error("input {index}: no UTXO (witness_utxo and non_witness_utxo both absent)")]
    MissingUtxo {
        /// The input without UTXO data.
        index: usize,
    },
    /// A P2SH input carries no redeem script, so the digest is unknowable.
    #[error("input {index}: P2SH redeem script absent, digest unknowable")]
    RedeemScriptMissing {
        /// The input whose redeem script is missing.
        index: usize,
    },
    /// The digest could not be recomputed for this input (unsupported
    /// script shape, missing witness script, unusable sighash type).
    #[error("input {index}: digest recomputation failed: {source}")]
    Digest {
        /// The failing input.
        index: usize,
        /// The anvil-core sighash error naming the defect.
        source: anvil_core::SighashError,
    },
    /// A freshly produced signature did not verify against the recomputed
    /// digest. It is refused, never recorded: recording it would claim a
    /// usable signature exists.
    #[error(
        "input {index}: the fresh partial signature does not verify ({verdict:?}); refused, never recorded"
    )]
    FreshSignatureNotVerifying {
        /// The input whose fresh signature was refused.
        index: usize,
        /// The verification verdict that failed.
        verdict: SignatureValidity,
    },
}

/// Records one signer's partial signature for input `index`, verifying it
/// against the input's recomputed digest first.
///
/// - A fresh signature that verifies is inserted under its key.
/// - An entry for the same key that already exists is kept unchanged
///   (BIP 174: a partial signature is the signer's data, not to be
///   overwritten or deleted by a co-signer) and verified; a non-verifying
///   kept entry raises [`PartialSignatureWarning::KeptSignatureNotVerifying`].
/// - A fresh signature that does not verify is refused: nothing is
///   recorded and the error names the verdict.
pub fn set_partial_signature(
    psbt: &psbt::Psbt,
    index: usize,
    pubkey: bitcoin::key::PublicKey,
    signature: bitcoin::ecdsa::Signature,
) -> Result<PartialSignatureOutcome, PartialSignatureError> {
    if psbt.inputs.len() != psbt.unsigned_tx.input.len()
        || psbt.outputs.len() != psbt.unsigned_tx.output.len()
    {
        return Err(PartialSignatureError::MisalignedMaps);
    }
    if index >= psbt.inputs.len() {
        return Err(PartialSignatureError::InputIndex {
            index,
            input_count: psbt.inputs.len(),
        });
    }
    let prevout = prevout_txout(psbt, index)?;
    let visible = digest_visible_transaction(psbt, index, &prevout)?;
    let mut prevouts: Vec<Option<TxOut>> = Vec::new();
    prevouts.resize(psbt.unsigned_tx.input.len(), None);
    prevouts[index] = Some(prevout);

    let mut warnings = Vec::new();
    let signature_added = match psbt.inputs[index].partial_sigs.get(&pubkey) {
        // Keep-and-warn, never refuse: a kept entry is the PSBT's own
        // data (BIP 174 co-signing preserves it), and refusing would
        // block the merge flows the map exists for. The typed warning
        // is the loud surface so nothing downstream can present the
        // stale entry as spendable.
        Some(kept) => {
            let verdict = verify_against_digest(
                &visible,
                index,
                kept.sighash_type.to_u32(),
                &kept.to_vec(),
                &pubkey.to_bytes(),
                &prevouts,
            )?;
            if verdict != SignatureValidity::Valid {
                warnings.push(PartialSignatureWarning::KeptSignatureNotVerifying);
            }
            false
        }
        // A fresh signature is this caller's own work just produced:
        // anything but a verifying verdict means the key/UTXO pairing
        // or the signer is wrong, so it is refused outright instead of
        // being recorded as if usable.
        None => {
            let verdict = verify_against_digest(
                &visible,
                index,
                signature.sighash_type.to_u32(),
                &signature.to_vec(),
                &pubkey.to_bytes(),
                &prevouts,
            )?;
            if verdict != SignatureValidity::Valid {
                return Err(PartialSignatureError::FreshSignatureNotVerifying { index, verdict });
            }
            true
        }
    };
    let mut recorded = psbt.clone();
    if signature_added {
        // Single apply: the only map write this operation makes.
        recorded.inputs[index]
            .partial_sigs
            .insert(pubkey, signature);
    }
    Ok(PartialSignatureOutcome {
        psbt: recorded,
        signature_added,
        warnings,
    })
}

/// One anvil-core verification of a signature against the recomputed
/// digest; the sighash error is the typed digest-unavailable surface.
fn verify_against_digest(
    tx: &Transaction,
    index: usize,
    sighash_type: u32,
    signature: &[u8],
    pubkey: &[u8],
    prevouts: &[Option<TxOut>],
) -> Result<SignatureValidity, PartialSignatureError> {
    anvil_core::verify(
        tx,
        index,
        sighash_type,
        &signature.as_hex().to_string(),
        pubkey,
        prevouts,
    )
    .map_err(|source| PartialSignatureError::Digest { index, source })
}

/// The output the input spends: the witness UTXO when present, else the
/// named output of the non-witness transaction. No UTXO is a typed error.
fn prevout_txout(psbt: &psbt::Psbt, index: usize) -> Result<TxOut, PartialSignatureError> {
    let input = &psbt.inputs[index];
    if let Some(txout) = input.witness_utxo.as_ref() {
        return Ok(txout.clone());
    }
    let vout = psbt.unsigned_tx.input[index].previous_output.vout;
    let vout = usize::try_from(vout).expect("vout fits usize on supported targets");
    input
        .non_witness_utxo
        .as_ref()
        .and_then(|tx| tx.output.get(vout))
        .cloned()
        .ok_or(PartialSignatureError::MissingUtxo { index })
}

/// The transaction anvil-core's classifier must see to recompute the
/// digest: the unsigned transaction, with a P2SH input's redeem script
/// pushed into the scriptSig (the final form's script shape; the digest
/// commits to no scriptSigs, so the push changes no other input's
/// digest). Every other supported shape needs no adjustment.
fn digest_visible_transaction(
    psbt: &psbt::Psbt,
    index: usize,
    prevout: &TxOut,
) -> Result<Transaction, PartialSignatureError> {
    let mut visible = psbt.unsigned_tx.clone();
    if classify(&prevout.script_pubkey) == ScriptClass::P2sh {
        let redeem = match psbt.inputs[index].redeem_script.as_ref() {
            Some(redeem) => redeem.clone(),
            None => return Err(PartialSignatureError::RedeemScriptMissing { index }),
        };
        let mut push = PushBytesBuf::with_capacity(redeem.len());
        push.extend_from_slice(redeem.as_bytes())
            .expect("a redeem script is far below the PushBytes limit");
        visible.input[index].script_sig = ScriptBuf::builder().push_slice(&push).into_script();
    }
    Ok(visible)
}

#[cfg(test)]
mod tests;
