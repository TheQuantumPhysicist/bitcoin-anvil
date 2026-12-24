//! PSBT input signing: partial signatures for P2PKH, P2WPKH, and
//! P2SH-P2WPKH inputs.
//!
//! - Depends on the engine's `bitcoin::psbt` types only. The workbench crate
//!   (anvil-psbt) is deliberately NOT a dependency: signing stays isolated
//!   from transaction editing (spec section 14). Input-type detection here
//!   is the parameter-driven twin of the workbench's inspector: the UTXO's
//!   scriptPubKey class decides, and a P2SH input is refined through its
//!   redeem script (which the PSBT carries as metadata, not in the unsigned
//!   transaction's scriptSig).
//! - The digest goes through the engine's `SighashCache` directly with the
//!   scripts the PSBT carries. anvil-core's explain path cannot see a
//!   P2SH-P2WPKH input of an unsigned transaction (its classifier finds the
//!   redeem script in the scriptSig, which stays empty until finalization);
//!   both paths end in the same engine digest, and tests cross-check them.
//! - The result is the BIP 174 partial signature (map value) plus the
//!   matching public key (map key) in the form the signing key's encoding
//!   marks: a WIF's compression flag decides compressed (33-byte) versus
//!   uncompressed (65-byte). A legacy UTXO paying an uncompressed key
//!   hashes THAT form, so the map key must match it or the finalized
//!   scriptSig fails OP_EQUALVERIFY at broadcast. Merging it into the PSBT
//!   is an editing operation and belongs to the workbench, not here.
//! - Taproot and P2WSH PSBT inputs are outside this pass's surface and are
//!   typed errors, never guesses.

use crate::mode::ecdsa_type;
use anvil_core::{ScriptClass, SighashError, SighashMode, classify};
use anvil_keys::pubkey::from_secret;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::psbt::{Input, Psbt};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::SighashCache;
use bitcoin::{ScriptBuf, TxOut};

/// One input's partial signature, ready for the PSBT's `partial_sigs` map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtInputSignature {
    /// The signature hash the partial signature commits to, hex (the
    /// engine's SighashCache digest over the unsigned transaction and the
    /// input's script metadata).
    pub sighash_hex: String,
    /// The map key: the public key matching the signature, compressed
    /// (33-byte) or uncompressed (65-byte) per the signing key's flag.
    pub pubkey: bitcoin::key::PublicKey,
    /// The map value: strict-DER plus the sighash-type suffix byte.
    pub signature: bitcoin::ecdsa::Signature,
}

/// Signs one PSBT input with RFC 6979 deterministic nonces.
///
/// `mode` must match the input's pinned sighash type when the PSBT stores
/// one (BIP 174: signatures for the input must use the stored type).
pub fn sign_psbt_input(
    psbt: &Psbt,
    index: usize,
    mode: SighashMode,
    secret: &SecretKey,
    compressed: bool,
) -> Result<PsbtInputSignature, crate::SignError> {
    let input = match psbt.inputs.get(index) {
        Some(input) => input,
        None => {
            return Err(crate::SignError::InputIndex {
                index,
                inputs: psbt.inputs.len(),
            });
        }
    };
    check_stored_type(input, index, mode)?;
    let kind = input_kind(psbt, index)?;
    let txout = prevout_txout(psbt, index)?;
    let digest = input_digest(psbt, index, mode, kind, txout)?;
    let secp = Secp256k1::signing_only();
    let mut engine_signature = secp.sign_ecdsa(&Message::from_digest(digest), secret);
    engine_signature.normalize_s();
    Ok(PsbtInputSignature {
        sighash_hex: digest.as_hex().to_string(),
        // The map key in the form the signing key's encoding marks: a
        // legacy UTXO paying an uncompressed key only accepts the 65-byte
        // form in the finalized scriptSig.
        pubkey: from_secret(secret, compressed),
        signature: bitcoin::ecdsa::Signature {
            signature: engine_signature,
            sighash_type: ecdsa_type(mode)?,
        },
    })
}

/// The PSBT-pinned sighash type must agree with the requested mode, or the
/// partial signature would not belong in this input.
fn check_stored_type(
    input: &Input,
    index: usize,
    mode: SighashMode,
) -> Result<(), crate::SignError> {
    match input.sighash_type {
        Some(stored) => {
            let stored_value = stored.to_u32();
            let requested = mode.to_consensus_u32();
            if stored_value != requested {
                return Err(crate::SignError::PsbtSighashTypeMismatch {
                    input: index,
                    stored: stored_value,
                    requested,
                });
            }
            Ok(())
        }
        None => Ok(()),
    }
}

/// The supported script shapes for PSBT signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    /// Legacy P2PKH: the digest hashes the prevout scriptPubKey.
    P2pkh,
    /// Native P2WPKH: the digest hashes the witness program.
    P2wpkh,
    /// P2SH-wrapped P2WPKH: the digest hashes the redeem script's program
    /// (identical to the native P2WPKH digest; the wrapper is not hashed).
    P2shP2wpkh,
}

/// Detects the input type from the UTXO's scriptPubKey, refining P2SH
/// through the redeem script. Every other shape is a typed error.
fn input_kind(psbt: &Psbt, index: usize) -> Result<InputKind, crate::SignError> {
    let txout = prevout_txout(psbt, index)?;
    match classify(&txout.script_pubkey) {
        ScriptClass::P2pkh => Ok(InputKind::P2pkh),
        ScriptClass::P2wpkh => Ok(InputKind::P2wpkh),
        ScriptClass::P2sh => {
            let redeem = match psbt.inputs[index].redeem_script.as_ref() {
                Some(redeem) => redeem,
                None => return Err(crate::SignError::PsbtRedeemScriptMissing { input: index }),
            };
            match classify(redeem) {
                ScriptClass::P2wpkh => Ok(InputKind::P2shP2wpkh),
                // TODO(phase-5): a P2SH redeem script can also carry a P2WSH
                // program or a bare legacy script; both need witness-script
                // and multisig signing semantics first. Unsupported-class
                // errors name the wrapper until the Phase 5 surface extends.
                found => Err(crate::SignError::PsbtUnsupportedScriptClass {
                    input: index,
                    class: found,
                }),
            }
        }
        ScriptClass::P2wsh
        | ScriptClass::P2tr
        | ScriptClass::P2pk
        | ScriptClass::OpReturn
        | ScriptClass::Multisig { m: _, n: _ }
        | ScriptClass::BareData
        | ScriptClass::NonStandard => Err(crate::SignError::PsbtUnsupportedScriptClass {
            input: index,
            class: classify(&txout.script_pubkey),
        }),
    }
}

/// The output the input spends: the witness UTXO when present, else the
/// named output of the non-witness transaction. No UTXO is a typed error.
fn prevout_txout(psbt: &Psbt, index: usize) -> Result<&TxOut, crate::SignError> {
    let input = &psbt.inputs[index];
    if let Some(txout) = input.witness_utxo.as_ref() {
        return Ok(txout);
    }
    match input.non_witness_utxo.as_ref().and_then(|tx| {
        let vout = psbt.unsigned_tx.input[index].previous_output.vout;
        tx.output
            .get(usize::try_from(vout).expect("vout fits usize on supported targets"))
    }) {
        Some(txout) => Ok(txout),
        None => Err(crate::SignError::PsbtMissingUtxo { input: index }),
    }
}

/// The engine digest for the input's kind. BIP 143 needs the prevout
/// amount; legacy does not. The P2SH-P2WPKH digest hashes the redeem
/// program, which the PSBT carries as metadata.
fn input_digest(
    psbt: &Psbt,
    index: usize,
    mode: SighashMode,
    kind: InputKind,
    txout: &TxOut,
) -> Result<[u8; 32], crate::SignError> {
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let digest = match kind {
        InputKind::P2pkh => cache
            .legacy_signature_hash(index, &txout.script_pubkey, mode.to_consensus_u32())
            .map_err(|error| crate::SignError::Sighash {
                source: SighashError::from(error),
            })?
            .to_byte_array(),
        InputKind::P2wpkh => cache
            .p2wpkh_signature_hash(index, &txout.script_pubkey, txout.value, ecdsa_type(mode)?)
            .map_err(|error| crate::SignError::Sighash {
                source: SighashError::from(error),
            })?
            .to_byte_array(),
        InputKind::P2shP2wpkh => {
            let program = redeem_program(psbt, index)?;
            cache
                .p2wpkh_signature_hash(index, &program, txout.value, ecdsa_type(mode)?)
                .map_err(|error| crate::SignError::Sighash {
                    source: SighashError::from(error),
                })?
                .to_byte_array()
        }
    };
    Ok(digest)
}

/// The redeem script (the P2WPKH program) of a P2SH-P2WPKH input. The
/// classification guarantees the program shape; a missing script is the
/// typed undeterminable error.
fn redeem_program(psbt: &Psbt, index: usize) -> Result<ScriptBuf, crate::SignError> {
    match psbt.inputs[index].redeem_script.as_ref() {
        Some(program) => Ok(program.clone()),
        None => Err(crate::SignError::PsbtRedeemScriptMissing { input: index }),
    }
}

#[cfg(test)]
mod tests;
