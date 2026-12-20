//! BIP 341/342 script-path spend signatures.
//!
//! - The digest is the engine's `taproot_script_spend_signature_hash` (BIP
//!   341 script-path sigMsg: the leaf hash extension over the same engine
//!   serialization the key-path digest uses; no code separator executed).
//!   anvil-core's explain path computes the same digest from the assembled
//!   witness and the tests cross-check the two paths agree.
//! - The BIP 341 wallet vectors pin taptree construction and key-path
//!   spends, but no published wallet vector covers script-path SIGNING;
//!   the digest's provenance here is the engine path plus the cross-check
//!   against anvil-core, with signatures verified through anvil-core's
//!   `verify` seam.
//! - Refusals (typed, never guessed): a control block whose leaf version
//!   is a reserved future version (BIP 342 defines CHECKSIG only for
//!   0xC0), a control block that does not commit the leaf to the prevout's
//!   output key (BIP 341's script-path validation), a leaf script
//!   containing OP_CODESEPARATOR (the digest depends on the executed
//!   separator position, which this signer cannot see), and malformed leaf
//!   scripts.
//! - SIGHASH_DEFAULT (the 64-byte signature form) is VALID for script-path
//!   spends: BIP 341's sighash-type rules do not distinguish key and
//!   script path (the type byte governs, not the path).

use crate::mode::sighash_type_byte;
use crate::taproot::p2tr_output_key;
use anvil_core::SighashMode;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::opcodes::all::OP_CODESEPARATOR;
use bitcoin::script::Instruction;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bitcoin::{ScriptBuf, Transaction, TxOut};

/// One input's BIP 340 script-path signature plus everything needed to
/// place it.
///
/// The witness stack for the spend is `[args..., leaf_script, control]`
/// with `encoded` as the first signature-carrying item: the 64-byte form
/// under SIGHASH_DEFAULT, 65 bytes (signature plus type byte) otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptPathSignature {
    /// The signature hash, from the engine's script-path digest, hex.
    pub sighash_hex: String,
    /// The 64-byte BIP 340 signature.
    pub signature: Vec<u8>,
    /// The witness item: 64 bytes under SIGHASH_DEFAULT, 65 bytes under
    /// every other mode.
    pub encoded: Vec<u8>,
}

/// Signs one taproot script-path input of `tx` for `mode`.
///
/// - `leaf_script` is the tapscript being spent; the signature covers the
///   leaf it hashes into (BIP 341), not the merkle proof.
/// - `control` is validated first: it must prove the leaf inside the
///   prevout's taptree, so a signature is never produced for a leaf the
///   output key does not commit to.
/// - The signing key is the leaf script's own key (the untweaked secret
///   behind the script's CHECKSIG pubkey): the tweak applies to the output
///   key, not to keys inside scripts (BIP 342).
/// - `prevouts` follows anvil-core's explain discipline: all prevouts
///   unless the mode has ANYONECANPAY, which needs only the signing
///   input's.
pub fn sign_script_path_input(
    tx: &Transaction,
    index: usize,
    mode: SighashMode,
    prevouts: &[Option<TxOut>],
    leaf_script: &ScriptBuf,
    control: &ControlBlock,
    secret: &SecretKey,
) -> Result<ScriptPathSignature, crate::SignError> {
    if index >= tx.input.len() {
        return Err(crate::SignError::InputIndex {
            index,
            inputs: tx.input.len(),
        });
    }
    if prevouts.len() != tx.input.len() {
        return Err(crate::SignError::Sighash {
            source: anvil_core::SighashError::PrevoutCountMismatch {
                supplied: prevouts.len(),
                inputs: tx.input.len(),
            },
        });
    }
    refuse_unmodeled_leaf(leaf_script)?;
    let prevout = match &prevouts[index] {
        Some(out) => out,
        None => {
            return Err(crate::SignError::Sighash {
                source: anvil_core::SighashError::TaprootNeedsPrevouts {
                    input: index,
                    missing: 1,
                },
            });
        }
    };
    validate_control_block(index, prevout, leaf_script, control)?;
    let digest = script_path_digest(tx, index, mode, prevouts, leaf_script)?;
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
        .serialize()
        .to_vec();
    let mut encoded = signature.clone();
    match mode {
        // SIGHASH_DEFAULT is the 64-byte form; every other mode appends its
        // one-byte type to the witness item.
        SighashMode::Default => {}
        SighashMode::All
        | SighashMode::None
        | SighashMode::Single
        | SighashMode::AllAnyoneCanPay
        | SighashMode::NoneAnyoneCanPay
        | SighashMode::SingleAnyoneCanPay => encoded.push(sighash_type_byte(mode)),
    }
    Ok(ScriptPathSignature {
        sighash_hex: digest.as_hex().to_string(),
        signature,
        encoded,
    })
}

/// Validates that `control` proves `leaf_script` inside the taptree of the
/// P2TR output `prevout` pays to (BIP 341's script-path validation).
///
/// The engine's `verify_taproot_commitment` recomputes the leaf hash, folds
/// the control block's merkle proof into a root, derives the tweak from the
/// control's internal key, and checks the tweaked key equals the prevout's
/// output key with the control's parity.
pub fn validate_control_block(
    index: usize,
    prevout: &TxOut,
    leaf_script: &ScriptBuf,
    control: &ControlBlock,
) -> Result<(), crate::SignError> {
    if control.leaf_version != LeafVersion::TapScript {
        return Err(crate::SignError::TaprootFutureLeafVersion {
            version: control.leaf_version.to_consensus(),
        });
    }
    let Some(output_key) = p2tr_output_key(&prevout.script_pubkey) else {
        return Err(crate::SignError::TaprootPrevoutNotTaproot { input: index });
    };
    let secp = Secp256k1::verification_only();
    if control.verify_taproot_commitment(&secp, output_key, leaf_script.as_script()) {
        Ok(())
    } else {
        Err(crate::SignError::TaprootControlBlockNotCommitted)
    }
}

/// The engine's BIP 341 script-path digest for the input.
///
/// The prevout view mirrors anvil-core's explain discipline (BIP 341:
/// ANYONECANPAY hashes only the signing input's prevout; other modes hash
/// them all); the leaf hash extension commits to the script under the
/// tapscript leaf version with no code separator executed.
fn script_path_digest(
    tx: &Transaction,
    index: usize,
    mode: SighashMode,
    prevouts: &[Option<TxOut>],
    leaf_script: &ScriptBuf,
) -> Result<[u8; 32], crate::SignError> {
    let anyone_can_pay = match mode {
        SighashMode::AllAnyoneCanPay
        | SighashMode::NoneAnyoneCanPay
        | SighashMode::SingleAnyoneCanPay => true,
        SighashMode::All | SighashMode::None | SighashMode::Single | SighashMode::Default => false,
    };
    // Bound at this frame so the Prevouts view can borrow it (anvil-core's
    // explain discipline for the same engine API).
    let prevout_refs: Option<Vec<&TxOut>> = prevouts.iter().map(|slot| slot.as_ref()).collect();
    let engine_prevouts = if anyone_can_pay {
        Prevouts::One(
            index,
            prevouts[index].as_ref().ok_or(crate::SignError::Sighash {
                source: anvil_core::SighashError::TaprootNeedsPrevouts {
                    input: index,
                    missing: 1,
                },
            })?,
        )
    } else {
        match prevout_refs.as_deref() {
            Some(refs) => Prevouts::All(refs),
            None => {
                let missing = prevouts.iter().filter(|slot| slot.is_none()).count();
                return Err(crate::SignError::Sighash {
                    source: anvil_core::SighashError::TaprootNeedsPrevouts {
                        input: index,
                        missing,
                    },
                });
            }
        }
    };
    let sighash_type = TapSighashType::from_consensus_u8(sighash_type_byte(mode))
        .expect("the closed SighashMode set holds only engine-valid taproot types");
    let mut cache = SighashCache::new(tx);
    let digest = cache
        .taproot_script_spend_signature_hash(
            index,
            &engine_prevouts,
            TapLeafHash::from_script(leaf_script, LeafVersion::TapScript),
            sighash_type,
        )
        .map_err(|error| crate::SignError::Sighash {
            source: anvil_core::SighashError::EngineTaproot(error),
        })?;
    Ok(digest.to_byte_array())
}

/// Refuses leaf scripts this signer cannot digest honestly: an executed
/// OP_CODESEPARATOR shifts the sighash (the engine's digest models no
/// separator executed), and a push running past the script end never
/// executes as written.
fn refuse_unmodeled_leaf(leaf_script: &ScriptBuf) -> Result<(), crate::SignError> {
    for step in leaf_script.instructions() {
        match step {
            Ok(Instruction::Op(op)) if op == OP_CODESEPARATOR => {
                return Err(crate::SignError::TaprootLeafScriptCodeSeparator);
            }
            Ok(_) => {}
            Err(_) => return Err(crate::SignError::TaprootLeafScriptMalformed),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
