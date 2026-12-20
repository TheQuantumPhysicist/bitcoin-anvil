//! BIP 340 Schnorr signing for taproot key-path spends.
//!
//! - The digest is anvil-core's explain path over the engine's
//!   `taproot_signature_hash` (BIP 341); a key-path spend is recognized by
//!   the input's witness being empty (no leaf script is hashed).
//! - libsecp256k1's `sign_schnorr_no_aux_rand` is the BIP 340 signer with
//!   no auxiliary randomness: the nonce is the tagged hash of key and
//!   message, fully deterministic. No `rand` feature is involved.
//! - Key-path only this pass. Script-path signing needs the leaf hash
//!   contract (leaf version, code-separator position), which the explain
//!   path reads from a witness; a PSBT-based script-path signer is a later
//!   milestone (spec Phase 5 "comprehensive Taproot support").

use anvil_core::{SighashAlgorithm, SighashMode, explain};
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::{Transaction, TxOut};

/// One input's BIP 340 signature plus everything needed to place it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchnorrInputSignature {
    /// The signature hash, from anvil-core's explain path, hex.
    pub sighash_hex: String,
    /// The 64-byte BIP 340 signature.
    pub signature: Vec<u8>,
    /// The witness item: 64 bytes under SIGHASH_DEFAULT, 65 bytes (signature
    /// plus the sighash-type byte) under every other mode.
    pub encoded: Vec<u8>,
    /// The 32-byte x-only public key matching the signature.
    pub pubkey_xonly: Vec<u8>,
}

/// Signs one taproot key-path input of `tx` for `mode`.
///
/// `prevouts` follows anvil-core's explain discipline: one slot per input;
/// a taproot digest needs them all unless the mode has ANYONECANPAY, which
/// needs only the signing input's.
pub fn sign_schnorr_input(
    tx: &Transaction,
    index: usize,
    mode: SighashMode,
    prevouts: &[Option<TxOut>],
    secret: &SecretKey,
) -> Result<SchnorrInputSignature, crate::SignError> {
    let explanation = explain(tx, index, mode.to_consensus_u32(), prevouts)?;
    if explanation.algorithm != SighashAlgorithm::Taproot {
        return Err(crate::SignError::NotTaprootDigest {
            found: explanation.algorithm,
        });
    }
    let bytes = Vec::from_hex(&explanation.digest_hex)
        .expect("anvil-core explain emits 64-char digest hex");
    let digest: [u8; 32] = bytes.try_into().expect("anvil-core digests are 32 bytes");
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
    let signature_bytes = signature.serialize().to_vec();
    let mut encoded = signature_bytes.clone();
    match mode {
        // SIGHASH_DEFAULT is the 64-byte form; every other mode appends its
        // one-byte type to the witness item.
        SighashMode::Default => {}
        SighashMode::All
        | SighashMode::None
        | SighashMode::Single
        | SighashMode::AllAnyoneCanPay
        | SighashMode::NoneAnyoneCanPay
        | SighashMode::SingleAnyoneCanPay => encoded.push(crate::mode::sighash_type_byte(mode)),
    }
    Ok(SchnorrInputSignature {
        sighash_hex: explanation.digest_hex,
        signature: signature_bytes,
        encoded,
        pubkey_xonly: bitcoin::secp256k1::XOnlyPublicKey::from_keypair(&keypair)
            .0
            .serialize()
            .to_vec(),
    })
}

#[cfg(test)]
mod tests;
