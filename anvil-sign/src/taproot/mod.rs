//! BIP 340 Schnorr signing for taproot key-path spends.
//!
//! - The digest is anvil-core's explain path over the engine's
//!   `taproot_signature_hash` (BIP 341); a key-path spend is recognized by
//!   the input's witness being empty (no leaf script is hashed).
//! - The signature is made with the TWEAKED private key (BIP 341): a
//!   key-path spend's witness signature must verify against the prevout's
//!   output key `Q = P + t*G` with `t = tagged_hash("TapTweak", x(P) ||
//!   merkle_root)`, so the signer tweaks `d` by `t` itself and refuses when
//!   the tweaked key does not match the prevout scriptPubKey's output key.
//!   The merkle root comes from the caller (the taptree the output was
//!   built with); `None` for a key-path-only output.
//! - libsecp256k1's `sign_schnorr_no_aux_rand` is the BIP 340 signer with
//!   no auxiliary randomness: the nonce is the tagged hash of key and
//!   message, fully deterministic. No `rand` feature is involved.
//! - Script-path signing lives in `taproot_script` (leaf hash contract,
//!   control-block validation, and the script-path digest); taptree
//!   construction lives in `taptree`.

use anvil_core::{SighashAlgorithm, SighashMode, explain};
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::taproot::TapNodeHash;
use bitcoin::{Script, Transaction, TxOut};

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
    /// The 32-byte tweaked output key the signature verifies against (the
    /// prevout's output key), hex-ready.
    pub pubkey_xonly: Vec<u8>,
}

/// Signs one taproot key-path input of `tx` for `mode`.
///
/// - `merkle_root` is the taptree root the spent output was built over
///   (`None` for a key-path-only output); the tweak commits the tree, so a
///   wrong root produces a signature for a different output key, which the
///   prevout check refuses.
/// - `prevouts` follows anvil-core's explain discipline: one slot per input;
///   a taproot digest needs them all unless the mode has ANYONECANPAY, which
///   needs only the signing input's.
pub fn sign_schnorr_input(
    tx: &Transaction,
    index: usize,
    mode: SighashMode,
    prevouts: &[Option<TxOut>],
    secret: &SecretKey,
    merkle_root: Option<[u8; 32]>,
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
    // The tweak needs point verification and the signature needs signing:
    // one full context serves both.
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let root = merkle_root.map(TapNodeHash::from_byte_array);
    // The engine's keypair tap_tweak is BIP 341's tweak in x-only space
    // (the same operation new_p2tr applies at construction), so the
    // tweaked keypair and the output key always agree.
    let tweaked_keypair = keypair.tap_tweak(&secp, root).to_keypair();
    // Consensus verifies the witness signature against the prevout's output
    // key, so signing for a key the output does not pay to is refused.
    let prevout = match prevouts[index].as_ref() {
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
    let output_key = XOnlyPublicKey::from_keypair(&tweaked_keypair).0;
    if p2tr_output_key(&prevout.script_pubkey) != Some(output_key) {
        return Err(crate::SignError::TaprootOutputKeyMismatch);
    }
    let signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &tweaked_keypair)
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
        | SighashMode::SingleAnyoneCanPay => encoded.push(crate::mode::sighash_type_byte(mode)),
    }
    Ok(SchnorrInputSignature {
        sighash_hex: explanation.digest_hex,
        signature,
        encoded,
        pubkey_xonly: output_key.serialize().to_vec(),
    })
}

/// The 32-byte output key of a P2TR prevout scriptPubKey (`OP_1 <32-byte
/// push>`), `None` for any other shape.
///
/// Shared by the two taproot signers (key path here, script path in
/// `taproot_script`), hence parent-scoped visibility.
pub fn p2tr_output_key(spk: &Script) -> Option<XOnlyPublicKey> {
    let bytes = spk.as_bytes();
    if !(spk.is_p2tr()) {
        return None;
    }
    // is_p2tr pins the shape: exactly 34 bytes, OP_1 then a 32-byte push,
    // so the key slice always exists.
    let key = bytes.get(2..34)?;
    XOnlyPublicKey::from_slice(key).ok()
}

#[cfg(test)]
mod tests;
