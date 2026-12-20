//! ECDSA signing of legacy and segwit-v0 transaction inputs.
//!
//! - The digest is anvil-core's sighash explain path (the engine's
//!   `SighashCache` behind it), never a reimplementation: the same seam the
//!   CLI explains with is what gets signed.
//! - libsecp256k1's `sign_ecdsa` uses RFC 6979 deterministic nonces and
//!   always emits the low-S form (BIP 146); `normalize_s` runs anyway so the
//!   guarantee is stated at the call site, not assumed.
//! - The returned `encoded` bytes (DER plus the sighash-type suffix) are the
//!   exact item for the input's scriptSig push or witness stack element.
//! - The caller must pass the transaction in its to-be-signed form (the
//!   signing input's scriptSig empty, no witness): the digest commits to the
//!   final field values, so the explanation and the signature describe the
//!   same transaction.

use anvil_core::{SighashAlgorithm, SighashMode, explain};
use anvil_keys::pubkey::from_secret;
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{Transaction, TxOut};

/// One input's ECDSA signature plus everything needed to place it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcdsaInputSignature {
    /// The signature hash, from anvil-core's explain path, hex.
    pub sighash_hex: String,
    /// The strict-DER encoding, low-S, without the sighash-type suffix.
    pub der: Vec<u8>,
    /// DER plus the sighash-type suffix byte: the scriptSig push or witness
    /// item exactly as it goes into the transaction.
    pub encoded: Vec<u8>,
    /// The public key matching the signature, compressed (33-byte) or
    /// uncompressed (65-byte) per the signing key's flag: a legacy UTXO
    /// paying an uncompressed key only accepts that form in the scriptSig.
    pub pubkey: Vec<u8>,
}

/// Signs one input of `tx` for `mode` with RFC 6979 deterministic nonces.
///
/// `prevouts` follows anvil-core's explain discipline: one slot per input,
/// `None` where unknown (legacy needs no prevout; segwit v0 needs its own).
/// `compressed` picks the public key form reported and pushed: it must
/// match the encoding the signing key entered through.
pub fn sign_ecdsa_input(
    tx: &Transaction,
    index: usize,
    mode: SighashMode,
    prevouts: &[Option<TxOut>],
    secret: &SecretKey,
    compressed: bool,
) -> Result<EcdsaInputSignature, crate::SignError> {
    let explanation = explain(tx, index, mode.to_consensus_u32(), prevouts)?;
    if explanation.algorithm == SighashAlgorithm::Taproot {
        return Err(crate::SignError::NotEcdsaDigest {
            found: explanation.algorithm,
        });
    }
    let bytes = Vec::from_hex(&explanation.digest_hex)
        .expect("anvil-core explain emits 64-char digest hex");
    let digest: [u8; 32] = bytes.try_into().expect("anvil-core digests are 32 bytes");
    let secp = Secp256k1::signing_only();
    let mut signature = secp.sign_ecdsa(&Message::from_digest(digest), secret);
    signature.normalize_s();
    let der = signature.serialize_der().to_vec();
    let mut encoded = der.clone();
    encoded.push(crate::mode::sighash_type_byte(mode));
    Ok(EcdsaInputSignature {
        sighash_hex: explanation.digest_hex,
        der,
        encoded,
        pubkey: from_secret(secret, compressed).to_bytes(),
    })
}

#[cfg(test)]
mod tests;
