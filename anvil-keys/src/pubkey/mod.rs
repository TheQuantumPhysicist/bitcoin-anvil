//! Public key parsing, hashing, and address derivation for every script type.
//!
//! - Parsing and curve math come from bitcoin's secp256k1 re-exports; this
//!   module adds only typed errors and per-profile derivation.
//! - Hashing delegates to anvil-script so the crate has one hash160 seam.

use anvil_chain::ChainProfile;
use bitcoin::hex::FromHex;
use bitcoin::key::CompressedPublicKey;
use bitcoin::secp256k1::{self, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{Address, Network, PublicKey, ScriptBuf};

/// Errors from public-key parsing and segwit derivation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PubkeyError {
    /// The bytes are not a 33-byte compressed (02/03 prefix) or 65-byte
    /// uncompressed (04 prefix) valid secp256k1 public key.
    #[error("invalid public key bytes: {source}")]
    FromBytes {
        /// Engine failure from `PublicKey::from_slice`.
        source: bitcoin::key::FromSliceError,
    },
    /// The hex string is malformed (bad characters, odd length, or not a key
    /// length).
    #[error("invalid public key hex: {source}")]
    InvalidHex {
        /// Engine hex failure naming the defect class.
        source: bitcoin::hex::HexToBytesError,
    },
    /// Uncompressed public keys cannot be used in segwit outputs (BIP 141).
    #[error("uncompressed public keys cannot be used in segwit outputs")]
    UncompressedKey,
}

/// Parses a public key from bytes: compressed (33 bytes, 02/03 prefix) or
/// uncompressed (65 bytes, 04 prefix); the engine validates the curve point.
pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, PubkeyError> {
    PublicKey::from_slice(bytes).map_err(|source| PubkeyError::FromBytes { source })
}

/// Parses a public key from hex (66 compressed or 130 uncompressed chars).
pub fn from_hex(hex_str: &str) -> Result<PublicKey, PubkeyError> {
    let bytes =
        Vec::<u8>::from_hex(hex_str).map_err(|source| PubkeyError::InvalidHex { source })?;
    from_bytes(&bytes)
}

/// Hash160 of a public key's serialized form, via the anvil-script seam.
///
/// The engine's `PubkeyHash::from(&PublicKey)` serializes per the key's
/// compression flag, matching this call for both key forms.
#[must_use]
pub fn hash160(pk: &PublicKey) -> bitcoin::key::PubkeyHash {
    bitcoin::key::PubkeyHash::from_raw_hash(anvil_script::pubkey_hash(&pk.to_bytes()))
}

/// Derives the public key of a secret key, serialized compressed (33 bytes)
/// or uncompressed (65 bytes) per the flag.
#[must_use]
pub fn from_secret(secret: &SecretKey, compressed: bool) -> PublicKey {
    let secp = Secp256k1::signing_only();
    let inner = secp256k1::PublicKey::from_secret_key(&secp, secret);
    let bytes: &[u8] = if compressed {
        &inner.serialize()
    } else {
        &inner.serialize_uncompressed()
    };
    // from_slice re-validates what the engine just produced and pins the
    // compression flag by length.
    PublicKey::from_slice(bytes).expect("engine-derived public key is valid")
}

/// P2PKH address for a public key (compressed or uncompressed form).
#[must_use]
pub fn p2pkh_address(pk: &PublicKey, profile: ChainProfile) -> Address {
    Address::p2pkh(hash160(pk), Network::from(profile))
}

/// P2WPKH (native segwit) address for a compressed public key.
pub fn p2wpkh_address(pk: &PublicKey, profile: ChainProfile) -> Result<Address, PubkeyError> {
    let compressed = compressed_key(pk)?;
    Ok(Address::p2wpkh(&compressed, Network::from(profile)))
}

/// The P2SH-P2WPKH redeem script: `OP_0 PUSH20 <wpubkey hash>`.
pub fn p2sh_p2wpkh_redeem_script(pk: &PublicKey) -> Result<ScriptBuf, PubkeyError> {
    let compressed = compressed_key(pk)?;
    Ok(ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash()))
}

/// P2SH-P2WPKH (nested segwit) address for a compressed public key.
pub fn p2sh_p2wpkh_address(pk: &PublicKey, profile: ChainProfile) -> Result<Address, PubkeyError> {
    let compressed = compressed_key(pk)?;
    Ok(Address::p2shwpkh(&compressed, Network::from(profile)))
}

/// P2TR (taproot) address for a public key used as the untweaked internal
/// key, with no script-tree merkle root (key-pay path).
#[must_use]
pub fn p2tr_address(pk: &PublicKey, profile: ChainProfile) -> Address {
    let secp = Secp256k1::verification_only();
    Address::p2tr(
        &secp,
        XOnlyPublicKey::from(pk.inner),
        None,
        Network::from(profile),
    )
}

/// Re-wraps an uncompressed key rejection from the engine.
fn compressed_key(pk: &PublicKey) -> Result<CompressedPublicKey, PubkeyError> {
    CompressedPublicKey::try_from(*pk).map_err(|_| PubkeyError::UncompressedKey)
}

#[cfg(test)]
mod tests;
