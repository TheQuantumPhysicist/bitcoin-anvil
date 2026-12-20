//! WIF (Wallet Import Format) private-key encoding and decoding, plus the
//! typed conversion chain between private-key hex, WIF, public keys, and
//! addresses.
//!
//! - The WIF version byte is validated per chain profile (anvil-chain
//!   `Params::wif_version`); a wrong-network WIF names both sides.
//! - This crate performs no key generation: existing key material is only
//!   converted between established encodings (spec section 13).

use anvil_chain::ChainProfile;
use bitcoin::base58;
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{self, SecretKey};

/// A decoded WIF: the secret key and whether the key was marked compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedWif {
    /// The secret key carried by the WIF.
    pub secret: SecretKey,
    /// Whether the WIF's compression flag marks the matching public key as
    /// compressed (33-byte) rather than uncompressed (65-byte).
    pub compressed: bool,
}

/// Errors from WIF decode, encode, and private-key-hex conversion.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WifError {
    /// The string is not valid base58check.
    #[error("invalid base58check string: {source}")]
    Parse {
        /// Engine base58check failure (bad character or checksum).
        source: base58::Error,
    },
    /// Decoded payload is neither 33 (uncompressed) nor 34 (compressed) bytes.
    #[error("WIF payload must be 33 or 34 bytes, got {length}")]
    InvalidLength {
        /// The rejected payload length.
        length: usize,
    },
    /// The WIF version byte does not belong to the requested profile; the
    /// error names both sides (spec section 20).
    #[error(
        "WIF version byte 0x{found_version:02x} is not valid on {expected_profile} (expects 0x{expected_version:02x})"
    )]
    VersionMismatch {
        /// The profile the caller asked about.
        expected_profile: ChainProfile,
        /// The version byte that profile requires.
        expected_version: u8,
        /// The version byte the WIF carries.
        found_version: u8,
    },
    /// A 34-byte payload's compression flag byte is not 0x01.
    #[error("WIF compression flag byte must be 0x01, got 0x{found:02x}")]
    InvalidCompressionFlag {
        /// The rejected flag byte.
        found: u8,
    },
    /// The private-key hex string is malformed (bad characters, odd length,
    /// or not 32 bytes).
    #[error("invalid private key hex: {source}")]
    InvalidHex {
        /// Engine hex failure naming the defect class.
        source: bitcoin::hex::HexToArrayError,
    },
    /// The 32 bytes are not a valid secp256k1 secret key (zero or above the
    /// curve order).
    #[error("invalid private key: {source}")]
    InvalidSecretKey {
        /// Engine failure from `SecretKey::from_slice`.
        source: secp256k1::Error,
    },
}

/// Encodes a secret key as WIF for a profile, honoring the compression flag.
#[must_use]
pub fn encode(secret: &SecretKey, compressed: bool, profile: ChainProfile) -> String {
    let version = profile.params().wif_version;
    let mut payload = Vec::with_capacity(34);
    payload.push(version);
    payload.extend_from_slice(&secret.secret_bytes());
    if compressed {
        payload.push(0x01);
    }
    base58::encode_check(&payload)
}

/// Decodes a WIF string and validates its version byte against a profile.
pub fn decode(s: &str, profile: ChainProfile) -> Result<DecodedWif, WifError> {
    let payload = base58::decode_check(s).map_err(|source| WifError::Parse { source })?;
    let compressed = match payload.len() {
        33 => false,
        34 => true,
        length => return Err(WifError::InvalidLength { length }),
    };
    let expected_version = profile.params().wif_version;
    let found_version = payload[0];
    if found_version != expected_version {
        return Err(WifError::VersionMismatch {
            expected_profile: profile,
            expected_version,
            found_version,
        });
    }
    if compressed && payload[33] != 0x01 {
        return Err(WifError::InvalidCompressionFlag { found: payload[33] });
    }
    let secret = SecretKey::from_slice(&payload[1..33])
        .map_err(|source| WifError::InvalidSecretKey { source })?;
    Ok(DecodedWif { secret, compressed })
}

/// Parses 64-character private-key hex into a validated secret key.
///
/// The hex layer is exactly 32 bytes; any other length is an error from the
/// engine's hex decoder, not a silent truncation.
pub fn secret_from_privkey_hex(hex_str: &str) -> Result<SecretKey, WifError> {
    let bytes = <[u8; 32]>::from_hex(hex_str).map_err(|source| WifError::InvalidHex { source })?;
    SecretKey::from_slice(&bytes).map_err(|source| WifError::InvalidSecretKey { source })
}

/// Renders a secret key as 64-character private-key hex.
#[must_use]
pub fn privkey_hex(secret: &SecretKey) -> String {
    secret.display_secret().to_string()
}

#[cfg(test)]
mod tests;
