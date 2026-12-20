//! BIP 32 extended-key inspection of the SERIALIZED form (xprv/xpub strings).
//!
//! - The 4-byte version is checked against the profile's `Params` versions;
//!   a mismatch names both sides (spec section 20: incorrect networks).
//! - Child-key derivation is NOT implemented here; see the TODO at
//!   [`inspect`].

use anvil_chain::ChainProfile;
use bitcoin::base58;
use bitcoin::bip32::{ChainCode, ChildNumber, Fingerprint};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{self, PublicKey, SecretKey};

/// The key an inspected extended key carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XKey {
    /// The 33-byte compressed public key of an xpub.
    Public(PublicKey),
    /// The secret key of an xprv; `Debug` prints a hash, not the value.
    Private(SecretKey),
}

/// The parsed fields of a serialized extended key (BIP 32 layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedKeyInfo {
    /// The profile the version bytes were validated against.
    pub profile: ChainProfile,
    /// How many derivations from the master key (0 for the master).
    pub depth: u8,
    /// Fingerprint of the parent key (0 for the master).
    pub parent_fingerprint: Fingerprint,
    /// Child number, hardened flag carried by the value's high bit.
    pub child_number: ChildNumber,
    /// The 32-byte chain code.
    pub chain_code: ChainCode,
    /// The key payload: xpub carries a public key, xprv a secret key.
    pub key: XKey,
}

/// Errors from extended-key string inspection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExtendedKeyError {
    /// The string is not valid base58check.
    #[error("invalid base58check string: {source}")]
    Parse {
        /// Engine base58check failure (bad character or checksum).
        source: base58::Error,
    },
    /// A BIP 32 serialized extended key is exactly 78 bytes.
    #[error("extended key payload must be 78 bytes, got {length}")]
    InvalidLength {
        /// The rejected payload length.
        length: usize,
    },
    /// The 4-byte version does not belong to the requested profile; the
    /// error names both sides (spec section 20).
    #[error(
        "extended key version {} is not valid on {expected_profile} (expects xpub {} / xprv {})",
        .found.as_hex(),
        .expected_xpub.as_hex(),
        .expected_xprv.as_hex()
    )]
    VersionMismatch {
        /// The profile the caller asked about.
        expected_profile: ChainProfile,
        /// The xpub version that profile requires.
        expected_xpub: [u8; 4],
        /// The xprv version that profile requires.
        expected_xprv: [u8; 4],
        /// The version the key carries.
        found: [u8; 4],
    },
    /// An xprv's key payload must be zero-padded to 33 bytes (BIP 32).
    #[error("xprv key payload must start with a zero byte, got 0x{found:02x}")]
    PrivateKeyPadding {
        /// The rejected first byte of the key payload.
        found: u8,
    },
    /// The 33-byte key payload is not a valid key (bad prefix, or the secret
    /// is zero or above the curve order).
    #[error("invalid extended key material: {source}")]
    InvalidKey {
        /// Engine failure from key parsing.
        source: secp256k1::Error,
    },
}

/// Inspects a serialized extended key (xprv/xpub) against a profile.
///
/// TODO(phase-5): child-key derivation is out of Phase 1 scope (spec section
/// 13 puts BIP 32 derivation in the full surface, but Phase 1 covers
/// inspection only). Plan: extend this module with bitcoin::bip32 derivation
/// (`Xpriv`/`Xpub` child derivation) plus the BIP 32 child test vectors, and
/// extend `ExtendedKeyInfo` or add a sibling function there.
pub fn inspect(s: &str, profile: ChainProfile) -> Result<ExtendedKeyInfo, ExtendedKeyError> {
    let payload = base58::decode_check(s).map_err(|source| ExtendedKeyError::Parse { source })?;
    if payload.len() != 78 {
        return Err(ExtendedKeyError::InvalidLength {
            length: payload.len(),
        });
    }
    let params = profile.params();
    let version: [u8; 4] = payload[0..4]
        .try_into()
        .expect("fixed 4-byte slice of a 78-byte payload");
    if version != params.extended_public_key_version
        && version != params.extended_private_key_version
    {
        return Err(ExtendedKeyError::VersionMismatch {
            expected_profile: profile,
            expected_xpub: params.extended_public_key_version,
            expected_xprv: params.extended_private_key_version,
            found: version,
        });
    }
    let depth = payload[4];
    let fingerprint_bytes: [u8; 4] = payload[5..9]
        .try_into()
        .expect("fixed 4-byte slice of a 78-byte payload");
    let child_index: [u8; 4] = payload[9..13]
        .try_into()
        .expect("fixed 4-byte slice of a 78-byte payload");
    let chain_code_bytes: [u8; 32] = payload[13..45]
        .try_into()
        .expect("fixed 32-byte slice of a 78-byte payload");
    let parent_fingerprint = Fingerprint::from(fingerprint_bytes);
    let child_number = ChildNumber::from(u32::from_be_bytes(child_index));
    let chain_code = ChainCode::from(chain_code_bytes);
    let key = if version == params.extended_private_key_version {
        let key_bytes = &payload[45..78];
        if key_bytes[0] != 0x00 {
            return Err(ExtendedKeyError::PrivateKeyPadding {
                found: key_bytes[0],
            });
        }
        XKey::Private(
            SecretKey::from_slice(&key_bytes[1..33])
                .map_err(|source| ExtendedKeyError::InvalidKey { source })?,
        )
    } else {
        XKey::Public(
            PublicKey::from_slice(&payload[45..78])
                .map_err(|source| ExtendedKeyError::InvalidKey { source })?,
        )
    };
    Ok(ExtendedKeyInfo {
        profile,
        depth,
        parent_fingerprint,
        child_number,
        chain_code,
        key,
    })
}

#[cfg(test)]
mod tests;
