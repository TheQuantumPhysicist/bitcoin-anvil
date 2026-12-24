//! BIP 32 extended-key inspection of the SERIALIZED form (xprv/xpub strings).
//!
//! - The 4-byte version is checked against the profile's `Params` versions;
//!   a mismatch names both sides (spec section 20: incorrect networks).
//! - Child-key derivation is NOT implemented here; see the TODO at
//!   [`inspect`].
//! - The account-level version prefixes (BIP 49's y-, BIP 84's z-, and the
//!   SLIP-0132 multisig registry) live in the [`account_versions`]
//!   submodule; they re-serialize the same extended key under a per-purpose
//!   version.

pub mod account_versions;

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

/// The parsed fields of a 78-byte BIP 32 payload, before any version
/// validation. Shared by `inspect` (profile-scoped) and the
/// account-version module (version-scoped); both decide the key's
/// kind from the version they validated.
struct Payload {
    /// The four version bytes exactly as the string carried them.
    version: [u8; 4],
    depth: u8,
    parent_fingerprint: Fingerprint,
    child_number: ChildNumber,
    chain_code: ChainCode,
    /// The raw 33-byte key payload: an xprv's 0x00 pad + 32-byte
    /// secret, or the 33-byte compressed public key.
    key_payload: [u8; 33],
}

/// Decodes the 78-byte payload behind a base58check extended key,
/// validating only the encoding and the length (never the version).
fn decode_payload(s: &str) -> Result<Payload, ExtendedKeyError> {
    let payload = base58::decode_check(s).map_err(|source| ExtendedKeyError::Parse { source })?;
    if payload.len() != 78 {
        return Err(ExtendedKeyError::InvalidLength {
            length: payload.len(),
        });
    }
    Ok(Payload {
        version: payload[0..4]
            .try_into()
            .expect("fixed 4-byte slice of a 78-byte payload"),
        depth: payload[4],
        parent_fingerprint: Fingerprint::from(
            <[u8; 4]>::try_from(&payload[5..9]).expect("fixed 4-byte slice of a 78-byte payload"),
        ),
        child_number: ChildNumber::from(u32::from_be_bytes(
            <[u8; 4]>::try_from(&payload[9..13]).expect("fixed 4-byte slice of a 78-byte payload"),
        )),
        chain_code: ChainCode::from(
            <[u8; 32]>::try_from(&payload[13..45])
                .expect("fixed 32-byte slice of a 78-byte payload"),
        ),
        key_payload: <[u8; 33]>::try_from(&payload[45..78])
            .expect("fixed 33-byte slice of a 78-byte payload"),
    })
}

/// Builds the key from a payload's 33 bytes, the kind decided by the
/// CALLER's validated version: a private version's payload must start
/// with the BIP 32 zero pad; a public version's must be a valid
/// compressed-point serialization.
fn key_from_payload(payload: &[u8; 33], private: bool) -> Result<XKey, ExtendedKeyError> {
    if private {
        if payload[0] != 0x00 {
            return Err(ExtendedKeyError::PrivateKeyPadding { found: payload[0] });
        }
        Ok(XKey::Private(
            SecretKey::from_slice(&payload[1..33])
                .map_err(|source| ExtendedKeyError::InvalidKey { source })?,
        ))
    } else {
        Ok(XKey::Public(PublicKey::from_slice(payload).map_err(
            |source| ExtendedKeyError::InvalidKey { source },
        )?))
    }
}

/// Inspects a serialized extended key (xprv/xpub) against a profile.
///
/// TODO(phase-5): child-key derivation is out of Phase 1 scope (spec section
/// 13 puts BIP 32 derivation in the full surface, but Phase 1 covers
/// inspection only). Plan: extend this module with bitcoin::bip32 derivation
/// (`Xpriv`/`Xpub` child derivation) plus the BIP 32 child test vectors, and
/// extend `ExtendedKeyInfo` or add a sibling function there.
pub fn inspect(s: &str, profile: ChainProfile) -> Result<ExtendedKeyInfo, ExtendedKeyError> {
    let payload = decode_payload(s)?;
    let params = profile.params();
    if payload.version != params.extended_public_key_version
        && payload.version != params.extended_private_key_version
    {
        return Err(ExtendedKeyError::VersionMismatch {
            expected_profile: profile,
            expected_xpub: params.extended_public_key_version,
            expected_xprv: params.extended_private_key_version,
            found: payload.version,
        });
    }
    let key = key_from_payload(
        &payload.key_payload,
        payload.version == params.extended_private_key_version,
    )?;
    Ok(ExtendedKeyInfo {
        profile,
        depth: payload.depth,
        parent_fingerprint: payload.parent_fingerprint,
        child_number: payload.child_number,
        chain_code: payload.chain_code,
        key,
    })
}

#[cfg(test)]
mod tests;
