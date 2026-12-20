//! Address and chain tools over `anvil-keys` + `anvil-chain`: decode
//! with an explicit chain profile, derive the address forms of a
//! public key, and compare two addresses' payloads.
//!
//! - Decode always takes the profile explicitly; an address string
//!   never selects its own network (spec section 20).
//! - Everything is read-only display: no key material, no signing (the
//!   bridge has no sign module this phase).

use crate::api::{BridgeError, ChainProfileFrb};
use anvil_keys::address::{AddressKind, AddressPayload, DecodedAddress, decode_address};
use anvil_keys::pubkey as pubkey_tools;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use strum::Display as StrumDisplay;

/// Mirror of the engine's `AddressKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum AddressKindFrb {
    /// Pay to public key hash (legacy base58).
    P2pkh,
    /// Pay to script hash (legacy base58).
    P2sh,
    /// Pay to witness public key hash (bech32 v0, 20-byte program).
    P2wpkh,
    /// Pay to witness script hash (bech32 v0, 32-byte program).
    P2wsh,
    /// Pay to taproot output key (bech32m v1, 32-byte program).
    P2tr,
    /// Witness version 1+ with a program length that is not taproot's
    /// 32 bytes.
    UnknownWitness,
}

impl From<&AddressKind> for AddressKindFrb {
    fn from(kind: &AddressKind) -> Self {
        match kind {
            AddressKind::P2pkh => Self::P2pkh,
            AddressKind::P2sh => Self::P2sh,
            AddressKind::P2wpkh => Self::P2wpkh,
            AddressKind::P2wsh => Self::P2wsh,
            AddressKind::P2tr => Self::P2tr,
            AddressKind::UnknownWitness => Self::UnknownWitness,
        }
    }
}

/// Mirror of the engine's `AddressPayload` (raw byte form, hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressPayloadFrb {
    /// Hash160 of a public key (P2PKH).
    PubkeyHash {
        /// The 20-byte hash160, hex.
        hash160_hex: String,
    },
    /// Hash160 of a script (P2SH).
    ScriptHash {
        /// The 20-byte hash160, hex.
        hash160_hex: String,
    },
    /// `SegWit` witness program.
    Witness {
        /// Witness version 0..=16.
        version: u8,
        /// The witness program bytes, hex.
        program_hex: String,
    },
}

impl From<&AddressPayload> for AddressPayloadFrb {
    fn from(payload: &AddressPayload) -> Self {
        match payload {
            AddressPayload::PubkeyHash(hash) => Self::PubkeyHash {
                hash160_hex: hash.as_hex().to_string(),
            },
            AddressPayload::ScriptHash(hash) => Self::ScriptHash {
                hash160_hex: hash.as_hex().to_string(),
            },
            AddressPayload::Witness { version, program } => Self::Witness {
                version: *version,
                program_hex: program.as_hex().to_string(),
            },
        }
    }
}

/// The bridge's address decode report: profile, kind, payload, and the
/// verbatim input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressReportFrb {
    /// The profile the address was validated against (explicit, never
    /// guessed).
    pub profile: ChainProfileFrb,
    /// The address type the payload encumbers.
    pub kind: AddressKindFrb,
    /// What the address pays to.
    pub payload: AddressPayloadFrb,
    /// The verbatim input string.
    pub original: String,
}

impl From<&DecodedAddress> for AddressReportFrb {
    fn from(decoded: &DecodedAddress) -> Self {
        Self {
            profile: decoded.profile.into(),
            kind: AddressKindFrb::from(&decoded.address_kind()),
            payload: AddressPayloadFrb::from(&decoded.payload),
            original: decoded.original.clone(),
        }
    }
}

/// The verdict of comparing two addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressVerdictFrb {
    /// Both addresses pay the same kind to the same bytes.
    SameRecipient {
        /// The shared address kind.
        kind: AddressKindFrb,
        /// The shared payload bytes, hex.
        payload_hex: String,
    },
    /// Same address kind, different payload bytes: two distinct
    /// recipients of the same type.
    SameKindDifferentPayload {
        /// The shared address kind.
        kind: AddressKindFrb,
    },
    /// Different address kinds.
    DifferentKind {
        /// The first address's kind.
        kind_a: AddressKindFrb,
        /// The second address's kind.
        kind_b: AddressKindFrb,
    },
}

/// Decodes an address under an explicit chain profile.
pub fn address_decode(
    address: String,
    profile: ChainProfileFrb,
) -> Result<AddressReportFrb, BridgeError> {
    let decoded = decode_address(&address, profile.into()).map_err(BridgeError::rejected)?;
    Ok(AddressReportFrb::from(&decoded))
}

/// Compares two addresses under one profile: do they pay the same
/// recipient?
pub fn address_compare(
    address_a: String,
    address_b: String,
    profile: ChainProfileFrb,
) -> Result<AddressVerdictFrb, BridgeError> {
    let a = decode_address(&address_a, profile.into()).map_err(BridgeError::rejected)?;
    let b = decode_address(&address_b, profile.into()).map_err(BridgeError::rejected)?;
    if a.payload == b.payload {
        Ok(AddressVerdictFrb::SameRecipient {
            kind: AddressKindFrb::from(&a.address_kind()),
            payload_hex: payload_hex(&a),
        })
    } else if a.address_kind() == b.address_kind() {
        Ok(AddressVerdictFrb::SameKindDifferentPayload {
            kind: AddressKindFrb::from(&a.address_kind()),
        })
    } else {
        Ok(AddressVerdictFrb::DifferentKind {
            kind_a: AddressKindFrb::from(&a.address_kind()),
            kind_b: AddressKindFrb::from(&b.address_kind()),
        })
    }
}

/// The payload's bytes, hex, for display beside the verdict.
fn payload_hex(decoded: &DecodedAddress) -> String {
    match &decoded.payload {
        // Both legacy payload kinds are 20-byte hash160s; the hex form
        // is the same display for each.
        AddressPayload::PubkeyHash(hash) | AddressPayload::ScriptHash(hash) => {
            hash.as_hex().to_string()
        }
        AddressPayload::Witness {
            version: _,
            program,
        } => program.as_hex().to_string(),
    }
}

/// The address forms one public key controls, all read-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyAddressesFrb {
    /// The key's normalized serialization, hex.
    pub pubkey_hex: String,
    /// The key's hash160, hex.
    pub hash160_hex: String,
    /// P2PKH address of the key.
    pub p2pkh: String,
    /// Native P2WPKH address (compressed keys only).
    pub p2wpkh: String,
    /// P2SH-wrapped P2WPKH address (compressed keys only).
    pub p2sh_p2wpkh: String,
    /// P2TR address (compressed keys only).
    pub p2tr: String,
}

/// Derives every address form of one public key (hex, compressed or
/// uncompressed). Segwit forms require a compressed key; an
/// uncompressed key is a rejected input with the engine's reason.
pub fn address_from_pubkey(
    pubkey_hex: String,
    profile: ChainProfileFrb,
) -> Result<PublicKeyAddressesFrb, BridgeError> {
    let profile = profile.into();
    let pk = pubkey_tools::from_hex(&pubkey_hex).map_err(BridgeError::rejected)?;
    let hash = pubkey_tools::hash160(&pk);
    Ok(PublicKeyAddressesFrb {
        pubkey_hex: pk.to_string(),
        hash160_hex: hash.to_byte_array().as_hex().to_string(),
        p2pkh: pubkey_tools::p2pkh_address(&pk, profile).to_string(),
        p2wpkh: pubkey_tools::p2wpkh_address(&pk, profile)
            .map_err(BridgeError::rejected)?
            .to_string(),
        p2sh_p2wpkh: pubkey_tools::p2sh_p2wpkh_address(&pk, profile)
            .map_err(BridgeError::rejected)?
            .to_string(),
        p2tr: pubkey_tools::p2tr_address(&pk, profile).to_string(),
    })
}

#[cfg(test)]
mod tests;
