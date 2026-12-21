//! Base58 version-byte tables, one per chain profile: the single home of
//! these constants (spec section 15: address parameters are profile data,
//! never globals, and no other module hardcodes a single-domain byte).

use crate::profile::ChainProfile;
use strum::EnumIter;

/// A version-byte class of a profile's base58 address and key encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter)]
pub enum VersionClass {
    /// Legacy P2PKH address version byte.
    PubKeyHash,
    /// Legacy P2SH address version byte.
    ScriptHash,
    /// WIF private-key version byte.
    Wif,
    /// BIP 32 extended public key version (four bytes).
    ExtendedPublicKey,
    /// BIP 32 extended private key version (four bytes).
    ExtendedPrivateKey,
}

/// One version class's bytes: a single byte for the address and WIF
/// classes, four bytes for the BIP 32 extended-key classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionValue {
    /// One base58 version byte.
    Single(u8),
    /// The four-byte BIP 32 version prefix.
    Extended([u8; 4]),
}

/// One profile's base58 version-byte table.
///
/// Sources, identical to the identity parameters:
/// - Pubkey-hash, script-hash, and WIF bytes: Bitcoin Core
///   `src/chainparams.cpp` `base58Prefixes[PUBKEY_ADDRESS / SCRIPT_ADDRESS /
///   SECRET_KEY]`.
/// - Extended-key versions: the BIP 32 serialization table (mainnet xpub
///   0x0488B21E / xprv 0x0488ADE4; the shared test set tpub 0x043587CF /
///   tprv 0x04358394 for the four non-mainnet profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VersionBytes {
    /// Legacy P2PKH address version byte.
    pub pub_key_hash: u8,
    /// Legacy P2SH address version byte.
    pub script_hash: u8,
    /// WIF private-key version byte.
    pub wif: u8,
    /// BIP 32 extended public key version.
    pub extended_public_key: [u8; 4],
    /// BIP 32 extended private key version.
    pub extended_private_key: [u8; 4],
}

impl VersionBytes {
    /// The bytes for one version class.
    pub const fn value(&self, class: VersionClass) -> VersionValue {
        match class {
            VersionClass::PubKeyHash => VersionValue::Single(self.pub_key_hash),
            VersionClass::ScriptHash => VersionValue::Single(self.script_hash),
            VersionClass::Wif => VersionValue::Single(self.wif),
            VersionClass::ExtendedPublicKey => VersionValue::Extended(self.extended_public_key),
            VersionClass::ExtendedPrivateKey => VersionValue::Extended(self.extended_private_key),
        }
    }
}

impl ChainProfile {
    /// This profile's version-byte table, the data home of the constants.
    ///
    /// Every profile is an exhaustive match arm; the per-class accessor
    /// above is exhaustive over the classes, so adding either a profile or
    /// a class fails the build until the table answers for it.
    pub const fn version_bytes(self) -> VersionBytes {
        match self {
            ChainProfile::Mainnet => VersionBytes {
                pub_key_hash: 0x00,
                script_hash: 0x05,
                wif: 0x80,
                extended_public_key: [0x04, 0x88, 0xB2, 0x1E],
                extended_private_key: [0x04, 0x88, 0xAD, 0xE4],
            },
            ChainProfile::Testnet3
            | ChainProfile::Testnet4
            | ChainProfile::Signet
            | ChainProfile::Regtest => VersionBytes {
                pub_key_hash: 0x6F,
                script_hash: 0xC4,
                wif: 0xEF,
                extended_public_key: [0x04, 0x35, 0x87, 0xCF],
                extended_private_key: [0x04, 0x35, 0x83, 0x94],
            },
            // The fork's chaincfg keeps BITCOIN's base58 version bytes
            // unchanged (paulscode/btcd-blake2b `chaincfg/params.go`), so
            // XBT addresses are byte-format-identical to BTC addresses.
            ChainProfile::Xbt => VersionBytes {
                pub_key_hash: 0x00,
                script_hash: 0x05,
                wif: 0x80,
                extended_public_key: [0x04, 0x88, 0xB2, 0x1E],
                extended_private_key: [0x04, 0x88, 0xAD, 0xE4],
            },
        }
    }
}

#[cfg(test)]
mod tests;
