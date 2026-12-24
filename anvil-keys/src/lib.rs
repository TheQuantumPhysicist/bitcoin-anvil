//! Addresses and keys for Bitcoin Anvil: address decode/encode, WIF, public
//! keys, and BIP 32 extended-key inspection (including the account-level
//! version prefixes and the BIP 48 multisig path preset). Built on the `bitcoin`
//! engine and the `anvil-chain`/`anvil-script` seams; pure and offline, no I/O, and no
//! key generation of any kind (no brain-wallet, no mnemonic, no
//! email/password derivation; spec section 13).
//!
//! Functions live in the public modules (`address`, `wif`, `pubkey`, `bip32`,
//! `bip48`); types are re-exported here.
#![forbid(unsafe_code)]

pub mod address;
pub mod bip32;
pub mod bip48;
pub mod pubkey;
pub mod wif;

pub use address::{AddressError, AddressKind, AddressPayload, DecodedAddress};
pub use bip32::account_versions::{AccountVersion, AccountVersionError, ExtendedParts};
pub use bip32::{ExtendedKeyError, ExtendedKeyInfo, XKey};
pub use bip48::{Bip48Path, Bip48PathError, Bip48ScriptVersion};
pub use pubkey::PubkeyError;
pub use wif::{DecodedWif, WifError};

#[cfg(test)]
mod test_util;
