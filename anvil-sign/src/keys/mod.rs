//! Key ingestion: the crate's only entry point for secret material.
//!
//! - Strings enter as `&str` and convert into the engine's `Copy` key types
//!   (`secp256k1::SecretKey`, `bitcoin::bip32::Xpriv`) immediately; nothing
//!   here stores a `String`/`Vec<u8>` copy of key material.
//! - No key generation of any kind: existing material is only converted
//!   (spec sections 13/14).
//! - Network versions: `decode_wif` validates against the caller's profile
//!   via anvil-keys; `parse_xprv` accepts any BIP 32 version because
//!   sighashes are network-independent and the string layer (anvil-keys'
//!   extended-key inspection) owns network validation.

use anvil_chain::ChainProfile;
use anvil_keys::DecodedWif;
use bitcoin::bip32::Xpriv;
use std::str::FromStr;

/// Decodes a WIF string against a profile: the secret key plus the
/// compression flag that marks the matching public-key form.
pub fn decode_wif(wif: &str, profile: ChainProfile) -> Result<DecodedWif, crate::SignError> {
    anvil_keys::wif::decode(wif, profile).map_err(crate::SignError::from)
}

/// Parses an xprv-encoding extended private key into the engine type.
///
/// No version-byte check happens here (see the module docs); derivation
/// along a BIP 32 path is [`crate::derive_xprv`].
pub fn parse_xprv(xprv: &str) -> Result<Xpriv, crate::SignError> {
    Xpriv::from_str(xprv).map_err(crate::SignError::from)
}
