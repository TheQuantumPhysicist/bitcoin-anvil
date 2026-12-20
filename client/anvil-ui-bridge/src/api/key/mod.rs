//! Key inspection over `anvil-keys`: read-only display of WIF and
//! extended-key material. NO signing crosses this bridge (sign
//! commands stay CLI-only this phase), and no secret bytes ever do:
//! a secret key enters as a WIF string and only public facts leave.

use crate::api::{BridgeError, ChainProfileFrb};
use anvil_keys::bip32::{ExtendedKeyInfo, inspect as inspect_xkey};
use anvil_keys::wif::{DecodedWif, decode as decode_wif};
use anvil_keys::{XKey, pubkey as pubkey_tools};
use bitcoin::hex::DisplayHex;
use strum::Display as StrumDisplay;

/// The public facts of one WIF string, as the display renders them.
///
/// The secret never leaves: the report carries only the derived public
/// key and addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifReportFrb {
    /// Whether the WIF's compression flag marks a 33-byte (compressed)
    /// public key.
    pub compressed: bool,
    /// The public key in the WIF's own form, hex.
    pub pubkey_hex: String,
    /// P2PKH address of the compressed form.
    pub p2pkh_compressed: String,
    /// P2PKH address of the uncompressed form.
    pub p2pkh_uncompressed: String,
    /// Native P2WPKH address; absent for an uncompressed WIF (BIP 141
    /// forbids uncompressed keys in segwit).
    pub p2wpkh: Option<String>,
    /// P2TR address; absent for an uncompressed WIF for the same
    /// reason.
    pub p2tr: Option<String>,
}

/// Inspects a WIF string under an explicit chain profile.
///
/// Read-only display: the secret is decoded to derive the public
/// facts, then dropped; nothing derived from it is writable here.
pub fn key_wif_inspect(wif: String, profile: ChainProfileFrb) -> Result<WifReportFrb, BridgeError> {
    let profile = profile.into();
    let DecodedWif { secret, compressed } =
        decode_wif(&wif, profile).map_err(BridgeError::rejected)?;
    let compressed_pk = pubkey_tools::from_secret(&secret, true);
    let uncompressed_pk = pubkey_tools::from_secret(&secret, false);
    // Segwit addresses exist only for compressed keys; the engine
    // refuses otherwise and the report says so by absence, not by a
    // fabricated string.
    let (p2wpkh, p2tr) = if compressed {
        (
            Some(
                pubkey_tools::p2wpkh_address(&compressed_pk, profile)
                    .map_err(BridgeError::rejected)?
                    .to_string(),
            ),
            Some(pubkey_tools::p2tr_address(&compressed_pk, profile).to_string()),
        )
    } else {
        (None, None)
    };
    Ok(WifReportFrb {
        compressed,
        pubkey_hex: if compressed {
            compressed_pk.to_string()
        } else {
            uncompressed_pk.to_string()
        },
        p2pkh_compressed: pubkey_tools::p2pkh_address(&compressed_pk, profile).to_string(),
        p2pkh_uncompressed: pubkey_tools::p2pkh_address(&uncompressed_pk, profile).to_string(),
        p2wpkh,
        p2tr,
    })
}

/// The parsed fields of one extended key (BIP 32 layout), as the
/// display renders them.
///
/// An xprv's secret bytes never leave: the report marks the key kind
/// and carries nothing private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XkeyReportFrb {
    /// The profile the version bytes were validated against.
    pub profile: ChainProfileFrb,
    /// How many derivations from the master key (0 for the master).
    pub depth: u64,
    /// Fingerprint of the parent key, hex (zeros for the master).
    pub parent_fingerprint_hex: String,
    /// The child number in display form (hardened carries `'`).
    pub child_number: String,
    /// The 32-byte chain code, hex.
    pub chain_code_hex: String,
    /// The key payload.
    pub key: XkeyKindFrb,
}

/// Mirror of the engine's `XKey` kind; the private case carries no
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq, StrumDisplay)]
pub enum XkeyKindFrb {
    /// An xpub: the 33-byte compressed public key, hex.
    Public {
        /// The compressed public key, hex.
        pubkey_hex: String,
    },
    /// An xprv: the secret stays in the engine's key type; nothing
    /// private crosses the boundary.
    Private,
}

/// Inspects a serialized extended key (xpub or xprv) under an explicit
/// chain profile. Read-only display.
pub fn key_xkey_inspect(
    xkey: String,
    profile: ChainProfileFrb,
) -> Result<XkeyReportFrb, BridgeError> {
    let ExtendedKeyInfo {
        profile,
        depth,
        parent_fingerprint,
        child_number,
        chain_code,
        key,
    } = inspect_xkey(&xkey, profile.into()).map_err(BridgeError::rejected)?;
    Ok(XkeyReportFrb {
        profile: profile.into(),
        depth: u64::from(depth),
        parent_fingerprint_hex: parent_fingerprint.as_bytes().as_hex().to_string(),
        child_number: child_number.to_string(),
        chain_code_hex: chain_code.as_bytes().as_hex().to_string(),
        key: match key {
            XKey::Public(pk) => XkeyKindFrb::Public {
                pubkey_hex: pk.to_string(),
            },
            // The secret key is dropped here; no derived public form is
            // fabricated (deriving would be signing-adjacent logic the
            // bridge does not own).
            XKey::Private(_) => XkeyKindFrb::Private,
        },
    })
}

#[cfg(test)]
mod tests;
