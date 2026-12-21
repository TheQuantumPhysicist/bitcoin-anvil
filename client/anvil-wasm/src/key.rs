//! Key inspection over `anvil-keys`: WIF and extended-key views of
//! supplied material. Secret bytes enter, are handed to the engine's
//! parse seams, and never come back out: every rendered fact is
//! public material.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_chain::ChainProfile;
use anvil_keys::bip32::{self, XKey};
use anvil_keys::pubkey as pubkey_tools;
use anvil_keys::wif::{self, DecodedWif, WifError};
use bitcoin::hex::DisplayHex;
use serde::Serialize;

/// The WIF inspection view: public material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WifView {
    pub compressed: bool,
    pub pubkey_hex: String,
    pub p2pkh_compressed: String,
    pub p2pkh_uncompressed: String,
    /// Segwit forms exist only for compressed keys; absent otherwise.
    pub p2wpkh: Option<String>,
    pub p2tr: Option<String>,
}

/// The extended-key inspection view: public material only. A private
/// key's presence is named, its bytes are not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XkeyView {
    pub profile: String,
    pub depth: u64,
    pub parent_fingerprint_hex: String,
    pub child_number: String,
    pub chain_code_hex: String,
    pub key: XkeyKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum XkeyKind {
    Public { pubkey_hex: String },
    Private,
}

// --- typed doors -----------------------------------------------------------

/// The WIF refusal, kept typed so the UI's corrective sentence can
/// name the actual failure (D-2-5's taxonomy): a malformed encoding is
/// fixed by re-entering the key, a version mismatch means the key
/// belongs to another chain, and impossible key bytes are a different
/// defect again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum WifRefusal {
    /// The string is not base58check at all: a bad character, a bad
    /// checksum, or too short.
    MalformedEncoding {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
    /// Valid base58check whose version byte belongs to another chain.
    NetworkPrefixMismatch {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
    /// Valid base58check for this chain, but the payload's shape or
    /// the key bytes are impossible for any chain.
    BadKeyMaterial {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
}

impl WifRefusal {
    /// The engine's rejection message, verbatim.
    pub fn detail(&self) -> &str {
        match self {
            WifRefusal::MalformedEncoding { detail }
            | WifRefusal::NetworkPrefixMismatch { detail }
            | WifRefusal::BadKeyMaterial { detail } => detail,
        }
    }
}

impl From<WifError> for WifRefusal {
    fn from(error: WifError) -> Self {
        let detail = error.to_string();
        match error {
            WifError::Parse { source: _ } => WifRefusal::MalformedEncoding { detail },
            WifError::VersionMismatch {
                expected_profile: _,
                expected_version: _,
                found_version: _,
            } => WifRefusal::NetworkPrefixMismatch { detail },
            WifError::InvalidLength { length: _ }
            | WifError::InvalidCompressionFlag { found: _ }
            | WifError::InvalidHex { source: _ }
            | WifError::InvalidSecretKey { source: _ } => WifRefusal::BadKeyMaterial { detail },
        }
    }
}

impl From<WifRefusal> for WasmError {
    fn from(refusal: WifRefusal) -> Self {
        WasmError::msg(refusal.detail())
    }
}

/// Inspects a WIF: public material and its address forms.
pub fn key_wif_inspect_typed(wif: &str, profile: ChainProfile) -> Result<WifView, WifRefusal> {
    let DecodedWif { secret, compressed } = wif::decode(wif, profile).map_err(WifRefusal::from)?;
    let compressed_pk = pubkey_tools::from_secret(&secret, true);
    let uncompressed_pk = pubkey_tools::from_secret(&secret, false);
    // Segwit addresses exist only for compressed keys; the engine
    // refuses otherwise and the report says so by absence, not by a
    // fabricated string.
    let (p2wpkh, p2tr) = if compressed {
        (
            Some(
                pubkey_tools::p2wpkh_address(&compressed_pk, profile)
                    .map_err(|error| WifRefusal::BadKeyMaterial {
                        detail: error.to_string(),
                    })?
                    .to_string(),
            ),
            Some(pubkey_tools::p2tr_address(&compressed_pk, profile).to_string()),
        )
    } else {
        (None, None)
    };
    Ok(WifView {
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

/// Inspects an extended key (xprv/xpub): public material only.
pub fn key_xkey_inspect_typed(xkey: &str, profile: ChainProfile) -> Result<XkeyView, WasmError> {
    let info = bip32::inspect(xkey, profile).map_err(WasmError::rejected)?;
    Ok(XkeyView {
        profile: info.profile.to_string(),
        depth: u64::from(info.depth),
        parent_fingerprint_hex: info.parent_fingerprint.as_bytes().as_hex().to_string(),
        child_number: info.child_number.to_string(),
        chain_code_hex: info.chain_code.as_bytes().as_hex().to_string(),
        key: match info.key {
            XKey::Public(pk) => XkeyKind::Public {
                pubkey_hex: pk.to_string(),
            },
            // The secret key is dropped here; no derived public form is
            // fabricated (deriving would be signing-adjacent logic this
            // layer does not own -- `key_derive_xprv` is the explicit
            // derivation surface).
            XKey::Private(_) => XkeyKind::Private,
        },
    })
}

// --- report formation ------------------------------------------------------

/// The WIF view as an inspection report. The badge is honest about
/// what was checked (encoding + network prefix), and the verdict
/// explains key/profile compatibility.
pub fn key_wif_report(view: &WifView) -> InspectionReport {
    let mut rows = vec![
        Row::text(
            "Compression",
            if view.compressed {
                "compressed"
            } else {
                "uncompressed"
            },
        ),
        Row::hex("Public key", view.pubkey_hex.clone()),
        Row::address("P2PKH (compressed)", view.p2pkh_compressed.clone()),
        Row::address("P2PKH (uncompressed)", view.p2pkh_uncompressed.clone()),
    ];
    if let Some(address) = &view.p2wpkh {
        rows.push(Row::address("P2WPKH", address.clone()));
    } else {
        rows.push(Row::text(
            "P2WPKH",
            "absent: SegWit requires the compressed encoding",
        ));
    }
    if let Some(address) = &view.p2tr {
        rows.push(Row::address("P2TR", address.clone()));
    } else {
        rows.push(Row::text(
            "P2TR",
            "absent: Taproot requires the compressed encoding",
        ));
    }
    InspectionReport {
        heading: "Opened key".into(),
        badge: Badge::new(BadgeKind::Decoded, "Opened locally"),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The key opened and its addresses were derived locally.".into(),
            reason: if view.compressed {
                "The WIF's version bytes match the selected chain and its key is compressed, so every address form is available.".into()
            } else {
                "The WIF's version bytes match the selected chain, but the key is uncompressed, so SegWit and Taproot forms do not exist for it.".into()
            },
            evidence: vec![format!("{} key", if view.compressed { "compressed" } else { "uncompressed" })],
            next_action: "Check the addresses against the wallet's own records; the balance is unknown until explicitly queried.".into(),
        },
    }
}

/// The xkey view as an inspection report.
pub fn key_xkey_report(view: &XkeyView) -> InspectionReport {
    let key_row = match &view.key {
        XkeyKind::Public { pubkey_hex } => Row::hex("Public key", pubkey_hex.clone()),
        XkeyKind::Private => Row::text(
            "Key",
            "private (bytes withheld; use derivation to expand it)",
        ),
    };
    InspectionReport {
        heading: "Extended key".into(),
        badge: Badge::new(BadgeKind::Decoded, "Opened locally"),
        rows: vec![
            Row::text("Chain profile", view.profile.clone()),
            Row::number("Depth", view.depth),
            Row::hex("Parent fingerprint", view.parent_fingerprint_hex.clone()),
            Row::text("Child number", view.child_number.clone()),
            Row::hex("Chain code", view.chain_code_hex.clone()),
            key_row,
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The extended key parsed and its public identity is shown.".into(),
            reason:
                "The base58 check passed and the version bytes match the selected chain's class."
                    .into(),
            evidence: vec![format!("depth {}", view.depth)],
            next_action: match &view.key {
                XkeyKind::Private => {
                    "Derive a child key with an explicit path, or inspect a public form for sharing."
                        .into()
                }
                XkeyKind::Public { pubkey_hex: _ } => {
                    "Share this xpub freely; it holds no secret bytes.".into()
                }
            },
        },
    }
}
