//! Key inspection and relative child derivation over `anvil-keys`:
//! WIF and extended-key views of supplied material. Secret bytes
//! enter, are handed to the engine's parse seams, and never come back
//! out: every rendered fact is public material, an xprv's presence is
//! named, and the derived child xprv is the one SECRET field (the UI
//! renders it masked, persistence excludes it, D-1-6/D-2-9).

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_chain::ChainProfile;
use anvil_keys::bip32::{self, XKey};
use anvil_keys::pubkey as pubkey_tools;
use anvil_keys::wif::{self, DecodedWif, WifError};
use anvil_keys::{AccountVersion, AccountVersionError};
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::Secp256k1;
use serde::{Deserialize, Serialize};
use strum::IntoEnumIterator as _;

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

/// The extended-key inspection view: the key's honest scope. A
/// private key's presence is named, its bytes are not, and the
/// derivation provenance is the door's fixed honest sentence: BIP 32
/// does not encode the path in the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XkeyView {
    pub profile: String,
    pub depth: u64,
    pub parent_fingerprint_hex: String,
    pub child_number: String,
    pub chain_code_hex: String,
    /// The key's own fingerprint (hash160 of its public key), hex:
    /// computable for both kinds.
    pub fingerprint_hex: String,
    /// The MASTER key's fingerprint, hex, when the key IS the master
    /// (depth 0). A deeper key's serialization names only its parent,
    /// never the root, and the path that would identify the root is
    /// not encoded, so the master fingerprint is not recoverable.
    pub master_fingerprint_hex: Option<String>,
    /// The fixed honest provenance sentence (why no path and no
    /// master fingerprint beyond depth 0).
    pub provenance: &'static str,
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

/// Inspects an extended key (xprv/xpub): the key's honest scope. The
/// key's own fingerprint is computed for both kinds (hash160 of the
/// compressed public key, the engine's pubkey seam); the master
/// fingerprint appears only at depth 0; an xprv's key bytes are
/// withheld and its presence is named.
pub fn key_xkey_inspect_typed(xkey: &str, profile: ChainProfile) -> Result<XkeyView, XkeyRefusal> {
    let info = bip32::inspect(xkey, profile).map_err(XkeyRefusal::from_inspect)?;
    // The fingerprint is public material for both kinds: the private
    // kind contributes only its ENGINE-derived public key (the same
    // seam `pubkey_tools::from_secret` gives every caller), never the
    // secret bytes.
    let public_key = match info.key {
        XKey::Public(pk) => pk,
        XKey::Private(secret) => pubkey_tools::from_secret(&secret, true).inner,
    };
    let fingerprint = pubkey_tools::hash160(&bitcoin::PublicKey::from(public_key));
    let depth = u64::from(info.depth);
    Ok(XkeyView {
        profile: info.profile.to_string(),
        depth,
        parent_fingerprint_hex: info.parent_fingerprint.as_bytes().as_hex().to_string(),
        child_number: info.child_number.to_string(),
        chain_code_hex: info.chain_code.as_bytes().as_hex().to_string(),
        fingerprint_hex: fingerprint.as_byte_array()[..4].as_hex().to_string(),
        master_fingerprint_hex: (info.depth == 0)
            .then(|| fingerprint.as_byte_array()[..4].as_hex().to_string()),
        provenance: XKEY_PROVENANCE,
        key: match info.key {
            XKey::Public(pk) => XkeyKind::Public {
                pubkey_hex: pk.to_string(),
            },
            // The secret key is dropped here; no derived public FORM is
            // fabricated into the view (the fingerprint above is the one
            // public fact the scope needs; full derivation is the
            // `xkey_derive_typed` surface below).
            XKey::Private(_) => XkeyKind::Private,
        },
    })
}

/// The fixed honest provenance sentence (the module doc's rule: BIP 32
/// does not embed the path in the key).
const XKEY_PROVENANCE: &str = "BIP 32 does not encode the derivation path in the key: the path that produced it, and the master above it, are not recoverable from the key's bytes.";

/// Whether a string is SECRET-shaped key material (the round-20
/// row-cell gate's live verdict): it parses as a WIF under some
/// shipped chain profile, as an extended key of the PRIVATE kind
/// under some shipped profile, or reads as a BIP 39 phrase (12 to 24
/// whitespace-separated words, every one in the engine's English
/// word list). The engine's own parses decide every class -- no byte
/// shape heuristic runs. A paste that classifies renders the
/// private-key refusal wherever it was entered as public material;
/// public material (a pubkey, an xpub) and junk never classify, and
/// a secret-shaped paste never persists either way (the storage
/// gate's pubkey parse decides that alone).
pub fn is_secret_shaped_key(value: &str) -> bool {
    // A WIF of any shipped chain: the engine's WIF parse.
    if ChainProfile::iter().any(|profile| wif::decode(value, profile).is_ok()) {
        return true;
    }
    // An extended PRIVATE key of any shipped chain: the same inspect
    // seam the xpub field's parse gate runs.
    if ChainProfile::iter().any(|profile| xkey_inspect_is_private(value, profile)) {
        return true;
    }
    is_mnemonic_shaped(value)
}

/// Whether the extended-key inspect reads the PRIVATE kind (the
/// exhaustive match a new kind must decide).
fn xkey_inspect_is_private(value: &str, profile: ChainProfile) -> bool {
    match key_xkey_inspect_typed(value, profile) {
        Ok(view) => match view.key {
            XkeyKind::Public { pubkey_hex: _ } => false,
            XkeyKind::Private => true,
        },
        Err(_) => false,
    }
}

/// Whether a string reads as a BIP 39 phrase: 12 to 24
/// whitespace-separated words, every one a known English word (the
/// same per-word check the seed page's import review runs). A real
/// pasted mnemonic -- even one whose checksum fails -- classifies; a
/// phrase with an unknown word does not, and its storage is still
/// refused by the pubkey parse.
fn is_mnemonic_shaped(value: &str) -> bool {
    let words: Vec<&str> = value.split_whitespace().collect();
    (12..=24).contains(&words.len()) && words.iter().all(|word| crate::seed::word_known_typed(word))
}

// --- relative child derivation ---------------------------------------------

/// The address kind a leaf renders as. The extended key carries no
/// purpose, so the kind is the caller's stated wallet convention, not
/// a fact the key supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XkeyAddressKind {
    /// P2PKH (BIP 44).
    P2pkh,
    /// P2SH-P2WPKH (BIP 49).
    P2shP2wpkh,
    /// P2WPKH (BIP 84).
    P2wpkh,
    /// P2TR key path (BIP 86).
    P2tr,
}

/// The relative-child derivation's refusals. Each variant names its
/// layer so the UI's corrective sentence can (D-2-5's taxonomy); the
/// hardened-from-public refusal IS the security boundary's sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XkeyRefusal {
    /// The string is not a parseable extended key: bad base58check, a
    /// payload that is not 78 bytes, impossible key material.
    KeyUnreadable {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
    /// The key's version bytes belong to another chain.
    NetworkMismatch {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
    /// The path is not valid BIP 32 syntax, or names no component.
    PathShape {
        /// The rejected path.
        path: String,
        /// What the shape must be.
        detail: String,
    },
    /// A hardened component in a path requested from a PUBLIC key.
    /// Not a tool limitation: hardened derivation mixes the parent's
    /// PRIVATE key into the child's, so no public key can do it.
    HardenedFromPublic {
        /// The rejected path.
        path: String,
    },
    /// The path would push the child past the one-byte depth limit.
    DepthBeyondLimit {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
    /// The engine refused a derivation step (the curve rejected the
    /// derived material; probability below 2^-127 per BIP 32, but the
    /// door does not claim impossibility).
    DerivationFailed {
        /// The engine's rejection message, verbatim.
        detail: String,
    },
    /// The pagination count is outside 1..=20.
    PaginationCount {
        /// The rejected count.
        count: u32,
    },
    /// The pagination window runs past BIP 32's non-hardened index
    /// space (indexes below 2^31).
    PageIndexRange {
        /// The start index that produced the window.
        start_index: u32,
        /// What the window must stay within.
        detail: String,
    },
}

impl XkeyRefusal {
    fn from_inspect(error: bip32::ExtendedKeyError) -> Self {
        let detail = error.to_string();
        match error {
            bip32::ExtendedKeyError::VersionMismatch {
                expected_profile: _,
                expected_xpub: _,
                expected_xprv: _,
                found: _,
            } => Self::NetworkMismatch { detail },
            bip32::ExtendedKeyError::Parse { source: _ }
            | bip32::ExtendedKeyError::InvalidLength { length: _ }
            | bip32::ExtendedKeyError::PrivateKeyPadding { found: _ }
            | bip32::ExtendedKeyError::InvalidKey { source: _ } => Self::KeyUnreadable { detail },
        }
    }

    /// The engine's rejection message, verbatim, for the report's
    /// reason line.
    pub fn detail(&self) -> String {
        match self {
            XkeyRefusal::KeyUnreadable { detail }
            | XkeyRefusal::NetworkMismatch { detail }
            | XkeyRefusal::PathShape { detail, path: _ }
            | XkeyRefusal::DepthBeyondLimit { detail }
            | XkeyRefusal::DerivationFailed { detail }
            | XkeyRefusal::PageIndexRange {
                detail,
                start_index: _,
            } => detail.clone(),
            XkeyRefusal::HardenedFromPublic { path } => format!(
                "path {path} carries a hardened component; a public key cannot derive hardened children"
            ),
            XkeyRefusal::PaginationCount { count } => {
                format!("the page asks for {count} addresses; a page is 1 to 20")
            }
        }
    }
}

impl std::fmt::Display for XkeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            XkeyRefusal::KeyUnreadable { detail } => {
                write!(f, "the extended key did not parse: {detail}")
            }
            XkeyRefusal::NetworkMismatch { detail } => {
                write!(f, "the extended key belongs to another chain: {detail}")
            }
            XkeyRefusal::PathShape { path, detail } => {
                write!(
                    f,
                    "child path {path:?} is not a usable BIP 32 path: {detail}"
                )
            }
            XkeyRefusal::HardenedFromPublic { path } => write!(
                f,
                "path {path} contains a hardened component (an apostrophe): a public key cannot derive hardened children, because hardened derivation mixes the parent's private key into the child's. That is the security boundary of BIP 32, not a limitation of this tool. Derive from the corresponding xprv, or use non-hardened components only"
            ),
            XkeyRefusal::DepthBeyondLimit { detail } => {
                write!(f, "the path runs past BIP 32's depth limit: {detail}")
            }
            XkeyRefusal::DerivationFailed { detail } => {
                write!(f, "the engine refused a derivation step: {detail}")
            }
            XkeyRefusal::PaginationCount { count } => write!(
                f,
                "address pagination asks for {count} addresses; a page is 1 to 20"
            ),
            XkeyRefusal::PageIndexRange {
                start_index,
                detail,
            } => write!(
                f,
                "address pagination starting at index {start_index} leaves no valid page: {detail}"
            ),
        }
    }
}

impl From<XkeyRefusal> for WasmError {
    fn from(refusal: XkeyRefusal) -> Self {
        // Every variant's Display already names its layer and specifics
        // (D-2-6); the boundary error is that sentence, verbatim.
        WasmError::msg(refusal.to_string())
    }
}

/// One derived child key's full view. `child_xprv` is SECRET: Some
/// only when the parent carried a private key; the UI renders it
/// masked (D-1-6) and persistence excludes it structurally (D-2-9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XkeyDerive {
    /// The path as submitted (relative to the parent key).
    pub path: String,
    /// The child's depth from the master.
    pub child_depth: u64,
    /// The child's own fingerprint (hash160 of its public key), hex.
    pub child_fingerprint_hex: String,
    /// The parent's fingerprint (the child's serialization names it),
    /// hex.
    pub child_parent_fingerprint_hex: String,
    /// The child's extended public key (public material).
    pub child_xpub: String,
    /// The child's compressed public key, hex.
    pub child_pubkey_hex: String,
    /// The child's extended private key. SECRET (module doc); None
    /// when the parent was a public key.
    pub child_xprv: Option<String>,
    /// True when the parent was a public key: every derived value is
    /// watch-only, and this page cannot spend from any of it.
    pub watch_only: bool,
    /// True when the path ends at a hardened component (or the master
    /// itself): an account node that names no addresses.
    pub path_ends_hardened: bool,
    /// One page of leaf keys along the path (empty for an account
    /// node): the chain key's non-hardened children. Public material.
    pub leaves: Vec<XkeyLeaf>,
}

/// One paginated leaf key: the chain key's non-hardened child at
/// `index`, with its address in the requested kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XkeyLeaf {
    /// The protocol index along the chain (counts from zero).
    pub index: u32,
    /// The leaf's compressed public key, hex.
    pub pubkey_hex: String,
    /// The leaf's address in the requested kind.
    pub address: String,
}

/// Derives the child at `path` (RELATIVE to the supplied key) from an
/// extended key, listing the path's first address page when the path
/// ends at a non-hardened component. From an xprv, hardened and
/// non-hardened components both derive (engine BIP 32, the CLI's
/// `key derive` seam); from an xpub, a hardened component is refused
/// with the boundary's own sentence. The child xprv is SECRET (the
/// view's doc); the leaves are public material.
pub fn xkey_derive_typed(
    xkey: &str,
    path_str: &str,
    profile: ChainProfile,
    kind: XkeyAddressKind,
    start_index: u32,
    count: u32,
) -> Result<XkeyDerive, XkeyRefusal> {
    if !(1..=20).contains(&count) {
        return Err(XkeyRefusal::PaginationCount { count });
    }
    // The window is non-hardened space, checked once up front so no
    // page starts deriving and dies mid-way (the seed door's rule).
    let last = u64::from(start_index) + u64::from(count - 1);
    if last >= 1u64 << 31 {
        return Err(XkeyRefusal::PageIndexRange {
            start_index,
            detail: "the page's last index must stay below 2^31 (the non-hardened space)"
                .to_string(),
        });
    }
    let info = bip32::inspect(xkey, profile).map_err(XkeyRefusal::from_inspect)?;
    let path = parse_child_path(path_str)?;
    // The linter's matches_macro tripwire reads an unnamed variant as
    // absorbed; XKey is the closed two-variant enum and the unnamed
    // Private is exactly the not-watch-only case.
    #[cfg_attr(
        samlinter,
        expect(
            matches_macro,
            reason = "XKey is closed with exactly two variants; the unnamed Private is the false case"
        )
    )]
    let watch_only = matches!(info.key, XKey::Public(_));
    if watch_only {
        // The linter's matches_macro tripwire: ChildNumber is closed
        // with exactly two variants; the unnamed Normal is the
        // permitted non-hardened case.
        #[cfg_attr(
            samlinter,
            expect(
                matches_macro,
                reason = "ChildNumber is closed with exactly two variants; the unnamed Normal is the permitted case"
            )
        )]
        let hardened = path
            .as_ref()
            .iter()
            .any(|component| matches!(component, ChildNumber::Hardened { index: _ }));
        if hardened {
            return Err(XkeyRefusal::HardenedFromPublic {
                path: path_str.to_string(),
            });
        }
    }
    // The linter's matches_macro tripwire: the last component's Option
    // is closed (None, Normal, Hardened) and every named arm is the
    // account-node case; the only unnamed arm, Some(Normal), is the
    // false case.
    #[cfg_attr(
        samlinter,
        expect(
            matches_macro,
            reason = "the last component's Option is closed; the unnamed Some(Normal) is the leaf-chain false case"
        )
    )]
    let path_ends_hardened = matches!(
        path.as_ref().last(),
        None | Some(ChildNumber::Hardened { index: _ })
    );
    let (child_xpriv, child_xpub) = match info.key {
        XKey::Private(_) => {
            // The engine's BIP 32 seam (anvil-sign), the same one the
            // CLI's `key derive` drives; it re-parses the string, which
            // inspect just validated, and checks the depth limit.
            let child = anvil_sign::derive_xprv(xkey, &path).map_err(map_sign_error)?;
            let secp = Secp256k1::signing_only();
            let xpub = Xpub::from_priv(&secp, &child);
            (Some(child), xpub)
        }
        XKey::Public(pk) => {
            // Reconstruct the parent from the inspected fields; the
            // version class the profile validated decides the child's
            // serialization (main stays main, test stays test).
            let parent = Xpub {
                network: bitcoin::NetworkKind::from(bitcoin::Network::from(profile)),
                depth: info.depth,
                parent_fingerprint: info.parent_fingerprint,
                child_number: info.child_number,
                public_key: pk,
                chain_code: info.chain_code,
            };
            let child = parent
                .derive_pub(&Secp256k1::verification_only(), &path)
                .map_err(|error| match error {
                    bitcoin::bip32::Error::MaximumDepthExceeded => XkeyRefusal::DepthBeyondLimit {
                        detail: error.to_string(),
                    },
                    // Hardened steps were refused above; what remains
                    // is the curve rejecting derived material.
                    _ => XkeyRefusal::DerivationFailed {
                        detail: error.to_string(),
                    },
                })?;
            (None, child)
        }
    };
    let child_pubkey = bitcoin::PublicKey::from(child_xpub.public_key);
    let mut leaves = Vec::new();
    if !path_ends_hardened {
        for index in start_index..=start_index + (count - 1) {
            // count <= 20 and the window check bound the range below
            // 2^31, so from_normal_idx cannot refuse here.
            let child_number = ChildNumber::from_normal_idx(index)
                .expect("the window was validated below the non-hardened space");
            let leaf = child_xpub
                .derive_pub(&Secp256k1::verification_only(), &[child_number])
                .map_err(|error| XkeyRefusal::DerivationFailed {
                    detail: error.to_string(),
                })?;
            let leaf_pubkey = bitcoin::PublicKey::from(leaf.public_key);
            leaves.push(XkeyLeaf {
                index,
                pubkey_hex: leaf_pubkey.to_string(),
                address: leaf_address(&leaf_pubkey, kind, profile),
            });
        }
    }
    Ok(XkeyDerive {
        path: path_str.to_string(),
        child_depth: u64::from(child_xpub.depth),
        child_fingerprint_hex: child_xpub.fingerprint().to_string(),
        child_parent_fingerprint_hex: child_xpub.parent_fingerprint.to_string(),
        child_xpub: child_xpub.to_string(),
        child_pubkey_hex: child_pubkey.to_string(),
        child_xprv: child_xpriv.map(|child| child.to_string()),
        watch_only,
        path_ends_hardened,
        leaves,
    })
}

/// The leaf's address in the requested kind. A BIP 32 leaf public key
/// is always compressed (the serialization's key payload is 33 bytes),
/// so every address form exists; the segwit doors' refusal class
/// cannot fire.
fn leaf_address(
    pubkey: &bitcoin::PublicKey,
    kind: XkeyAddressKind,
    profile: ChainProfile,
) -> String {
    match kind {
        XkeyAddressKind::P2pkh => pubkey_tools::p2pkh_address(pubkey, profile),
        XkeyAddressKind::P2shP2wpkh => pubkey_tools::p2sh_p2wpkh_address(pubkey, profile)
            .expect("a BIP 32 leaf public key is compressed, so the nested segwit form exists"),
        XkeyAddressKind::P2wpkh => pubkey_tools::p2wpkh_address(pubkey, profile)
            .expect("a BIP 32 leaf public key is compressed, so the native segwit form exists"),
        XkeyAddressKind::P2tr => pubkey_tools::p2tr_address(pubkey, profile),
    }
    .to_string()
}

/// Parses the child path: valid BIP 32 syntax naming at least one
/// component. An empty path derives nothing (the parse verdict already
/// shows the key itself), so it is refused; an `m/` prefix is the
/// engine's own tolerated spelling of the same relative path.
fn parse_child_path(path_str: &str) -> Result<DerivationPath, XkeyRefusal> {
    let path = path_str
        .parse::<DerivationPath>()
        .map_err(|error| XkeyRefusal::PathShape {
            path: path_str.to_string(),
            detail: format!("not a valid BIP 32 path: {error}"),
        })?;
    if path.as_ref().is_empty() {
        return Err(XkeyRefusal::PathShape {
            path: path_str.to_string(),
            detail: "the path names no component: enter the child steps relative to the key"
                .to_string(),
        });
    }
    Ok(path)
}

/// Maps the engine derivation's refusals. The key parsed above, so
/// what remains is the depth limit and the curve's near-impossible
/// step refusal; a re-parse failure here would contradict the inspect
/// that just accepted the same string.
fn map_sign_error(error: anvil_sign::SignError) -> XkeyRefusal {
    let detail = error.to_string();
    match error {
        anvil_sign::SignError::DepthBeyondLimit {
            depth: _,
            requested: _,
        } => XkeyRefusal::DepthBeyondLimit { detail },
        _ => XkeyRefusal::DerivationFailed { detail },
    }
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

/// The xkey view as an inspection report. The scope is honest about
/// what the key carries and what it cannot name: its own fingerprint,
/// the master's only at depth 0, and the provenance sentence in place
/// of a path. A public key is labeled watch-only.
pub fn key_xkey_report(view: &XkeyView) -> InspectionReport {
    let key_row = match &view.key {
        XkeyKind::Public { pubkey_hex } => Row::hex("Key hex (public)", pubkey_hex.clone()),
        // The key hex is MASKED for the private kind: the bytes are
        // withheld, only the presence is named.
        XkeyKind::Private => Row::text(
            "Key hex",
            "masked (private key: the bytes are withheld; use derivation to expand it)",
        ),
    };
    let mut rows = vec![
        Row::text("Chain profile", view.profile.clone()),
        Row::number("Depth", view.depth),
        Row::hex("Key fingerprint", view.fingerprint_hex.clone()),
    ];
    match &view.master_fingerprint_hex {
        Some(master) => rows.push(Row::hex("Master key fingerprint", master.clone())),
        None => rows.push(Row::text(
            "Master key fingerprint",
            "not recoverable: this key is not the master, and the path to it is not encoded",
        )),
    }
    rows.push(Row::hex(
        "Parent fingerprint",
        view.parent_fingerprint_hex.clone(),
    ));
    rows.push(Row::text("Child number", view.child_number.clone()));
    rows.push(Row::hex("Chain code", view.chain_code_hex.clone()));
    rows.push(key_row);
    let (conclusion, next_action) = match &view.key {
        XkeyKind::Private => (
            "The extended PRIVATE key parsed; its scope is shown and its key bytes stay masked.".into(),
            "Enter a child path to derive children from it: any BIP 32 path (hardened and non-hardened components both derive).".into(),
        ),
        XkeyKind::Public { pubkey_hex: _ } => (
            "The extended PUBLIC key parsed; watch-only: this page cannot spend from an xpub.".into(),
            "Enter a NON-HARDENED child path (no apostrophes) to derive children; a hardened component is refused by the security boundary, not by this tool.".into(),
        ),
    };
    InspectionReport {
        heading: "Extended key".into(),
        badge: Badge::new(BadgeKind::Decoded, "Opened locally"),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason:
                "The base58 check passed and the version bytes match the selected chain's class."
                    .into(),
            evidence: vec![view.provenance.to_string()],
            next_action,
        },
    }
}

/// The relative-child derivation as an inspection report. The child
/// xprv is SECRET: it renders masked in the page's key block and is
/// named here only by its presence; the report carries public
/// material and the first page's address rows.
pub fn xkey_derive_report(derive: &XkeyDerive) -> InspectionReport {
    let mut rows = vec![
        Row::text("Child path (relative)", derive.path.clone()),
        Row::number("Child depth", derive.child_depth),
        Row::hex("Child fingerprint", derive.child_fingerprint_hex.clone()),
        Row::hex(
            "Parent fingerprint",
            derive.child_parent_fingerprint_hex.clone(),
        ),
        Row::text(
            "Child extended public key (xpub)",
            derive.child_xpub.clone(),
        ),
        Row::hex("Child public key", derive.child_pubkey_hex.clone()),
    ];
    let (conclusion, reason, next_action) = if derive.path_ends_hardened {
        (
            format!(
                "Derived the child keys at the account node named by {}; the path ends hardened, so it names no addresses.",
                derive.path
            ),
            "BIP 32 derivation over the engine's seam; the keys sit at the exact node asked."
                .to_string(),
            "Pick a leaf chain (a path whose last component is not hardened) to list addresses."
                .to_string(),
        )
    } else {
        let first = derive.leaves.first();
        if let Some(first) = first {
            rows.push(Row::address("First address", &first.address));
        }
        (
            format!(
                "Derived the child keys along {} under the supplied extended key{}.",
                derive.path,
                if derive.watch_only {
                    "; watch-only: this page cannot spend from an xpub"
                } else {
                    ""
                }
            ),
            "BIP 32 derivation over the engine's seam; the address is the first non-hardened leaf's, in the requested kind.".to_string(),
            "Show more addresses to list more, or verify the first address.".to_string(),
        )
    };
    let mut evidence = vec![format!(
        "The child extended private key renders masked above{}.",
        if derive.child_xprv.is_some() {
            ""
        } else {
            " only as absent: a public key has none to derive"
        }
    )];
    if let Some(first) = derive.leaves.first() {
        evidence.push(format!(
            "Address 1 is protocol index {} along the chain (protocol indexes count from zero). Its public key: {}",
            first.index, first.pubkey_hex
        ));
    }
    InspectionReport {
        heading: "Derived child key".into(),
        badge: Badge::new(BadgeKind::Decoded, "Derived"),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence,
            next_action,
        },
    }
}

// --- account-level version serialization (BIP 49/84 y/z + the multisig registry) ---

/// One account-level version serialization: the SAME extended key
/// under the chosen per-purpose version (BIP 49's y-, BIP 84's z-,
/// and SLIP-0132's multisig registry). A private version's `key` is
/// SECRET (module doc): it carries the source xprv's bytes under the
/// new prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountKeySerialization {
    /// The path as submitted (the path-version check's input).
    pub path: String,
    /// The chosen version's registered name (the exact prefix).
    pub version: String,
    /// The re-serialized extended key. SECRET for a private version.
    pub key: String,
}

/// Re-serializes an extended key under the chosen account version,
/// checking the path's purpose against the version's scheme (a
/// path-vs-version mismatch refuses by name) and the key's network
/// and kind against the version's registry rows.
pub fn account_key_serialize_typed(
    key: &str,
    version: &str,
    path: &str,
) -> Result<AccountKeySerialization, AccountVersionError> {
    let version: AccountVersion =
        version
            .parse()
            .map_err(|_| AccountVersionError::VersionName {
                provided: version.to_string(),
            })?;
    // The submitted path names its root (the seed module's shape
    // rule); the engine's parser accepts relative paths, which would
    // misread the purpose component.
    if !path.starts_with(['m', 'M']) {
        return Err(AccountVersionError::PathShape {
            path: path.to_string(),
            detail: "the path must name its master root: start with 'm'".to_string(),
        });
    }
    let parsed =
        path.parse::<DerivationPath>()
            .map_err(|error| AccountVersionError::PathShape {
                path: path.to_string(),
                detail: format!("not a valid BIP 32 derivation path: {error}"),
            })?;
    bip32::account_versions::check_path_version(&parsed, version)?;
    let serialized = bip32::account_versions::reencode(key, version)?;
    Ok(AccountKeySerialization {
        path: path.to_string(),
        version: version.to_string(),
        key: serialized,
    })
}

impl From<AccountVersionError> for WasmError {
    fn from(error: AccountVersionError) -> Self {
        // Every variant's Display already names its layer and both
        // sides (D-2-6); the boundary error is that sentence, verbatim.
        WasmError::msg(error.to_string())
    }
}
