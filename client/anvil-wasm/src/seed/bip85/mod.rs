//! BIP-85: deterministic entropy from a BIP 32 master root key, per
//! the official spec (bip-0085 "Deterministic Entropy From BIP32
//! Keychains", version 2.1.1).
//!
//! - The spec's core: from the master root key, derive the fully
//!   hardened path m/83696968'/{app}'/{tail...}', then run the child
//!   private key k through HMAC-SHA512 keyed "bip-entropy-from-k":
//!   `HMAC-SHA512(key="bip-entropy-from-k", msg=k)`. The 64-byte
//!   digest is the application's entropy; each application truncates
//!   it (the trailing, least significant bytes dropped).
//! - The five applications this module implements, with the spec's
//!   exact lengths and path formats (the app numbers and limits are
//!   quoted from the spec's "Applications" section):
//!   - Mnemonic (app 39'): path
//!     m/83696968'/39'/{language}'/{words}'/{index}'; the digest's
//!     leading bits map to the phrase: 128 bits for 12 words, 160
//!     for 15, 192 for 18, 224 for 21, 256 for 24 (the spec's words
//!     table). The language component is 0' (English): the engine's
//!     `bip39` dependency compiles the English wordlist only.
//!   - HD-Seed WIF (app 2'): path m/83696968'/2'/{index}'; the
//!     digest's leading 256 bits (32 bytes) are the secret exponent
//!     of a compressed WIF, encoded per the input master's network
//!     (the spec: a testnet TPRV input emits testnet WIFs; the WIF
//!     app itself says nothing about the network, and the input key
//!     decides).
//!   - XPRV (app 32'): path m/83696968'/32'/{index}'; the digest's
//!     FIRST 32 bytes are the chain code and the SECOND 32 the
//!     private key (the spec's warning: this order REVERSES BIP 32's
//!     own); depth, child number, and parent fingerprint are zero.
//!     The version follows the input master's network (xprv/tprv).
//!   - Hex (app 128169'): path
//!     m/83696968'/128169'/{num_bytes}'/{index}', 16 <= num_bytes <=
//!     64; the digest truncated to num_bytes, hex-encoded.
//!   - Base64 password (app 707764'): path
//!     m/83696968'/707764'/{pwd_len}'/{index}', 20 <= pwd_len <= 86;
//!     base64-encode ALL 64 digest bytes (88 characters, the tail
//!     padding included), then slice the first pwd_len characters.
//!     The cap is 86 because the padding '=' cannot appear before
//!     position 87 of a 64-byte digest's base64; passwords carry no
//!     padding.
//! - The curve-order footnote binds the key-shaped apps (WIF, XPRV):
//!   a digest whose key half is zero or at/above the curve order is
//!   an INVALID key; the spec says hard fail and let the user iterate
//!   to the next index. The module refuses by name (never silently
//!   skips an index: the user chooses it).
//! - The master input must BE the master root key (depth 0): BIP-85
//!   paths are absolute over the master, and a child xprv pasted as
//!   the master would silently derive a different tree.
//! - SECRET FIELDS: every output here is secret material (the
//!   mnemonic, the WIF, the xprv, the hex, the password, and the
//!   entropies they come from). They return only as the typed doors'
//!   values, render behind D-1-6 password-style controls, and are
//!   never logged, persisted, or transmitted.

use crate::seed::SeedRefusal;
use anvil_sign::{derive_xprv, parse_xprv};
use bip39::Mnemonic;
use bitcoin::base64::Engine as _;
use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, Xpriv};
use bitcoin::hashes::hmac::{Hmac, HmacEngine};
use bitcoin::hashes::sha512;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::network::NetworkKind;
use bitcoin::secp256k1::SecretKey;
use serde::Serialize;

/// The derivation tree reserved for BIP-85, per the spec.
const PURPOSE: u32 = 83696968;

/// The mnemonic application's number, per the spec.
const APP_MNEMONIC: u32 = 39;

/// The WIF application's number, per the spec.
const APP_WIF: u32 = 2;

/// The xprv application's number, per the spec.
const APP_XPRV: u32 = 32;

/// The hex application's number, per the spec.
const APP_HEX: u32 = 128169;

/// The base64 password application's number, per the spec.
const APP_BASE64: u32 = 707764;

/// The HMAC key the spec runs the derived child key through.
const ENTROPY_FROM_K: &[u8] = b"bip-entropy-from-k";

/// The English language code, per the spec's language table (the
/// engine's `bip39` dependency compiles the English wordlist only).
const LANGUAGE_ENGLISH: u32 = 0;

/// One BIP-85 mnemonic: the path, the entropy the words map from, and
/// the words. `entropy_hex` and `words` are SECRET (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bip85Mnemonic {
    /// The fully hardened derivation path, e.g.
    /// `m/83696968'/39'/0'/12'/0'`.
    pub path: String,
    /// The entropy the words map from (the spec's DERIVED ENTROPY),
    /// hex. SECRET.
    pub entropy_hex: String,
    /// The BIP 39 words, in order. SECRET.
    pub words: Vec<String>,
}

/// One BIP-85 hex output: the path and the entropy hex. `hex` is
/// SECRET (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bip85Hex {
    /// The fully hardened derivation path, e.g.
    /// `m/83696968'/128169'/64'/0'`.
    pub path: String,
    /// The derived entropy, hex. SECRET.
    pub hex: String,
}

/// One BIP-85 WIF: the path and the compressed key. `wif` is SECRET
/// (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bip85Wif {
    /// The fully hardened derivation path, e.g.
    /// `m/83696968'/2'/0'`.
    pub path: String,
    /// The derived compressed WIF. SECRET.
    pub wif: String,
}

/// One BIP-85 xprv: the path and the master-form extended key. `xprv`
/// is SECRET (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bip85Xprv {
    /// The fully hardened derivation path, e.g.
    /// `m/83696968'/32'/0'`.
    pub path: String,
    /// The derived extended private key (an all-zero chain-code
    /// master form). SECRET.
    pub xprv: String,
}

/// One BIP-85 base64 password: the path and the password. `password`
/// is SECRET (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bip85Base64 {
    /// The fully hardened derivation path, e.g.
    /// `m/83696968'/707764'/21'/0'`.
    pub path: String,
    /// The derived password. SECRET.
    pub password: String,
}

/// The mnemonic application (39'): a BIP 39 phrase of 12/15/18/21/24
/// words from the digest's leading bits (the spec's words table:
/// 128/160/192/224/256 bits).
pub fn bip85_mnemonic_typed(
    master_xprv: &str,
    words: u32,
    index: u32,
) -> Result<Bip85Mnemonic, SeedRefusal> {
    let entropy_bytes = mnemonic_entropy_bytes(words)?;
    let digest = derived_entropy(master_xprv, APP_MNEMONIC, &[LANGUAGE_ENGLISH, words, index])?;
    // The spec's word counts map to exact BIP 39 entropy sizes, so
    // the conversion cannot fail for a table count. The linter's
    // name tripwire reads "from_entropy" as an RNG constructor; this
    // is the BIP-85 spec's entropy-to-words mapping of already-derived
    // bytes, so the exemption carries the approved design (the same
    // shape seed/mod.rs pins).
    #[cfg_attr(
        samlinter,
        expect(
            direct_rng,
            reason = "not randomness construction: the BIP-85 spec's entropy-to-words mapping over the derived digest"
        )
    )]
    let mnemonic = Mnemonic::from_entropy(&digest[..entropy_bytes]).expect(
        "the spec's word counts map to valid BIP 39 entropy sizes (16, 20, 24, 28, 32 bytes)",
    );
    Ok(Bip85Mnemonic {
        path: mnemonic_path(words, index),
        entropy_hex: bitcoin::hex::DisplayHex::as_hex(&digest[..entropy_bytes]).to_string(),
        words: mnemonic.words().map(str::to_owned).collect(),
    })
}

/// The entropy size a spec word count maps to, in bytes (the words
/// table: 12 -> 16 ... 24 -> 32).
fn mnemonic_entropy_bytes(words: u32) -> Result<usize, SeedRefusal> {
    match words {
        12 => Ok(16),
        15 => Ok(20),
        18 => Ok(24),
        21 => Ok(28),
        24 => Ok(32),
        provided => Err(SeedRefusal::Bip85WordCount { provided }),
    }
}

/// The mnemonic application's path (the spec's format:
/// m/83696968'/39'/{language}'/{words}'/{index}').
fn mnemonic_path(words: u32, index: u32) -> String {
    format!("m/{PURPOSE}'/{APP_MNEMONIC}'/{LANGUAGE_ENGLISH}'/{words}'/{index}'")
}

/// The hex application's path (m/83696968'/128169'/{num_bytes}'/{index}').
fn hex_path(num_bytes: u32, index: u32) -> String {
    format!("m/{PURPOSE}'/{APP_HEX}'/{num_bytes}'/{index}'")
}

/// The WIF application's path (m/83696968'/2'/{index}').
fn wif_path(index: u32) -> String {
    format!("m/{PURPOSE}'/{APP_WIF}'/{index}'")
}

/// The xprv application's path (m/83696968'/32'/{index}').
fn xprv_path(index: u32) -> String {
    format!("m/{PURPOSE}'/{APP_XPRV}'/{index}'")
}

/// The base64 password application's path
/// (m/83696968'/707764'/{pwd_len}'/{index}').
fn base64_path(pwd_len: u32, index: u32) -> String {
    format!("m/{PURPOSE}'/{APP_BASE64}'/{pwd_len}'/{index}'")
}

/// The BIP 85 application a preview line names, with its tail
/// parameters (the UI's application selector and its fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bip85App {
    /// The mnemonic application: the child phrase's word count.
    Mnemonic {
        /// The word count.
        words: u32,
    },
    /// The hex application: the entropy's byte length.
    Hex {
        /// The byte length.
        num_bytes: u32,
    },
    /// The HD-Seed WIF application.
    Wif,
    /// The xprv application.
    Xprv,
    /// The base64 password application: the character length.
    Base64 {
        /// The character length.
        pwd_len: u32,
    },
}

/// The active parameter that prevents a preview or derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidParameter {
    Application,
    Index,
    Words,
    Bytes,
    PasswordLength,
}

/// Parse only the selected application's controls.
pub fn resolve_parameters(
    app: &str,
    index: &str,
    words: &str,
    bytes: &str,
    length: &str,
) -> Result<(Bip85App, u32), InvalidParameter> {
    let index = index
        .parse::<u32>()
        .ok()
        .filter(|n| hardened(*n).is_ok())
        .ok_or(InvalidParameter::Index)?;
    let app = match app {
        "mnemonic" => Bip85App::Mnemonic {
            words: words
                .parse()
                .ok()
                .filter(|n| mnemonic_entropy_bytes(*n).is_ok())
                .ok_or(InvalidParameter::Words)?,
        },
        "hex" => Bip85App::Hex {
            num_bytes: bytes
                .parse()
                .ok()
                .filter(|n| (16..=64).contains(n))
                .ok_or(InvalidParameter::Bytes)?,
        },
        "wif" => Bip85App::Wif,
        "xprv" => Bip85App::Xprv,
        "base64" => Bip85App::Base64 {
            pwd_len: length
                .parse()
                .ok()
                .filter(|n| (20..=86).contains(n))
                .ok_or(InvalidParameter::PasswordLength)?,
        },
        // Unknown selector values cannot name a derivation.
        _ => return Err(InvalidParameter::Application),
    };
    Ok((app, index))
}

/// The fully hardened path the application's derivation runs at
/// (the live preview line's spelling): the same composition the
/// doors' own path outputs carry, so the preview cannot drift from
/// a derive. The parameters are the RAW field values, previewed as
/// typed: the doors validate them and refuse what is out of range.
pub fn bip85_preview_path(app: Bip85App, index: u32) -> String {
    match app {
        Bip85App::Mnemonic { words } => mnemonic_path(words, index),
        Bip85App::Hex { num_bytes } => hex_path(num_bytes, index),
        Bip85App::Wif => wif_path(index),
        Bip85App::Xprv => xprv_path(index),
        Bip85App::Base64 { pwd_len } => base64_path(pwd_len, index),
    }
}

/// The hex application (128169'): the digest truncated to num_bytes
/// (16..=64), hex-encoded.
pub fn bip85_hex_typed(
    master_xprv: &str,
    num_bytes: u32,
    index: u32,
) -> Result<Bip85Hex, SeedRefusal> {
    if !(16..=64).contains(&num_bytes) {
        return Err(SeedRefusal::Bip85HexLength {
            provided: num_bytes,
        });
    }
    let digest = derived_entropy(master_xprv, APP_HEX, &[num_bytes, index])?;
    Ok(Bip85Hex {
        path: hex_path(num_bytes, index),
        hex: bitcoin::hex::DisplayHex::as_hex(
            &digest[..usize::try_from(num_bytes).expect("num_bytes <= 64 fits usize")],
        )
        .to_string(),
    })
}

/// The HD-Seed WIF application (2'): the digest's leading 32 bytes as
/// the secret exponent of a compressed WIF, encoded per the input
/// master's network (mainnet K/L, the test set c).
pub fn bip85_wif_typed(master_xprv: &str, index: u32) -> Result<Bip85Wif, SeedRefusal> {
    let digest = derived_entropy(master_xprv, APP_WIF, &[index])?;
    let secret =
        SecretKey::from_slice(&digest[..32]).map_err(|error| SeedRefusal::Bip85InvalidKey {
            detail: error.to_string(),
        })?;
    let master = parse_master(master_xprv)?;
    Ok(Bip85Wif {
        path: wif_path(index),
        wif: anvil_keys::wif::encode(&secret, true, profile_of_network(master.network)),
    })
}

/// The XPRV application (32'): the digest's first 32 bytes are the
/// CHAIN CODE and the second 32 the private key (the spec's reversal
/// of BIP 32's own order); depth, child number, and parent
/// fingerprint zero. The version follows the input master's network
/// (xprv, or tprv for the test set).
pub fn bip85_xprv_typed(master_xprv: &str, index: u32) -> Result<Bip85Xprv, SeedRefusal> {
    let digest = derived_entropy(master_xprv, APP_XPRV, &[index])?;
    let secret =
        SecretKey::from_slice(&digest[32..64]).map_err(|error| SeedRefusal::Bip85InvalidKey {
            detail: error.to_string(),
        })?;
    let master = parse_master(master_xprv)?;
    let derived = Xpriv {
        network: master.network,
        depth: 0,
        parent_fingerprint: Fingerprint::from([0u8; 4]),
        child_number: ChildNumber::from(0u32),
        chain_code: ChainCode::from(
            <[u8; 32]>::try_from(&digest[..32])
                .expect("the digest's first half is exactly 32 bytes"),
        ),
        private_key: secret,
    };
    Ok(Bip85Xprv {
        path: xprv_path(index),
        xprv: derived.to_string(),
    })
}

/// The base64 password application (707764'): base64 of ALL 64 digest
/// bytes, sliced to pwd_len (20..=86; the padding '=' cannot appear
/// before position 87, so passwords carry no padding).
pub fn bip85_base64_typed(
    master_xprv: &str,
    pwd_len: u32,
    index: u32,
) -> Result<Bip85Base64, SeedRefusal> {
    if !(20..=86).contains(&pwd_len) {
        return Err(SeedRefusal::Bip85PasswordLength { provided: pwd_len });
    }
    let digest = derived_entropy(master_xprv, APP_BASE64, &[pwd_len, index])?;
    let encoded = bitcoin::base64::engine::general_purpose::STANDARD.encode(digest);
    Ok(Bip85Base64 {
        path: base64_path(pwd_len, index),
        // The encoding of a 64-byte digest is exactly 88 characters,
        // so the first pwd_len (<= 86) characters always exist.
        password: encoded
            .chars()
            .take(usize::try_from(pwd_len).expect("pwd_len <= 86 fits usize"))
            .collect(),
    })
}

/// The spec's core: the fully hardened path
/// m/83696968'/{app}'/{tail...}' from the master, the child key k,
/// and HMAC-SHA512 keyed "bip-entropy-from-k" over k. The 64-byte
/// digest is the application's entropy.
fn derived_entropy(master_xprv: &str, app: u32, tail: &[u32]) -> Result<[u8; 64], SeedRefusal> {
    let mut components = Vec::with_capacity(2 + tail.len());
    components.push(hardened(PURPOSE)?);
    components.push(hardened(app)?);
    for component in tail {
        components.push(hardened(*component)?);
    }
    let path = DerivationPath::from(components);
    // parse_master checked the depth (0), so the derivation's own
    // depth cap (255 total) cannot fire on the spec's five-component
    // paths.
    let child = derive_xprv(master_xprv, &path).map_err(|error| SeedRefusal::Bip85MasterKey {
        detail: error.to_string(),
    })?;
    let mut engine = HmacEngine::<sha512::Hash>::new(ENTROPY_FROM_K);
    engine.input(&child.private_key.secret_bytes());
    Ok(Hmac::<sha512::Hash>::from_engine(engine).to_byte_array())
}

/// A hardened path component, refused outside BIP 32's hardened index
/// space (below 2^31).
fn hardened(value: u32) -> Result<ChildNumber, SeedRefusal> {
    ChildNumber::from_hardened_idx(value).map_err(|_| SeedRefusal::Bip85Index { index: value })
}

/// Parses the BIP-85 master input: a valid extended private key at
/// depth 0 (a master root key).
fn parse_master(master_xprv: &str) -> Result<Xpriv, SeedRefusal> {
    let master = parse_xprv(master_xprv).map_err(|error| SeedRefusal::Bip85MasterKey {
        detail: error.to_string(),
    })?;
    if master.depth != 0 {
        return Err(SeedRefusal::Bip85MasterKey {
            detail: format!(
                "the key sits at depth {} from its own master; paste the master root key (depth 0)",
                master.depth
            ),
        });
    }
    Ok(master)
}

/// The chain profile carrying the input master's version bytes for
/// WIF and extended-key encoding. The test set (testnet3/4, signet,
/// regtest) shares every base58 version byte, so Testnet3 is the
/// family's representative (anvil-chain's versions module documents
/// the table).
fn profile_of_network(network: NetworkKind) -> anvil_chain::ChainProfile {
    match network.is_mainnet() {
        true => anvil_chain::ChainProfile::Mainnet,
        false => anvil_chain::ChainProfile::Testnet3,
    }
}

#[cfg(test)]
mod tests;
