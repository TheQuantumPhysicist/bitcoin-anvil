//! Account-level extended-key version prefixes: serializing THE SAME
//! extended key under a per-purpose version (BIP 49's y-, BIP 84's
//! z-, and the SLIP-0132 multisig registry).
//!
//! - The versions are the registered base58 version bytes: BIP 49's
//!   yprv/ypub (single-sig P2WPKH-in-P2SH accounts, mainnet 0x049d7878
//!   / 0x049d7cb2, testnet-family uprv/upub 0x044a4e28 / 0x044a5262)
//!   and BIP 84's zprv/zpub (single-sig P2WPKH accounts, mainnet
//!   0x04b2430c / 0x04b24746, testnet-family vprv/vpub 0x045f18bc /
//!   0x045f1cf6). The CAPITAL Yprv/Ypub/Zprv/Zpub family (and the
//!   testnet Uprv/Upub/Vprv/Vpub) are SLIP-0132's registered
//!   MULTISIG serializations: the versions a BIP 48 hierarchy
//!   (m/48'/coin'/account'/script') serializes its account keys
//!   under.
//! - The encode path refuses, by name: an unknown source version, a
//!   network disagreement (a mainnet version for a testnet-family
//!   key or the reverse), a kind disagreement (a private version for
//!   an xpub or a public version for an xprv), and a path-vs-version
//!   mismatch (the purpose the path names must agree with the
//!   version's registered scheme).
//! - Depth, parent fingerprint, child number, and chain code are
//!   carried over byte for byte: only the version prefix changes.

use super::{XKey, decode_payload, key_from_payload};
use bitcoin::base58;
use bitcoin::bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint};
use bitcoin::hex::DisplayHex as _;
use strum::{EnumIter, EnumString, IntoEnumIterator, IntoStaticStr};

/// The BIP 32 mainnet private version (xprv), the source version's
/// network check.
const XPRV_VERSION: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];
/// The BIP 32 mainnet public version (xpub).
const XPUB_VERSION: [u8; 4] = [0x04, 0x88, 0xb2, 0x1e];
/// The BIP 32 test set's shared private version (tprv: testnet3/4,
/// signet, regtest).
const TPRV_VERSION: [u8; 4] = [0x04, 0x35, 0x83, 0x94];
/// The BIP 32 test set's shared public version (tpub).
const TPUB_VERSION: [u8; 4] = [0x04, 0x35, 0x87, 0xcf];

/// The network a version prefix serializes for. The testnet family
/// covers testnet3/4, signet, and regtest (they share every version
/// byte; anvil-chain's versions module documents the table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionNetwork {
    /// Bitcoin mainnet.
    Mainnet,
    /// The shared test-version set.
    TestnetFamily,
}

impl VersionNetwork {
    /// The display word for an error sentence.
    const fn word(self) -> &'static str {
        match self {
            VersionNetwork::Mainnet => "mainnet",
            VersionNetwork::TestnetFamily => "testnet-family",
        }
    }
}

/// The registered account-level versions. The strum names are the
/// exact base58 prefixes the strings carry (lowercase y/z/u/v for the
/// single-sig BIP 49/84 accounts, the capitalized registry spellings
/// for the multisig family), so a door's version argument parses with
/// `EnumString` and renders identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, EnumIter, EnumString, IntoStaticStr)]
pub enum AccountVersion {
    /// BIP 49 mainnet private (P2WPKH-in-P2SH account).
    #[strum(serialize = "yprv")]
    Yprv,
    /// BIP 49 mainnet public.
    #[strum(serialize = "ypub")]
    Ypub,
    /// BIP 84 mainnet private (P2WPKH account).
    #[strum(serialize = "zprv")]
    Zprv,
    /// BIP 84 mainnet public.
    #[strum(serialize = "zpub")]
    Zpub,
    /// BIP 49's testnet-family private (testnet3/4, signet, regtest).
    #[strum(serialize = "uprv")]
    Uprv,
    /// BIP 49's testnet-family public.
    #[strum(serialize = "upub")]
    Upub,
    /// BIP 84's testnet-family private.
    #[strum(serialize = "vprv")]
    Vprv,
    /// BIP 84's testnet-family public.
    #[strum(serialize = "vpub")]
    Vpub,
    /// SLIP-0132 multisig P2WSH-in-P2SH, mainnet private (the BIP 48
    /// script level 0' serialization).
    #[strum(serialize = "Yprv")]
    MultisigYprv,
    /// SLIP-0132 multisig P2WSH-in-P2SH, mainnet public.
    #[strum(serialize = "Ypub")]
    MultisigYpub,
    /// SLIP-0132 multisig P2WSH, mainnet private (the BIP 48 script
    /// levels 1' and 2' serialization).
    #[strum(serialize = "Zprv")]
    MultisigZprv,
    /// SLIP-0132 multisig P2WSH, mainnet public.
    #[strum(serialize = "Zpub")]
    MultisigZpub,
    /// SLIP-0132 multisig P2WSH-in-P2SH, testnet-family private.
    #[strum(serialize = "Uprv")]
    MultisigUprv,
    /// SLIP-0132 multisig P2WSH-in-P2SH, testnet-family public.
    #[strum(serialize = "Upub")]
    MultisigUpub,
    /// SLIP-0132 multisig P2WSH, testnet-family private.
    #[strum(serialize = "Vprv")]
    MultisigVprv,
    /// SLIP-0132 multisig P2WSH, testnet-family public.
    #[strum(serialize = "Vpub")]
    MultisigVpub,
}

impl AccountVersion {
    /// The version's registered four bytes (SLIP-0132's registry and
    /// BIP 84's "Extended Key Version" section).
    pub const fn bytes(self) -> [u8; 4] {
        match self {
            AccountVersion::Yprv => [0x04, 0x9d, 0x78, 0x78],
            AccountVersion::Ypub => [0x04, 0x9d, 0x7c, 0xb2],
            AccountVersion::Zprv => [0x04, 0xb2, 0x43, 0x0c],
            AccountVersion::Zpub => [0x04, 0xb2, 0x47, 0x46],
            AccountVersion::Uprv => [0x04, 0x4a, 0x4e, 0x28],
            AccountVersion::Upub => [0x04, 0x4a, 0x52, 0x62],
            AccountVersion::Vprv => [0x04, 0x5f, 0x18, 0xbc],
            AccountVersion::Vpub => [0x04, 0x5f, 0x1c, 0xf6],
            AccountVersion::MultisigYprv => [0x02, 0x95, 0xb0, 0x05],
            AccountVersion::MultisigYpub => [0x02, 0x95, 0xb4, 0x3f],
            AccountVersion::MultisigZprv => [0x02, 0xaa, 0x7a, 0x99],
            AccountVersion::MultisigZpub => [0x02, 0xaa, 0x7e, 0xd3],
            AccountVersion::MultisigUprv => [0x02, 0x42, 0x85, 0xb5],
            AccountVersion::MultisigUpub => [0x02, 0x42, 0x89, 0xef],
            AccountVersion::MultisigVprv => [0x02, 0x57, 0x50, 0x48],
            AccountVersion::MultisigVpub => [0x02, 0x57, 0x54, 0x83],
        }
    }

    /// The network the version serializes for.
    pub const fn network(self) -> VersionNetwork {
        match self {
            AccountVersion::Yprv
            | AccountVersion::Ypub
            | AccountVersion::Zprv
            | AccountVersion::Zpub
            | AccountVersion::MultisigYprv
            | AccountVersion::MultisigYpub
            | AccountVersion::MultisigZprv
            | AccountVersion::MultisigZpub => VersionNetwork::Mainnet,
            AccountVersion::Uprv
            | AccountVersion::Upub
            | AccountVersion::Vprv
            | AccountVersion::Vpub
            | AccountVersion::MultisigUprv
            | AccountVersion::MultisigUpub
            | AccountVersion::MultisigVprv
            | AccountVersion::MultisigVpub => VersionNetwork::TestnetFamily,
        }
    }

    /// Whether the version serializes a private key (a `prv`
    /// spelling). A semantic property the encode path matches on,
    /// not a single-variant shortcut.
    pub const fn private(self) -> bool {
        match self {
            AccountVersion::Yprv
            | AccountVersion::Zprv
            | AccountVersion::Uprv
            | AccountVersion::Vprv
            | AccountVersion::MultisigYprv
            | AccountVersion::MultisigZprv
            | AccountVersion::MultisigUprv
            | AccountVersion::MultisigVprv => true,
            AccountVersion::Ypub
            | AccountVersion::Zpub
            | AccountVersion::Upub
            | AccountVersion::Vpub
            | AccountVersion::MultisigYpub
            | AccountVersion::MultisigZpub
            | AccountVersion::MultisigUpub
            | AccountVersion::MultisigVpub => false,
        }
    }

    /// The kind the version serializes, as the error sentences name it.
    const fn kind_word(self) -> &'static str {
        match self.private() {
            true => "private",
            false => "public",
        }
    }

    /// The version whose bytes these are, or `None` when the bytes
    /// are not a registered account version (a standard xprv/xpub/
    /// tprv/tpub, or an unregistered constant).
    pub fn from_bytes(bytes: [u8; 4]) -> Option<AccountVersion> {
        Self::iter().find(|version| version.bytes() == bytes)
    }

    /// The account versions a BIP 48 script level's account keys
    /// serialize under (private and public, mainnet and testnet
    /// family), per SLIP-0132's multisig registry.
    pub fn bip48_script_versions(
        script: crate::bip48::Bip48ScriptVersion,
    ) -> &'static [AccountVersion] {
        match script {
            crate::bip48::Bip48ScriptVersion::P2shP2wsh => [
                AccountVersion::MultisigYprv,
                AccountVersion::MultisigYpub,
                AccountVersion::MultisigUprv,
                AccountVersion::MultisigUpub,
            ]
            .as_slice(),
            crate::bip48::Bip48ScriptVersion::P2wsh
            | crate::bip48::Bip48ScriptVersion::P2wshAlt => [
                AccountVersion::MultisigZprv,
                AccountVersion::MultisigZpub,
                AccountVersion::MultisigVprv,
                AccountVersion::MultisigVpub,
            ]
            .as_slice(),
        }
    }
}

/// The network family a source key's version bytes name, when the
/// bytes are a registered Bitcoin extended-key version (the four BIP
/// 32 standards plus the account-level registry).
fn source_network(version: [u8; 4]) -> Option<VersionNetwork> {
    match version {
        XPRV_VERSION | XPUB_VERSION => Some(VersionNetwork::Mainnet),
        TPRV_VERSION | TPUB_VERSION => Some(VersionNetwork::TestnetFamily),
        other => AccountVersion::from_bytes(other).map(|account| account.network()),
    }
}

/// The display word for a source version's network in an error
/// sentence; "unregistered" cannot reach a sentence (the unknown
/// source version refuses first) but keeps the word total.
fn source_network_word(source_version: [u8; 4]) -> &'static str {
    match source_network(source_version) {
        Some(network) => network.word(),
        None => "unregistered",
    }
}

impl std::fmt::Display for AccountVersion {
    /// The version's registered prefix spelling (the strum name).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named: &'static str = self.into();
        f.write_str(named)
    }
}

/// The version-agnostic parts of an extended key: everything the BIP
/// 32 serialization carries except the version itself, plus the
/// source version's bytes (the network check's input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedParts {
    /// The version bytes the source string carried.
    pub source_version: [u8; 4],
    /// How many derivations from the master (0 for the master).
    pub depth: u8,
    /// Fingerprint of the parent key (0 for the master).
    pub parent_fingerprint: Fingerprint,
    /// Child number, hardened flag carried by the value's high bit.
    pub child_number: ChildNumber,
    /// The 32-byte chain code.
    pub chain_code: ChainCode,
    /// The key payload: an xprv form carries a private key, an xpub
    /// form a public key. `Debug` on the private arm prints a hash,
    /// not the value.
    pub key: XKey,
}

/// The account-version module's refusals, each naming both sides.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountVersionError {
    /// The source key is not a valid base58check extended key, or its
    /// key payload is not valid key material.
    #[error("the extended key was refused: {source}")]
    Key {
        /// The shared extended-key parse failure.
        source: super::ExtendedKeyError,
    },
    /// The source key's version is not a registered Bitcoin extended
    /// key version, so its network cannot be checked.
    #[error(
        "the source key's version 0x{} is not a registered Bitcoin extended-key version",
        version.as_hex()
    )]
    UnknownSourceVersion {
        /// The rejected four version bytes.
        version: [u8; 4],
    },
    /// The chosen version's network disagrees with the source key's.
    #[error(
        "version {version} serializes {} keys, but the source key's version 0x{} is a {} key",
        version.network().word(),
        source_version.as_hex(),
        source_network_word(*source_version)
    )]
    NetworkMismatch {
        /// The chosen version.
        version: AccountVersion,
        /// The source key's four version bytes.
        source_version: [u8; 4],
    },
    /// The chosen version's kind disagrees with the source key's: a
    /// private version cannot serialize a public key and the reverse.
    #[error(
        "version {version} serializes a {} key, but the source key's version 0x{} carries a {} key",
        version.kind_word(),
        source_version.as_hex(),
        source_key_kind_word(*source_version)
    )]
    KindMismatch {
        /// The chosen version.
        version: AccountVersion,
        /// The source key's four version bytes.
        source_version: [u8; 4],
    },
    /// The version name is not a registered account version's exact
    /// spelling (the registry's prefix, case included).
    #[error(
        "unknown account version {provided:?}: the registered spellings are yprv, ypub, zprv, zpub, uprv, upub, vprv, vpub and the multisig Yprv, Ypub, Zprv, Zpub, Uprv, Upub, Vprv, Vpub"
    )]
    VersionName {
        /// The rejected version argument.
        provided: String,
    },
    /// The path is not a usable absolute BIP 32 path.
    #[error("derivation path {path:?} is not a valid absolute BIP 32 path: {detail}")]
    PathShape {
        /// The rejected path.
        path: String,
        /// What the shape must be.
        detail: String,
    },
    /// The path's purpose and the chosen version name different
    /// schemes (a path-vs-version mismatch).
    #[error("derivation path {path} cannot serialize under version {version}: {detail}")]
    PathVersionMismatch {
        /// The rejected path (rendered BIP 32 form).
        path: String,
        /// The chosen version.
        version: AccountVersion,
        /// Why the two disagree.
        detail: String,
    },
}

/// The display word for a source key's kind in an error sentence.
/// The kind reads from the version bytes' `prv`/`pub` shape, which is
/// exactly the fact the mismatch names.
fn source_key_kind_word(source_version: [u8; 4]) -> &'static str {
    match source_version[3] & 0x01 {
        // Every private version's last byte is odd (ade4, 8394, 7878,
        // 430c, b005, 7a99, 4e28, 18bc, 85b5, 5048); every public
        // version's is even.
        1 => "private",
        _ => "public",
    }
}

/// Decodes a serialized extended key into its version-agnostic parts,
/// validating only the encoding and the key material (never the
/// version bytes; `source_version` carries them for the checks).
pub fn decode(s: &str) -> Result<ExtendedParts, AccountVersionError> {
    let payload = decode_payload(s).map_err(|source| AccountVersionError::Key { source })?;
    // The payload's own first byte decides the kind read: a 0x00
    // first byte is the BIP 32 private pad, anything else must be a
    // public-point serialization.
    let key = key_from_payload(&payload.key_payload, payload.key_payload[0] == 0x00)
        .map_err(|source| AccountVersionError::Key { source })?;
    Ok(ExtendedParts {
        source_version: payload.version,
        depth: payload.depth,
        parent_fingerprint: payload.parent_fingerprint,
        child_number: payload.child_number,
        chain_code: payload.chain_code,
        key,
    })
}

/// Re-serializes an extended-key string under the chosen account
/// version: the SAME key (depth, fingerprints, child number, chain
/// code, key bytes), only the version prefix changed.
pub fn reencode(s: &str, version: AccountVersion) -> Result<String, AccountVersionError> {
    let parts = decode(s)?;
    encode(&parts, version)
}

/// Serializes already-parsed parts under the chosen account version.
/// The network and kind agreement checks run here, once.
pub fn encode(
    parts: &ExtendedParts,
    version: AccountVersion,
) -> Result<String, AccountVersionError> {
    let network =
        source_network(parts.source_version).ok_or(AccountVersionError::UnknownSourceVersion {
            version: parts.source_version,
        })?;
    if network != version.network() {
        return Err(AccountVersionError::NetworkMismatch {
            version,
            source_version: parts.source_version,
        });
    }
    let private = match parts.key {
        XKey::Private(_) => true,
        XKey::Public(_) => false,
    };
    if private != version.private() {
        return Err(AccountVersionError::KindMismatch {
            version,
            source_version: parts.source_version,
        });
    }
    let mut payload = Vec::with_capacity(78);
    payload.extend_from_slice(&version.bytes());
    payload.push(parts.depth);
    payload.extend_from_slice(&parts.parent_fingerprint[..]);
    // ChildNumber's u32 already carries the hardened bit in its high
    // bit, which is exactly the BIP 32 wire form.
    payload.extend_from_slice(&u32::from(parts.child_number).to_be_bytes());
    payload.extend_from_slice(&parts.chain_code.to_bytes());
    match parts.key {
        XKey::Private(secret) => {
            payload.push(0x00);
            payload.extend_from_slice(&secret.secret_bytes());
        }
        XKey::Public(public) => payload.extend_from_slice(&public.serialize()),
    }
    Ok(base58::encode_check(&payload))
}

/// Checks a derivation path against the chosen version's registered
/// scheme: BIP 49's 49' paths carry the y-family, BIP 84's 84' paths
/// the z-family, and a BIP 48 path (m/48'/coin'/account'/script')
/// the multisig family its script level names. A mismatch refuses by
/// name; a standard BIP 44/86 path (xprv/xpub only) refuses y/z-style
/// versions altogether.
pub fn check_path_version(
    path: &DerivationPath,
    version: AccountVersion,
) -> Result<(), AccountVersionError> {
    // The error sentences name the path with its explicit master root
    // (the engine type renders the root only for the bare master).
    let bare = path.to_string();
    let rendered = if bare == "m" {
        bare
    } else {
        format!("m/{bare}")
    };
    let checked: Result<&[AccountVersion], AccountVersionError> = match path.as_ref().first() {
        Some(ChildNumber::Hardened { index: 49 }) => Ok(&[
            AccountVersion::Yprv,
            AccountVersion::Ypub,
            AccountVersion::Uprv,
            AccountVersion::Upub,
        ]),
        Some(ChildNumber::Hardened { index: 84 }) => Ok(&[
            AccountVersion::Zprv,
            AccountVersion::Zpub,
            AccountVersion::Vprv,
            AccountVersion::Vpub,
        ]),
        Some(ChildNumber::Hardened { index: 48 }) => match path.as_ref().get(3) {
            Some(ChildNumber::Hardened { index: 0 }) => Ok(AccountVersion::bip48_script_versions(
                crate::bip48::Bip48ScriptVersion::P2shP2wsh,
            )),
            Some(ChildNumber::Hardened { index: 1 }) => Ok(AccountVersion::bip48_script_versions(
                crate::bip48::Bip48ScriptVersion::P2wsh,
            )),
            Some(ChildNumber::Hardened { index: 2 }) => Ok(AccountVersion::bip48_script_versions(
                crate::bip48::Bip48ScriptVersion::P2wshAlt,
            )),
            _ => Err(AccountVersionError::PathVersionMismatch {
                path: rendered.clone(),
                version,
                detail: "a BIP 48 path must carry the script-version component as its fourth \
                         (hardened) component: m/48'/coin'/account'/script'"
                    .to_string(),
            }),
        },
        // The catch-all arm absorbs the open u32 index space of
        // ChildNumber (any purpose other than 48'/49'/84'); the
        // refusal names it.
        _ => Err(AccountVersionError::PathVersionMismatch {
            path: rendered.clone(),
            version,
            detail: "only BIP 49 (m/49'...), BIP 84 (m/84'...) and BIP 48 (m/48'... with the \
                     script-version component) paths carry an account-level version; a BIP 44 \
                     or BIP 86 path serializes as the standard xprv/xpub"
                .to_string(),
        }),
    };
    let allowed = checked?;
    if allowed.contains(&version) {
        Ok(())
    } else {
        Err(AccountVersionError::PathVersionMismatch {
            path: rendered,
            version,
            detail: format!(
                "this path's scheme serializes under {} only",
                allowed
                    .iter()
                    .map(|allowed_version| {
                        let named: &'static str = allowed_version.into();
                        named.to_string()
                    })
                    .collect::<Vec<String>>()
                    .join(", ")
            ),
        })
    }
}

#[cfg(test)]
mod tests;
