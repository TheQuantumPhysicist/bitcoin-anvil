//! The seed workbench's preset protocol, in one home: the derivation
//! paths and version names the workbench's tabs display, as pure
//! functions over (profile, purpose, account, change). The UI renders
//! what these return and holds no path or version logic of its own;
//! the derivation doors stay the authority on what a path derives.

use anvil_chain::ChainProfile;
use anvil_keys::AccountVersion;

/// The coin type component (BIP 43's registered coin level) of every
/// standard path this module composes: 0 for mainnet and XBT (both
/// are mainnet bitcoin), 1 for the testnet family.
pub const fn coin_type_component(profile: ChainProfile) -> u32 {
    match profile {
        ChainProfile::Mainnet | ChainProfile::Xbt => 0,
        ChainProfile::Testnet3
        | ChainProfile::Testnet4
        | ChainProfile::Signet
        | ChainProfile::Regtest => 1,
    }
}

/// Whether the profile's extended-key version bytes are the mainnet
/// family: XBT is mainnet bitcoin (the same version bytes as
/// Mainnet); every other profile shares the test set.
pub const fn is_mainnet_version_family(profile: ChainProfile) -> bool {
    match profile {
        ChainProfile::Mainnet | ChainProfile::Xbt => true,
        ChainProfile::Testnet3
        | ChainProfile::Testnet4
        | ChainProfile::Signet
        | ChainProfile::Regtest => false,
    }
}

/// The standard single-sig preset's two paths (BIP 43's layout): the
/// leaf chain the derive runs at, and the account node one level up
/// (the default account encoding's subject).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardPresetPaths {
    /// The leaf chain path, e.g. `m/84'/0'/0'/0`.
    pub chain: String,
    /// The account node path, e.g. `m/84'/0'/0'`.
    pub account_node: String,
}

/// Composes the standard single-sig preset's paths from the purpose,
/// the profile's coin type, the account, and the change branch.
pub fn standard_preset_paths(
    purpose: u32,
    profile: ChainProfile,
    account: u32,
    change: u32,
) -> StandardPresetPaths {
    let coin = coin_type_component(profile);
    StandardPresetPaths {
        chain: format!("m/{purpose}'/{coin}'/{account}'/{change}"),
        account_node: format!("m/{purpose}'/{coin}'/{account}'"),
    }
}

/// The account version names (private, public) a standard purpose's
/// default account encoding serializes under, from the engine's
/// registered `AccountVersion` set (the names the serialization
/// door parses): BIP 49's y family and BIP 84's z family, mainnet
/// or testnet family per the profile. BIP 44 and BIP 86 register no
/// account encoding (the keys as derived ARE the standard
/// serialization), so the answer is `None` there.
pub fn standard_account_versions(
    purpose: u32,
    profile: ChainProfile,
) -> Option<(&'static str, &'static str)> {
    let (private, public) = match (purpose, is_mainnet_version_family(profile)) {
        (49, true) => (AccountVersion::Yprv, AccountVersion::Ypub),
        (49, false) => (AccountVersion::Uprv, AccountVersion::Upub),
        (84, true) => (AccountVersion::Zprv, AccountVersion::Zpub),
        (84, false) => (AccountVersion::Vprv, AccountVersion::Vpub),
        // Any other purpose (44 and 86 among the presets) registers
        // no account encoding; the callers skip the encoding rows.
        _ => return None,
    };
    Some((private.into(), public.into()))
}

/// The standard version names (private, public) the keys serialize
/// under when no account version is registered: xprv/xpub mainnet,
/// tprv/tpub the testnet family.
pub const fn standard_version_names(mainnet: bool) -> (&'static str, &'static str) {
    if mainnet {
        ("xprv", "xpub")
    } else {
        ("tprv", "tpub")
    }
}

/// The leaf key's full path: the chain path plus the address's
/// protocol index as the final non-hardened component (the leaf one
/// step below the chain key, whose public half owns the address).
pub fn leaf_handoff_path(chain_path: &str, index: u32) -> String {
    format!("{chain_path}/{index}")
}

#[cfg(test)]
mod tests;
