//! The BIP 48 multisig hierarchy's derivation preset:
//! `m/48'/coin'/account'/script'`, every component hardened.
//!
//! - The script level names the account's script kind: 0' is
//!   multisig P2SH-P2WSH (nested), 1' and 2' are multisig P2WSH (the
//!   SLIP-0132 registry lists both levels for the same script; 2'
//!   exists because early wallets disagreed on the account level, so
//!   the path components stay distinct).
//! - The account keys at the path serialize under the level's
//!   registered multisig versions (SLIP-0132: script 0' the capital
//!   Y family, script 1'/2' the capital Z family); the mapping lives
//!   with the versions (`account_versions::AccountVersion::
//!   bip48_script_versions`).
//! - Sparrow's BIP 48 path spellings are the compatibility target:
//!   `m/48'/0'/0'/0'`, `m/48'/0'/0'/1'`, `m/48'/0'/0'/2'` (the
//!   apostrophe suffix on every component, the coin type 1' for the
//!   testnet coins).
//! - The path is a derivation PRESET: it carries no address (the
//!   quorum/script assembly is the UI lane's job). Parse and render
//!   only.

/// The BIP 32 hardened index space's upper bound (the hardening bit).
const HARDENED_SPACE: u32 = 1 << 31;

/// One BIP 48 script level. The variants are the spec's three
/// registered component values; the manual matches (component,
/// label, parse) are the deliberate spec-table lookups, and a new
/// variant must force each of them to a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bip48ScriptVersion {
    /// Component 0': multisig P2SH-P2WSH (nested segwit).
    P2shP2wsh,
    /// Component 1': multisig P2WSH.
    P2wsh,
    /// Component 2': multisig P2WSH (the alternate account level).
    P2wshAlt,
}

impl Bip48ScriptVersion {
    /// The level's hardened path component (0, 1, or 2).
    pub const fn component(self) -> u32 {
        match self {
            Bip48ScriptVersion::P2shP2wsh => 0,
            Bip48ScriptVersion::P2wsh => 1,
            Bip48ScriptVersion::P2wshAlt => 2,
        }
    }

    /// The script kind the level names, as the specs spell it.
    pub const fn script_label(self) -> &'static str {
        match self {
            Bip48ScriptVersion::P2shP2wsh => "P2SH-P2WSH",
            Bip48ScriptVersion::P2wsh | Bip48ScriptVersion::P2wshAlt => "P2WSH",
        }
    }

    /// The level carrying a component value, or `None` outside 0..=2.
    pub const fn from_component(component: u32) -> Option<Self> {
        match component {
            0 => Some(Bip48ScriptVersion::P2shP2wsh),
            1 => Some(Bip48ScriptVersion::P2wsh),
            2 => Some(Bip48ScriptVersion::P2wshAlt),
            _ => None,
        }
    }
}

/// A parsed BIP 48 path's three free components (the purpose 48' is
/// fixed). All values are the hardened index space (below 2^31).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bip48Path {
    /// The BIP 44-style coin type (0' BTC, 1' the testnet coins).
    pub coin: u32,
    /// The account number.
    pub account: u32,
    /// The script-version level.
    pub script: Bip48ScriptVersion,
}

/// The BIP 48 path's refusals.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Bip48PathError {
    /// The string is not the four-hardened-component shape
    /// m/48'/coin'/account'/script'.
    #[error(
        "BIP 48 path {path:?} must be exactly m/48'/coin'/account'/script' (four hardened components): {detail}"
    )]
    Shape {
        /// The rejected path.
        path: String,
        /// What the shape must be.
        detail: String,
    },
    /// The script-version component is outside 0'..=2'.
    #[error(
        "BIP 48 path {path:?} has script version {provided}': it must be 0' (P2SH-P2WSH), 1' or 2' (P2WSH)"
    )]
    ScriptVersion {
        /// The rejected path.
        path: String,
        /// The rejected component value.
        provided: u32,
    },
    /// A component value sits outside BIP 32's hardened index space.
    #[error(
        "BIP 48 path {path:?} has a component outside the hardened index space (below 2^31): {detail}"
    )]
    ComponentRange {
        /// The rejected path.
        path: String,
        /// What the component must be.
        detail: String,
    },
}

/// Renders the path's string form: the apostrophe suffix on every
/// hardened component, exactly Sparrow's spelling.
#[must_use]
pub fn render(path: Bip48Path) -> String {
    format!(
        "m/48'/{}'/{}'/{}'",
        path.coin,
        path.account,
        path.script.component()
    )
}

/// Parses a BIP 48 path string into its components.
pub fn parse(path_str: &str) -> Result<Bip48Path, Bip48PathError> {
    let detail = |message: String| Bip48PathError::Shape {
        path: path_str.to_string(),
        detail: message,
    };
    let components: Vec<&str> = path_str.split('/').collect();
    if components.len() != 5 {
        return Err(detail(format!(
            "the path has {} components: exactly five (m plus the four hardened ones) are required",
            components.len()
        )));
    }
    if components[0] != "m" {
        return Err(detail(
            "the path must name its master root: start with 'm'".to_string(),
        ));
    }
    if components[1] != "48'" {
        return Err(detail(format!(
            "the purpose component must be 48', got {}",
            components[1]
        )));
    }
    let coin = parse_hardened_component(components[2], path_str)?;
    let account = parse_hardened_component(components[3], path_str)?;
    let script_component = parse_hardened_component(components[4], path_str)?;
    let script = Bip48ScriptVersion::from_component(script_component).ok_or(
        Bip48PathError::ScriptVersion {
            path: path_str.to_string(),
            provided: script_component,
        },
    )?;
    Ok(Bip48Path {
        coin,
        account,
        script,
    })
}

/// Parses one hardened component "NNN'" into its index.
fn parse_hardened_component(component: &str, path_str: &str) -> Result<u32, Bip48PathError> {
    let digits = component.strip_suffix('\'').ok_or(Bip48PathError::Shape {
        path: path_str.to_string(),
        detail: format!("the component {component:?} must be hardened (an apostrophe)"),
    })?;
    let value: u32 = digits.parse().map_err(|_| Bip48PathError::Shape {
        path: path_str.to_string(),
        detail: format!("the component {component:?} is not a number"),
    })?;
    if value >= HARDENED_SPACE {
        return Err(Bip48PathError::ComponentRange {
            path: path_str.to_string(),
            detail: format!("the component {value} is at or above 2^31"),
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests;
