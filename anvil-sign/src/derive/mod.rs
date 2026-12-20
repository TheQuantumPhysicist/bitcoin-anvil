//! Plain BIP 32 extended-private-key derivation over the engine's `Xpriv`.
//!
//! - This is BIP 32 only: xprv to child xprv along a derivation path.
//!   BIP 39 mnemonic seeds and BIP 84 account conventions are different
//!   layers (the spec's key-surface sections put them elsewhere); this
//!   module carries no account logic.
//! - The parent key enters as an xprv string and converts to the engine's
//!   `Xpriv` immediately; nothing stores a string or byte copy.
//! - Depth is one byte in the BIP 32 serialization: a path that would push
//!   the child past depth 255 is refused before any derivation step.
//! - Network version bytes are not checked here (see the crate docs): the
//!   string layer validates networks, and sighashes are network-independent.

use bitcoin::bip32::{DerivationPath, Xpriv};
use bitcoin::secp256k1::Secp256k1;

/// The BIP 32 serialization's one-byte depth maximum.
const MAX_DEPTH: usize = 255;

/// Derives the child xprv at the end of `path` from an xprv string.
///
/// Hardened and non-hardened steps are both engine BIP 32 (`Xpriv::
/// derive_priv`); the returned `Xpriv` carries the leaf `SecretKey` and the
/// full path metadata (depth, fingerprint, child number).
pub fn derive_xprv(xprv: &str, path: &DerivationPath) -> Result<Xpriv, crate::SignError> {
    let parent = crate::keys::parse_xprv(xprv)?;
    let requested = path.as_ref().len();
    if usize::from(parent.depth) + requested > MAX_DEPTH {
        return Err(crate::SignError::DepthBeyondLimit {
            depth: parent.depth,
            requested,
        });
    }
    let secp = Secp256k1::signing_only();
    parent
        .derive_priv(&secp, path)
        .map_err(crate::SignError::from)
}

#[cfg(test)]
mod tests;
