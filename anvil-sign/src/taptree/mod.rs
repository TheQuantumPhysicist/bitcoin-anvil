//! Taptree construction over the engine's taproot builder (BIP 341).
//!
//! - Every hash (leaf hash, merkle combine, tweak) is the engine's:
//!   `TaprootBuilder`, `TaprootSpendInfo`, and `ControlBlock` carry the BIP
//!   341 constructions, and this module adds the typed domain surface for
//!   building a spend tree and reading back the output key, merkle root,
//!   and per-leaf control blocks. No hash is reimplemented here.
//! - Leaves carry explicit versions. Future (non-0xC0) versions build as
//!   tree commitments, but only 0xC0 has BIP 342 execution semantics, so
//!   script-path signing refuses them (see `taproot_script`).
//! - Identical (script, version) leaves are refused: control blocks are
//!   keyed by leaf hash, so two instances of one leaf could not be told
//!   apart in the spend map.

use bitcoin::ScriptBuf;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{
    ControlBlock, LeafVersion, TaprootBuilder, TaprootBuilderError, TaprootSpendInfo,
};
use thiserror::Error;

/// A taproot tree node: one script leaf, or a binary branch of subtrees.
///
/// The root of a one-leaf tree is the leaf itself; deeper trees nest
/// branches (BIP 341's taptree construction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taptree {
    /// A script leaf.
    Leaf {
        /// The leaf's tapscript.
        script: ScriptBuf,
        /// The leaf's version byte (0xC0 for tapscript).
        version: LeafVersion,
    },
    /// A branch pairing two subtrees.
    Branch(Box<Taptree>, Box<Taptree>),
}

/// Failures of taptree construction.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TaptreeError {
    /// The engine's builder rejected the shape: a depth past the
    /// control-block limit (128 levels, BIP 341) or a node it cannot
    /// combine.
    #[error("taptree shape rejected: {0}")]
    Builder(#[from] TaprootBuilderError),
    /// The same leaf script with the same version appears twice; control
    /// blocks are keyed by leaf hash and the instance would be ambiguous.
    #[error("the same leaf script and version appear twice in the taptree")]
    DuplicateLeaf,
    /// The builder did not finalize. Unreachable for a full binary tree
    /// (every branch is complete by construction); surfaced typed instead
    /// of expected.
    #[error("the taptree did not finalize")]
    NotFinalized,
}

/// A finalized taptree spend: the tweaked output key, merkle root, and
/// per-leaf control blocks, over the engine's `TaprootSpendInfo`.
#[derive(Debug, Clone)]
pub struct TaptreeSpend {
    spend: TaprootSpendInfo,
}

impl TaptreeSpend {
    /// Builds the spend for an internal key and an optional tree.
    ///
    /// - `None` is the key-path-only output (no scripts, no merkle root;
    ///   BIP 341's tweak over the bare internal key).
    /// - `Some(tree)` inserts leaves in depth-first order into the engine's
    ///   builder and finalizes it.
    pub fn build(
        internal_key: XOnlyPublicKey,
        tree: Option<&Taptree>,
    ) -> Result<Self, TaptreeError> {
        let secp = Secp256k1::verification_only();
        let spend = match tree {
            None => TaprootSpendInfo::new_key_spend(&secp, internal_key, None),
            Some(tree) => {
                let mut leaves: Vec<(ScriptBuf, LeafVersion)> = Vec::new();
                let builder = insert_leaf(TaprootBuilder::new(), tree, 0, &mut leaves)?;
                builder
                    .finalize(&secp, internal_key)
                    .map_err(|_| TaptreeError::NotFinalized)?
            }
        };
        Ok(Self { spend })
    }

    /// The tweaked output key the P2TR output pays to.
    pub fn output_key(&self) -> XOnlyPublicKey {
        self.spend.output_key().to_x_only_public_key()
    }

    /// The merkle root hex, `None` for a key-path-only output.
    pub fn merkle_root_hex(&self) -> Option<String> {
        self.spend
            .merkle_root()
            .map(|root| root.to_byte_array().as_hex().to_string())
    }

    /// The control block spending `script` at `version`, `None` when the
    /// leaf is not in the tree.
    pub fn control_block(&self, script: &ScriptBuf, version: LeafVersion) -> Option<ControlBlock> {
        self.spend.control_block(&(script.clone(), version))
    }
}

/// Inserts one subtree's leaves in depth-first order, tracking seen leaves.
fn insert_leaf(
    builder: TaprootBuilder,
    node: &Taptree,
    depth: u8,
    seen: &mut Vec<(ScriptBuf, LeafVersion)>,
) -> Result<TaprootBuilder, TaptreeError> {
    match node {
        Taptree::Leaf { script, version } => {
            let entry = (script.clone(), *version);
            if seen.contains(&entry) {
                return Err(TaptreeError::DuplicateLeaf);
            }
            seen.push(entry);
            let builder = builder.add_leaf_with_ver(depth, script.clone(), *version)?;
            Ok(builder)
        }
        Taptree::Branch(left, right) => {
            let builder = insert_leaf(builder, left, depth + 1, seen)?;
            insert_leaf(builder, right, depth + 1, seen)
        }
    }
}

#[cfg(test)]
mod tests;
