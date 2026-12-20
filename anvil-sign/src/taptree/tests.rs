//! Tests for taptree construction: the published BIP 341 wallet vectors
//! (provenance in fixtures.rs), duplicate-leaf refusal, and randomized
//! determinism with engine-side control-block verification.

use super::{Taptree, TaptreeError, TaptreeSpend};
use crate::fixtures::{
    BIP341_V1_INTERNAL, BIP341_V1_SCRIPT_PUBKEY, BIP341_V1_TWEAK, BIP341_V1_TWEAKED_PUBKEY,
    BIP341_V2_CONTROL, BIP341_V2_INTERNAL, BIP341_V2_LEAF_HASH, BIP341_V2_SCRIPT,
    BIP341_V2_TWEAKED_PUBKEY, BIP341_V4_CONTROL_0, BIP341_V4_CONTROL_1, BIP341_V4_INTERNAL,
    BIP341_V4_LEAF_HASH_0, BIP341_V4_LEAF_HASH_1, BIP341_V4_MERKLE_ROOT, BIP341_V4_SCRIPT_0,
    BIP341_V4_SCRIPT_1, BIP341_V5_CONTROL_0, BIP341_V5_CONTROL_1, BIP341_V5_INTERNAL,
    BIP341_V5_LEAF_HASH_0, BIP341_V5_LEAF_HASH_1, BIP341_V5_MERKLE_ROOT, BIP341_V5_SCRIPT_0,
    BIP341_V5_SCRIPT_1, BIP341_V6_CONTROL_0, BIP341_V6_CONTROL_1, BIP341_V6_CONTROL_2,
    BIP341_V6_INTERNAL, BIP341_V6_LEAF_HASH_0, BIP341_V6_LEAF_HASH_1, BIP341_V6_LEAF_HASH_2,
    BIP341_V6_MERKLE_ROOT, BIP341_V6_SCRIPT_0, BIP341_V6_SCRIPT_1, BIP341_V6_SCRIPT_2,
};
use crate::test_util::{random_range, random_secret, random_seed, rng_from};
use bitcoin::ScriptBuf;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TapNodeHash};
use randomness::Rng;
use rstest::rstest;

fn xkey(hex: &str) -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&Vec::from_hex(hex).unwrap()).unwrap()
}

fn script(hex: &str) -> ScriptBuf {
    ScriptBuf::from_hex(hex).unwrap()
}

fn control(hex: &str) -> ControlBlock {
    ControlBlock::decode(&Vec::from_hex(hex).unwrap()).unwrap()
}

/// Vector 1: a key-path-only output has no merkle root and the BIP's
/// tweaked key; the engine's own `new_p2tr` agrees on the scriptPubKey.
#[test]
fn key_path_only_output_matches_vector_1() {
    let internal = xkey(BIP341_V1_INTERNAL);
    let spend = TaptreeSpend::build(internal, None).unwrap();
    assert_eq!(spend.merkle_root_hex(), None);
    assert_eq!(
        spend.output_key().serialize().as_hex().to_string(),
        BIP341_V1_TWEAKED_PUBKEY
    );
    let secp = Secp256k1::verification_only();
    assert_eq!(
        ScriptBuf::new_p2tr(&secp, internal, None)
            .as_bytes()
            .as_hex()
            .to_string(),
        BIP341_V1_SCRIPT_PUBKEY
    );
    // The published tweak equals the engine's TapTweakHash over the bare
    // internal key (no merkle root).
    assert_eq!(
        bitcoin::taproot::TapTweakHash::from_key_and_tweak(internal, None)
            .as_byte_array()
            .as_hex()
            .to_string(),
        BIP341_V1_TWEAK
    );
}

/// Vector 2: one 0xC0 leaf. The leaf hash is the merkle root, and the
/// control block is the 33-byte internal-key-only form.
#[test]
fn single_leaf_matches_vector_2() {
    let internal = xkey(BIP341_V2_INTERNAL);
    let tree = Taptree::Leaf {
        script: script(BIP341_V2_SCRIPT),
        version: LeafVersion::TapScript,
    };
    let spend = TaptreeSpend::build(internal, Some(&tree)).unwrap();
    assert_eq!(
        spend.merkle_root_hex().as_deref(),
        Some(BIP341_V2_LEAF_HASH)
    );
    assert_eq!(
        TapLeafHash::from_script(script(BIP341_V2_SCRIPT).as_script(), LeafVersion::TapScript)
            .to_byte_array()
            .as_hex()
            .to_string(),
        BIP341_V2_LEAF_HASH
    );
    assert_eq!(
        spend.output_key().serialize().as_hex().to_string(),
        BIP341_V2_TWEAKED_PUBKEY
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V2_SCRIPT), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V2_CONTROL))
    );
}

/// Vector 5: two 0xC0 leaves; each control block carries the sibling
/// leaf's hash.
#[test]
fn two_leaf_tree_matches_vector_5() {
    let internal = xkey(BIP341_V5_INTERNAL);
    let leaf0 = Taptree::Leaf {
        script: script(BIP341_V5_SCRIPT_0),
        version: LeafVersion::TapScript,
    };
    let leaf1 = Taptree::Leaf {
        script: script(BIP341_V5_SCRIPT_1),
        version: LeafVersion::TapScript,
    };
    let spend = TaptreeSpend::build(
        internal,
        Some(&Taptree::Branch(Box::new(leaf0), Box::new(leaf1))),
    )
    .unwrap();
    assert_eq!(
        spend.merkle_root_hex().as_deref(),
        Some(BIP341_V5_MERKLE_ROOT)
    );
    assert_eq!(
        TapLeafHash::from_script(
            script(BIP341_V5_SCRIPT_0).as_script(),
            LeafVersion::TapScript
        )
        .to_byte_array()
        .as_hex()
        .to_string(),
        BIP341_V5_LEAF_HASH_0
    );
    assert_eq!(
        TapLeafHash::from_script(
            script(BIP341_V5_SCRIPT_1).as_script(),
            LeafVersion::TapScript
        )
        .to_byte_array()
        .as_hex()
        .to_string(),
        BIP341_V5_LEAF_HASH_1
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V5_SCRIPT_0), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V5_CONTROL_0))
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V5_SCRIPT_1), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V5_CONTROL_1))
    );
}

/// Vector 6: three leaves, the right side nested as a branch; every leaf's
/// control block matches, with proof hashes at both depths.
#[test]
fn three_leaf_nested_tree_matches_vector_6() {
    let internal = xkey(BIP341_V6_INTERNAL);
    let tree = Taptree::Branch(
        Box::new(Taptree::Leaf {
            script: script(BIP341_V6_SCRIPT_0),
            version: LeafVersion::TapScript,
        }),
        Box::new(Taptree::Branch(
            Box::new(Taptree::Leaf {
                script: script(BIP341_V6_SCRIPT_1),
                version: LeafVersion::TapScript,
            }),
            Box::new(Taptree::Leaf {
                script: script(BIP341_V6_SCRIPT_2),
                version: LeafVersion::TapScript,
            }),
        )),
    );
    let spend = TaptreeSpend::build(internal, Some(&tree)).unwrap();
    assert_eq!(
        spend.merkle_root_hex().as_deref(),
        Some(BIP341_V6_MERKLE_ROOT)
    );
    assert_eq!(
        TapLeafHash::from_script(
            script(BIP341_V6_SCRIPT_0).as_script(),
            LeafVersion::TapScript
        )
        .to_byte_array()
        .as_hex()
        .to_string(),
        BIP341_V6_LEAF_HASH_0
    );
    assert_eq!(
        TapLeafHash::from_script(
            script(BIP341_V6_SCRIPT_1).as_script(),
            LeafVersion::TapScript
        )
        .to_byte_array()
        .as_hex()
        .to_string(),
        BIP341_V6_LEAF_HASH_1
    );
    assert_eq!(
        TapLeafHash::from_script(
            script(BIP341_V6_SCRIPT_2).as_script(),
            LeafVersion::TapScript
        )
        .to_byte_array()
        .as_hex()
        .to_string(),
        BIP341_V6_LEAF_HASH_2
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V6_SCRIPT_0), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V6_CONTROL_0))
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V6_SCRIPT_1), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V6_CONTROL_1))
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V6_SCRIPT_2), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V6_CONTROL_2))
    );
}

/// Vector 4: a leaf at the reserved 0xFA version builds as a commitment,
/// and its control block's first byte is 0xFA.
#[test]
fn future_leaf_version_builds_and_controls_match_vector_4() {
    let internal = xkey(BIP341_V4_INTERNAL);
    let future = LeafVersion::from_consensus(0xFA).unwrap();
    let tree = Taptree::Branch(
        Box::new(Taptree::Leaf {
            script: script(BIP341_V4_SCRIPT_0),
            version: LeafVersion::TapScript,
        }),
        Box::new(Taptree::Leaf {
            script: script(BIP341_V4_SCRIPT_1),
            version: future,
        }),
    );
    let spend = TaptreeSpend::build(internal, Some(&tree)).unwrap();
    assert_eq!(
        spend.merkle_root_hex().as_deref(),
        Some(BIP341_V4_MERKLE_ROOT)
    );
    assert_eq!(
        TapLeafHash::from_script(
            script(BIP341_V4_SCRIPT_0).as_script(),
            LeafVersion::TapScript
        )
        .to_byte_array()
        .as_hex()
        .to_string(),
        BIP341_V4_LEAF_HASH_0
    );
    assert_eq!(
        TapLeafHash::from_script(script(BIP341_V4_SCRIPT_1).as_script(), future)
            .to_byte_array()
            .as_hex()
            .to_string(),
        BIP341_V4_LEAF_HASH_1
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V4_SCRIPT_0), LeafVersion::TapScript)
            .as_ref(),
        Some(&control(BIP341_V4_CONTROL_0))
    );
    assert_eq!(
        spend
            .control_block(&script(BIP341_V4_SCRIPT_1), future)
            .as_ref(),
        Some(&control(BIP341_V4_CONTROL_1))
    );
}

/// The same leaf script and version twice is refused: control blocks are
/// keyed by leaf hash and the instance would be ambiguous.
#[test]
fn duplicate_leaf_is_refused() {
    let internal = xkey(BIP341_V1_INTERNAL);
    let same = Taptree::Leaf {
        script: script(BIP341_V2_SCRIPT),
        version: LeafVersion::TapScript,
    };
    let error = TaptreeSpend::build(
        internal,
        Some(&Taptree::Branch(Box::new(same.clone()), Box::new(same))),
    )
    .unwrap_err();
    assert!(matches!(error, TaptreeError::DuplicateLeaf));
}

/// A random internal key and random tree shape: building twice is
/// deterministic, and every control block verifies against the output key
/// through the engine's commitment check.
#[rstest]
#[trace]
fn randomized_trees_are_deterministic_and_commit(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secp = Secp256k1::verification_only();
    for _ in 0..8 {
        // A valid key: random 32 bytes are rarely a curve member, so draw
        // through the engine's key constructor.
        let internal_secret = random_secret(&mut rng);
        let internal = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &Secp256k1::signing_only(),
            &internal_secret,
        ))
        .0;
        let tree = random_tree(&mut rng);
        let first = TaptreeSpend::build(internal, Some(&tree)).unwrap();
        let second = TaptreeSpend::build(internal, Some(&tree)).unwrap();
        assert_eq!(first.output_key(), second.output_key());
        assert_eq!(first.merkle_root_hex(), second.merkle_root_hex());
        // Every leaf's control block proves the leaf under the output key.
        for (leaf_script, version) in collect_leaves(&tree) {
            let block = first
                .control_block(&leaf_script, version)
                .expect("every tree leaf has a control block");
            assert!(block.verify_taproot_commitment(
                &secp,
                first.output_key(),
                leaf_script.as_script()
            ));
        }
        // The engine's own P2TR construction agrees on the output key.
        let root = first.merkle_root_hex().map(|hex| {
            TapNodeHash::from_byte_array(Vec::<u8>::from_hex(&hex).unwrap().try_into().unwrap())
        });
        let spk = ScriptBuf::new_p2tr(&secp, internal, root);
        assert_eq!(&spk.as_bytes()[2..34], first.output_key().serialize());
    }
}

/// A random tree over random scripts: one leaf, a two-leaf branch, or the
/// three-leaf nested shape.
fn random_tree(rng: &mut impl Rng) -> Taptree {
    let leaf = |rng: &mut dyn Rng| -> Taptree {
        let mut bytes = [0u8; 24];
        rng.fill_bytes(&mut bytes);
        Taptree::Leaf {
            script: ScriptBuf::from_bytes(bytes.to_vec()),
            version: LeafVersion::TapScript,
        }
    };
    match random_range(rng, 0..3u8) {
        0 => leaf(rng),
        1 => Taptree::Branch(Box::new(leaf(rng)), Box::new(leaf(rng))),
        _ => Taptree::Branch(
            Box::new(leaf(rng)),
            Box::new(Taptree::Branch(Box::new(leaf(rng)), Box::new(leaf(rng)))),
        ),
    }
}

/// The tree's leaves in depth-first order.
fn collect_leaves(tree: &Taptree) -> Vec<(ScriptBuf, LeafVersion)> {
    match tree {
        Taptree::Leaf { script, version } => vec![(script.clone(), *version)],
        Taptree::Branch(left, right) => {
            let mut leaves = collect_leaves(left);
            leaves.extend(collect_leaves(right));
            leaves
        }
    }
}
