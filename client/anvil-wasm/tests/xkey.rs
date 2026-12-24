//! Native tests of the extended-key doors over the official BIP 32
//! test vector 1 (public captured vectors, no real keys). The xprv
//! chain constants are the BIP's published strings (the same pins the
//! engine's own suites carry); the xpub twins and the leaf facts are
//! the public halves of those published xprvs, captured via the engine
//! and cross-checked against the published vector's ext-pub strings
//! (the same capture technique anvil-keys/src/bip32/tests.rs records
//! for its tprv/xpub twins).

use anvil_chain::ChainProfile;
use anvil_wasm::key::{
    XkeyAddressKind, XkeyRefusal, key_xkey_inspect_typed, key_xkey_report, xkey_derive_report,
    xkey_derive_typed,
};
use anvil_wasm::report::BadgeKind;
use rstest::rstest;

// BIP 32 official test vector 1, seed 000102030405060708090a0b0c0d0e0f
// (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki).
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const V1_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const V1_MASTER_PUBKEY: &str = "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";
const V1_M_0P_1_2P: &str = "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM";
const V1_M_0P_1_2P_2: &str = "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334";

// The published vector's ext-pub strings for the chains above, captured
// via the engine from their published xprv twins.
const V1_M_0P_1_2P_XPUB: &str = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5";
const V1_M_0P_1_2P_2_XPUB: &str = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV";
const V1_M_0P_1_2P_FP: &str = "ee7ab90c";
const V1_M_0P_1_2P_2_FP: &str = "d880d7d8";
// The non-hardened leaf m/0'/1/2'/2/0: the public half of the child the
// published xprv chain derives at protocol index 0, captured via the
// engine.
const V1_LEAF_PUBKEY: &str = "02df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076";
const V1_LEAF_P2WPKH: &str = "bc1qly8rz7x2yhevszxuwe3yqvkn2t7mm7hjfxu9cu";

#[test]
fn xkey_inspect_names_the_private_scope_and_masks_the_hex() {
    let view = key_xkey_inspect_typed(V1_XPRV, ChainProfile::Mainnet)
        .expect("the published master xprv parses");
    assert_eq!(view.profile, "Mainnet");
    assert_eq!(view.depth, 0);
    assert!(matches!(view.key, anvil_wasm::key::XkeyKind::Private));
    // The master IS the master: its own fingerprint is the master's.
    let master_fp = view
        .master_fingerprint_hex
        .clone()
        .expect("the master carries its master fingerprint");
    assert_eq!(master_fp, view.fingerprint_hex);
    assert!(
        view.provenance
            .contains("does not encode the derivation path")
    );

    // The report names the private kind and MASKS the key hex: no key
    // bytes anywhere in the rendered text.
    let report = key_xkey_report(&view);
    let rendered = format!("{report:?}");
    assert!(report.rows.iter().any(|row| {
        let text = format!("{row:?}");
        text.contains("Key hex") && text.contains("masked")
    }));
    assert!(!rendered.contains("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"));
    assert_eq!(report.badge.kind, BadgeKind::Decoded);
}

#[test]
fn xkey_inspect_names_the_public_scope_watch_only() {
    let view = key_xkey_inspect_typed(V1_XPUB, ChainProfile::Mainnet)
        .expect("the published master xpub parses");
    match &view.key {
        anvil_wasm::key::XkeyKind::Public { pubkey_hex } => {
            assert_eq!(pubkey_hex, V1_MASTER_PUBKEY);
        }
        other => panic!("an xpub must carry a public key, got {other:?}"),
    }
    assert_eq!(view.depth, 0);
    assert!(view.master_fingerprint_hex.is_some());
    let report = key_xkey_report(&view);
    assert!(
        report
            .verdict
            .conclusion
            .contains("watch-only: this page cannot spend from an xpub"),
        "the watch-only labeling is the public kind's own sentence"
    );
}

#[test]
fn xkey_inspect_of_a_deeper_key_honestly_names_no_master() {
    let view = key_xkey_inspect_typed(V1_M_0P_1_2P, ChainProfile::Mainnet)
        .expect("the published chain xprv parses");
    assert_eq!(view.depth, 3);
    assert_eq!(view.fingerprint_hex, V1_M_0P_1_2P_FP);
    // The master is above this key and the path is not encoded: the
    // honest scope carries NO master fingerprint.
    assert!(view.master_fingerprint_hex.is_none());
    assert!(
        view.provenance
            .contains("does not encode the derivation path")
    );
    // The report says the same, by the absence sentence.
    let report = key_xkey_report(&view);
    assert!(report.rows.iter().any(|row| {
        let text = format!("{row:?}");
        text.contains("Master key fingerprint") && text.contains("not recoverable")
    }));
}

#[test]
fn xkey_inspect_refuses_by_class() {
    // Not base58check at all.
    assert!(matches!(
        key_xkey_inspect_typed("not an extended key", ChainProfile::Mainnet),
        Err(XkeyRefusal::KeyUnreadable { .. })
    ));
    // The mainnet xprv on a testnet profile: the version names another
    // chain.
    assert!(matches!(
        key_xkey_inspect_typed(V1_XPRV, ChainProfile::Testnet3),
        Err(XkeyRefusal::NetworkMismatch { .. })
    ));
    // The refusal's Display names the chain, not the key material.
    let refusal =
        key_xkey_inspect_typed(V1_XPRV, ChainProfile::Testnet3).expect_err("mismatch refuses");
    let sentence = refusal.to_string();
    assert!(sentence.contains("another chain"));
    assert!(!sentence.contains(V1_XPRV), "no secret echo in refusals");
}

#[test]
fn xkey_derive_from_xprv_follows_the_published_vector() {
    // The published chain: the child of m/0'/1/2' at the non-hardened
    // step "2" is the published m/0'/1/2'/2 node.
    let derive = xkey_derive_typed(
        V1_M_0P_1_2P,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2wpkh,
        0,
        1,
    )
    .expect("the published derivation derives");
    assert_eq!(
        derive.child_xprv.as_deref(),
        Some(V1_M_0P_1_2P_2),
        "the derived child xprv is the published vector's own string"
    );
    assert_eq!(derive.child_xpub, V1_M_0P_1_2P_2_XPUB);
    assert_eq!(derive.child_fingerprint_hex, V1_M_0P_1_2P_2_FP);
    assert_eq!(derive.child_parent_fingerprint_hex, V1_M_0P_1_2P_FP);
    assert_eq!(derive.child_depth, 4);
    assert!(!derive.watch_only);
    assert!(!derive.path_ends_hardened);
    assert_eq!(derive.leaves.len(), 1);
    let leaf = &derive.leaves[0];
    assert_eq!(leaf.index, 0);
    assert_eq!(leaf.pubkey_hex, V1_LEAF_PUBKEY);
    assert_eq!(leaf.address, V1_LEAF_P2WPKH);

    // The report carries the public facts and the first address, and
    // the SECRET child xprv appears nowhere in it.
    let report = xkey_derive_report(&derive);
    let rendered = format!("{report:?}");
    assert!(rendered.contains(V1_M_0P_1_2P_2_XPUB));
    assert!(rendered.contains(V1_LEAF_P2WPKH));
    assert!(
        !rendered.contains(V1_M_0P_1_2P_2),
        "the report never carries the child xprv"
    );
    assert!(rendered.contains("renders masked"));
}

#[test]
fn xkey_derive_from_xprv_reaches_hardened_children() {
    let derive = xkey_derive_typed(
        V1_M_0P_1_2P,
        "2'",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2wpkh,
        0,
        1,
    )
    .expect("an xprv derives hardened children");
    assert!(derive.child_xprv.is_some());
    assert!(derive.path_ends_hardened);
    assert!(
        derive.leaves.is_empty(),
        "an account node names no addresses"
    );
    let report = xkey_derive_report(&derive);
    assert!(report.verdict.next_action.contains("leaf chain"));
}

#[test]
fn xkey_derive_from_xpub_follows_the_published_vector() {
    // The published ext-pub of m/0'/1/2' derives the published
    // m/0'/1/2'/2 node's PUBLIC half at the same non-hardened step.
    let derive = xkey_derive_typed(
        V1_M_0P_1_2P_XPUB,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2wpkh,
        0,
        1,
    )
    .expect("the published public derivation derives");
    assert!(
        derive.child_xprv.is_none(),
        "a public key has no child xprv to derive"
    );
    assert!(derive.watch_only);
    assert_eq!(derive.child_xpub, V1_M_0P_1_2P_2_XPUB);
    assert_eq!(derive.child_fingerprint_hex, V1_M_0P_1_2P_2_FP);
    assert_eq!(derive.leaves.len(), 1);
    let leaf = &derive.leaves[0];
    assert_eq!(leaf.pubkey_hex, V1_LEAF_PUBKEY);
    assert_eq!(leaf.address, V1_LEAF_P2WPKH);

    // The report names the watch-only scope.
    let report = xkey_derive_report(&derive);
    assert!(report.verdict.conclusion.contains("watch-only"));
}

#[test]
fn xkey_derive_hardened_from_xpub_is_the_boundary_refusal() {
    let refusal = xkey_derive_typed(
        V1_XPUB,
        "0'",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2wpkh,
        0,
        1,
    )
    .expect_err("a public key cannot derive hardened children");
    match &refusal {
        XkeyRefusal::HardenedFromPublic { path } => assert_eq!(path, "0'"),
        other => panic!("expected the boundary refusal, got {other:?}"),
    }
    // The refusal's sentence names the boundary, not a tool limit.
    let sentence = refusal.to_string();
    assert!(sentence.contains("a public key cannot derive hardened children"));
    assert!(sentence.contains("security boundary"));
    assert!(!sentence.contains(V1_XPUB), "no key echo in refusals");

    // Every hardened spelling refuses: the apostrophe form and a
    // hardened component mid-path. (A bare number above 2^31-1 is a
    // PATH-SHAPE refusal: it is not valid BIP 32 syntax at all.)
    assert!(matches!(
        xkey_derive_typed(
            V1_XPUB,
            "0'/1",
            ChainProfile::Mainnet,
            XkeyAddressKind::P2wpkh,
            0,
            1
        ),
        Err(XkeyRefusal::HardenedFromPublic { .. })
    ));
    assert!(matches!(
        xkey_derive_typed(
            V1_XPUB,
            "2147483648",
            ChainProfile::Mainnet,
            XkeyAddressKind::P2wpkh,
            0,
            1
        ),
        Err(XkeyRefusal::PathShape { .. })
    ));
}

#[rstest]
#[case("")]
#[case("   ")]
#[case("m")]
#[case("m/")]
#[case("not a path")]
#[case("84'/x")]
fn xkey_derive_refuses_paths_that_name_no_usable_child(#[case] path: &str) {
    assert!(
        matches!(
            xkey_derive_typed(
                V1_M_0P_1_2P,
                path,
                ChainProfile::Mainnet,
                XkeyAddressKind::P2wpkh,
                0,
                1
            ),
            Err(XkeyRefusal::PathShape { .. })
        ),
        "{path:?} must refuse as a path shape"
    );
}

#[rstest]
#[case(0)]
#[case(21)]
fn xkey_derive_refuses_out_of_bound_page_counts(#[case] count: u32) {
    assert!(matches!(
        xkey_derive_typed(
            V1_M_0P_1_2P,
            "2",
            ChainProfile::Mainnet,
            XkeyAddressKind::P2wpkh,
            0,
            count
        ),
        Err(XkeyRefusal::PaginationCount { count: _ })
    ));
}

#[test]
fn xkey_derive_refuses_a_page_running_past_the_non_hardened_space() {
    assert!(matches!(
        xkey_derive_typed(
            V1_M_0P_1_2P,
            "2",
            ChainProfile::Mainnet,
            XkeyAddressKind::P2wpkh,
            2_147_483_647,
            2
        ),
        Err(XkeyRefusal::PageIndexRange {
            start_index: 2_147_483_647,
            ..
        })
    ));
}

#[test]
fn xkey_derive_page_of_twenty_is_sequential_public_only() {
    let derive = xkey_derive_typed(
        V1_M_0P_1_2P_XPUB,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2wpkh,
        0,
        20,
    )
    .expect("a full page derives");
    assert_eq!(derive.leaves.len(), 20);
    for (position, leaf) in derive.leaves.iter().enumerate() {
        assert_eq!(leaf.index, position as u32);
    }
    assert_eq!(derive.leaves[0].pubkey_hex, V1_LEAF_PUBKEY);
    assert!(
        derive
            .leaves
            .iter()
            .all(|leaf| leaf.address.starts_with("bc1q"))
    );
    // The first leaf matches the one-address page exactly.
    let single = xkey_derive_typed(
        V1_M_0P_1_2P_XPUB,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2wpkh,
        0,
        1,
    )
    .expect("the single-address page derives");
    assert_eq!(derive.leaves[0], single.leaves[0]);
}

#[test]
fn xkey_derive_address_kinds_render_their_own_form() {
    let p2pkh = xkey_derive_typed(
        V1_M_0P_1_2P_XPUB,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2pkh,
        0,
        1,
    )
    .expect("p2pkh derives");
    assert!(p2pkh.leaves[0].address.starts_with('1'), "mainnet p2pkh");
    let p2sh = xkey_derive_typed(
        V1_M_0P_1_2P_XPUB,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2shP2wpkh,
        0,
        1,
    )
    .expect("p2sh-p2wpkh derives");
    assert!(p2sh.leaves[0].address.starts_with('3'), "mainnet p2sh");
    let p2tr = xkey_derive_typed(
        V1_M_0P_1_2P_XPUB,
        "2",
        ChainProfile::Mainnet,
        XkeyAddressKind::P2tr,
        0,
        1,
    )
    .expect("p2tr derives");
    assert!(p2tr.leaves[0].address.starts_with("bc1p"), "mainnet p2tr");
}

#[test]
fn xkey_derive_on_a_testnet_profile_serializes_the_test_class() {
    // The published vector's xpub is mainnet: on a testnet profile the
    // version mismatch refuses, and a testnet xprv derives test-class
    // children. The BIP 32 versions are shared by all four testnet
    // profiles (the engine's own suite pins the tprv twin).
    let tprv = "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m";
    let derive = xkey_derive_typed(
        tprv,
        "2",
        ChainProfile::Testnet3,
        XkeyAddressKind::P2wpkh,
        0,
        1,
    )
    .expect("the testnet twin derives");
    assert!(
        derive.child_xpub.starts_with("tpub"),
        "the child keeps its own version class, got {}",
        derive.child_xpub
    );
    assert!(derive.leaves[0].address.starts_with("tb1q"));
    // The mainnet key on the testnet profile: the chain refusal.
    assert!(matches!(
        xkey_derive_typed(
            V1_M_0P_1_2P,
            "2",
            ChainProfile::Testnet3,
            XkeyAddressKind::P2wpkh,
            0,
            1
        ),
        Err(XkeyRefusal::NetworkMismatch { .. })
    ));
}
