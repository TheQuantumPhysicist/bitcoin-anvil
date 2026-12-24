//! Native tests of the derived-key signing handoff's conversion seam
//! (`sign::derived_key_wif_typed`, the round-21 finding): the
//! session-carried leaf xprv becomes its WIF form, the one signing
//! path below it signs with it, and the signature's public key is the
//! leaf's own.

use anvil_chain::ChainProfile;
use anvil_wasm::report::BadgeKind;
use anvil_wasm::{sighash, sign, tx::TxOutSpec};
use bitcoin::hex::DisplayHex as _;

// The published BIP 39 vector 1 (twelve "abandon" words ending
// "about") along the BIP 84 chain m/84'/0'/0'/0: the chain xprv,
// leaf public key, and p2wpkh script captured through the engine's
// own seams (the same vector the seed page's import leg derives and
// the e2e driver pins). The leaf xprv is derived IN the test through
// the same seam the Seed page's handoff uses.
const CHAIN_XPRV: &str = "xprvA2QSadFjJwjeeNWJ9NBKVWwir4xdPeanNWpJhJMXdePLDMP1L8FcusxxzpeaNvaK9upaxnZzye9y6qz1oQTK5kUjxnqFhCLEcLQmQ2dgadt";
const LEAF_PUBKEY: &str = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";

#[test]
fn the_carried_leaf_xprv_converts_and_signs() {
    // The handoff's own two steps: the seed page derives the leaf xprv
    // from the chain key, then carries it; the Sign page converts the
    // carried xprv to its WIF through the seam under test.
    let leaf = sign::key_derive_xprv_typed(CHAIN_XPRV, "0").expect("the leaf derives");
    let wif = sign::derived_key_wif_typed(&leaf.xprv, ChainProfile::Mainnet)
        .expect("the leaf xprv converts to its WIF");
    let key = sign::SignKeySpec {
        wif,
        compressed: true,
    };
    let tx_hex = format!(
        "0200000001{}0000000000ffffffff01a00f000000000000015100000000",
        "11".repeat(32)
    );
    let prevouts = vec![Some(TxOutSpec {
        value_sats: 5000,
        script_pubkey_hex: "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2".to_string(),
    })];
    let signature = sign::sign_input_ecdsa_typed(
        &tx_hex,
        0,
        &sign::SighashModeName("All".into()),
        &prevouts,
        &key,
        ChainProfile::Mainnet,
    )
    .expect("the converted key signs");
    assert_eq!(signature.pubkey.as_hex().to_string(), LEAF_PUBKEY);
    let validity = sighash::sighash_verify_typed(&sighash::SighashVerifyArgs {
        tx_hex,
        input_index: 0,
        sighash_type: 1,
        prevouts,
        signature_hex: signature.encoded.as_hex().to_string(),
        pubkey_hex: signature.pubkey.as_hex().to_string(),
    })
    .expect("the signature verifies");
    let report = sighash::sighash_verify_report(&validity, 0);
    assert_eq!(report.badge.kind, BadgeKind::Verified);
}

#[test]
fn an_xpub_carried_as_a_key_refuses() {
    let error = sign::derived_key_wif_typed(
        "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
        ChainProfile::Mainnet,
    )
    .expect_err("a watch-only xpub cannot sign");
    assert!(error.detail.contains("watch-only"));
}

#[test]
fn a_key_for_another_chain_refuses_under_this_one() {
    let error = sign::derived_key_wif_typed(CHAIN_XPRV, ChainProfile::Testnet3)
        .expect_err("a mainnet xprv does not parse under a testnet profile");
    assert!(error.detail.contains("did not parse"));
}
