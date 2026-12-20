//! Bridge-level tests for the key inspection tools.
//!
//! All key material here is a fixed throwaway test scalar (the 32-byte
//! array of ones); it never touches a real wallet and never leaves the
//! test process.

use super::{XkeyKindFrb, key_wif_inspect, key_xkey_inspect};
use crate::api::ChainProfileFrb;
use bitcoin::bip32::Xpriv;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Secp256k1, SecretKey};

/// A fixed, throwaway test scalar: [1u8; 32] is a valid secp256k1
/// secret key and carries no funds.
const TEST_SECRET_BYTES: [u8; 32] = [1u8; 32];

#[test]
fn wif_inspect_reports_the_public_facts_and_never_the_secret() {
    let profile = ChainProfileFrb::Mainnet;
    let secret = SecretKey::from_slice(&TEST_SECRET_BYTES).unwrap();
    let wif_compressed = anvil_keys::wif::encode(&secret, true, profile.into());
    let report = key_wif_inspect(wif_compressed, profile).unwrap();
    assert!(report.compressed);
    // The compressed pubkey of [1;32]: derived, pinned here to prove
    // the mirror's field is the DERIVED public fact.
    let expected = anvil_keys::pubkey::from_secret(&secret, true);
    assert_eq!(report.pubkey_hex, expected.to_string());
    assert!(report.p2pkh_compressed.starts_with('1'));
    assert!(report.p2pkh_uncompressed.starts_with('1'));
    assert_eq!(
        report.p2wpkh.as_deref().map(str::len),
        Some(42),
        "a mainnet bech32 P2WPKH address is 42 characters"
    );
    assert!(
        report
            .p2tr
            .as_deref()
            .is_some_and(|a| a.starts_with("bc1p"))
    );
    // The report carries no secret field and never echoes the WIF.
    let rendered = format!("{report:?}");
    assert!(!rendered.contains(&wif_string_of(&secret, true)));
}

/// The WIF string of the test secret, for the no-echo assertion only.
fn wif_string_of(secret: &SecretKey, compressed: bool) -> String {
    anvil_keys::wif::encode(secret, compressed, ChainProfileFrb::Mainnet.into())
}

#[test]
fn wif_inspect_of_an_uncompressed_wif_marks_segwit_absent() {
    let profile = ChainProfileFrb::Mainnet;
    let secret = SecretKey::from_slice(&TEST_SECRET_BYTES).unwrap();
    let wif_uncompressed = anvil_keys::wif::encode(&secret, false, profile.into());
    let report = key_wif_inspect(wif_uncompressed, profile).unwrap();
    assert!(!report.compressed);
    // Uncompressed keys have no segwit forms; the report says so by
    // absence, never by a fabricated string.
    assert_eq!(report.p2wpkh, None);
    assert_eq!(report.p2tr, None);
}

#[test]
fn wif_inspect_rejects_a_wrong_network_wif_with_both_sides_named() {
    let profile = ChainProfileFrb::Mainnet;
    let secret = SecretKey::from_slice(&TEST_SECRET_BYTES).unwrap();
    let testnet_wif = anvil_keys::wif::encode(&secret, true, ChainProfileFrb::Testnet3.into());
    let error = key_wif_inspect(testnet_wif, profile).unwrap_err();
    assert!(
        error.to_string().contains("Mainnet") && error.to_string().contains("0xef"),
        "the error names the expected version byte: {error}"
    );
}

#[test]
fn xkey_inspect_of_an_xpub_reports_the_parsed_fields() {
    let profile = ChainProfileFrb::Mainnet;
    let xpriv = Xpriv::new_master(bitcoin::Network::Bitcoin, &TEST_SECRET_BYTES).unwrap();
    let xpub = bitcoin::bip32::Xpub::from_priv(&Secp256k1::new(), &xpriv);
    let report = key_xkey_inspect(xpub.to_string(), profile).unwrap();
    assert_eq!(report.profile, ChainProfileFrb::Mainnet);
    assert_eq!(report.depth, 0);
    assert_eq!(report.parent_fingerprint_hex, "00000000");
    assert_eq!(report.child_number, "0");
    assert_eq!(
        report.chain_code_hex,
        xpub.chain_code.to_bytes().as_hex().to_string()
    );
    match &report.key {
        XkeyKindFrb::Public { pubkey_hex } => {
            assert_eq!(*pubkey_hex, xpub.public_key.to_string());
        }
        XkeyKindFrb::Private => panic!("an xpub reports the public kind"),
    }
}

#[test]
fn xkey_inspect_of_an_xprv_never_exposes_secret_material() {
    let profile = ChainProfileFrb::Mainnet;
    let xpriv = Xpriv::new_master(bitcoin::Network::Bitcoin, &TEST_SECRET_BYTES).unwrap();
    let xpriv_string = xpriv.to_string();
    let report = key_xkey_inspect(xpriv_string.clone(), profile).unwrap();
    // The private kind carries no bytes (the type leaves nowhere to
    // put them); assert the serialized secret never appears rendered.
    assert!(matches!(report.key, XkeyKindFrb::Private));
    let rendered = format!("{report:?}");
    assert!(!rendered.contains(&xpriv_string));
}
