//! Tests for key ingestion: BIP 32 vector 1 xprv parsing, WIF round trips
//! through anvil-keys, and wrong-network rejection. No key generation: the
//! keys here are the BIP's published vector or engine-derived throwaways.

use super::{decode_wif, parse_xprv};
use crate::SignError;
use anvil_chain::ChainProfile;
use bitcoin::secp256k1::SecretKey;

// BIP 32 official test vector 1, master key, seed 000102030405060708090a0b0c0d0e0f
// (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki); the same
// pinned string anvil-keys' inspection tests carry.
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const V1_SECRET: &str = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";

/// A throwaway test key (never a real key; spec section 2).
fn test_secret() -> SecretKey {
    SecretKey::from_slice(&[0x01u8; 32]).expect("0x01 repeated 32 times is a valid key")
}

#[test]
fn vector1_xprv_parses_to_the_published_secret() {
    let xprv = parse_xprv(V1_XPRV).unwrap();
    assert_eq!(xprv.depth, 0);
    assert_eq!(xprv.child_number, bitcoin::bip32::ChildNumber::from(0u32));
    assert_eq!(xprv.private_key.display_secret().to_string(), V1_SECRET);
}

#[test]
fn wif_round_trip_through_anvil_keys() {
    let encoded = anvil_keys::wif::encode(&test_secret(), true, ChainProfile::Mainnet);
    let decoded = decode_wif(&encoded, ChainProfile::Mainnet).unwrap();
    assert_eq!(decoded.secret, test_secret());
    assert!(decoded.compressed);
}

#[test]
fn wif_uncompressed_flag_survives() {
    let encoded = anvil_keys::wif::encode(&test_secret(), false, ChainProfile::Mainnet);
    let decoded = decode_wif(&encoded, ChainProfile::Mainnet).unwrap();
    assert!(!decoded.compressed);
}

#[test]
fn wif_rejected_on_other_network() {
    // The mainnet WIF of the test key must not decode against a testnet
    // profile: the version check names both sides (spec section 20).
    let encoded = anvil_keys::wif::encode(&test_secret(), true, ChainProfile::Mainnet);
    let error = decode_wif(&encoded, ChainProfile::Testnet4).unwrap_err();
    assert!(matches!(error, SignError::Wif(_)));
}

#[test]
fn xprv_parse_rejects_non_extended_keys() {
    // A WIF is not an xprv: 34-byte payload, wrong length.
    let wif = anvil_keys::wif::encode(&test_secret(), true, ChainProfile::Mainnet);
    assert!(parse_xprv(&wif).is_err());
}
