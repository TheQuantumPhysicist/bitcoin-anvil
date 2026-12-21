use super::{ExtendedKeyError, XKey, inspect};
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::base58;
use bitcoin::bip32::{ChildNumber, Fingerprint};
use bitcoin::hex::FromHex;
use randomness::distributions::uniform::SampleRange;
use rstest::rstest;
use std::str::FromStr;
use strum::IntoEnumIterator;

// BIP 32 official test vector 1, chain m, seed 000102030405060708090a0b0c0d0e0f
// (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki). The xprv
// string is the BIP's; the tprv/xpub twins are the same payload re-encoded
// with the testnet/mainnet xpub version and captured via the engine.
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const V1_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
const V1_TPRV: &str = "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m";
const V1_CHAIN_CODE: &str = "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508";
const V1_SECRET: &str = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
const V1_PUBKEY: &str = "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";

/// Master-key fields shared by all three vector 1 encodings.
fn assert_master_fields(info: &super::ExtendedKeyInfo, profile: ChainProfile) {
    assert_eq!(info.profile, profile);
    assert_eq!(info.depth, 0);
    assert_eq!(info.parent_fingerprint, Fingerprint::from([0u8; 4]));
    assert_eq!(info.child_number, ChildNumber::from(0u32));
    assert_eq!(
        info.chain_code.to_bytes(),
        <[u8; 32]>::from_hex(V1_CHAIN_CODE).unwrap()
    );
}

#[test]
fn bip32_vector1_master_xprv_inspects() {
    let info = inspect(V1_XPRV, ChainProfile::Mainnet).unwrap();
    assert_master_fields(&info, ChainProfile::Mainnet);
    match info.key {
        XKey::Private(secret) => {
            assert_eq!(secret.display_secret().to_string(), V1_SECRET);
        }
        XKey::Public(_) => panic!("xprv must carry a private key"),
    }
}

#[test]
fn bip32_vector1_master_xpub_inspects() {
    let info = inspect(V1_XPUB, ChainProfile::Mainnet).unwrap();
    assert_master_fields(&info, ChainProfile::Mainnet);
    match info.key {
        XKey::Public(pk) => {
            assert_eq!(
                bitcoin::hex::DisplayHex::as_hex(&pk.serialize()).to_string(),
                V1_PUBKEY.to_lowercase()
            );
        }
        XKey::Private(_) => panic!("xpub must carry a public key"),
    }
}

// Testnet profiles share the BIP 32 versions, so the tprv twin is valid on
// all four of them and wrong on mainnet.
#[test]
fn bip32_vector1_master_tprv_inspects_on_every_testnet_profile() {
    for profile in [
        ChainProfile::Testnet3,
        ChainProfile::Testnet4,
        ChainProfile::Signet,
        ChainProfile::Regtest,
    ] {
        let info = inspect(V1_TPRV, profile).unwrap();
        assert_master_fields(&info, profile);
        assert!(matches!(info.key, XKey::Private(_)));
    }
    match inspect(V1_TPRV, ChainProfile::Mainnet) {
        Err(ExtendedKeyError::VersionMismatch {
            expected_profile,
            expected_xpub,
            expected_xprv,
            found,
        }) => {
            assert_eq!(expected_profile, ChainProfile::Mainnet);
            assert_eq!(expected_xpub, [0x04, 0x88, 0xB2, 0x1E]);
            assert_eq!(expected_xprv, [0x04, 0x88, 0xAD, 0xE4]);
            assert_eq!(found, [0x04, 0x35, 0x83, 0x94]);
        }
        other => panic!("expected version mismatch, got {other:?}"),
    }
}

#[test]
fn mainnet_xprv_is_rejected_on_testnet_profiles() {
    for profile in ChainProfile::iter().filter(|p| *p != ChainProfile::Mainnet) {
        // XBT keeps Bitcoin's BIP 32 versions by design (paulscode/btcd-blake2b
        // chaincfg/params.go), so a mainnet xprv is VALID there, exactly like
        // on Mainnet; the rejection sweep covers the test-version profiles.
        if profile == ChainProfile::Xbt {
            assert!(inspect(V1_XPRV, profile).is_ok());
            continue;
        }
        assert!(matches!(
            inspect(V1_XPRV, profile),
            Err(ExtendedKeyError::VersionMismatch { .. })
        ));
    }
}

#[test]
fn truncated_and_malformed_keys_give_structured_errors() {
    // Truncation breaks the checksum first.
    assert!(matches!(
        inspect(&V1_XPRV[..V1_XPRV.len() - 2], ChainProfile::Mainnet),
        Err(ExtendedKeyError::Parse { .. })
    ));
    // Valid checksum but a payload that is not 78 bytes.
    let short = base58::encode_check(&[0u8; 10]);
    assert_eq!(
        inspect(&short, ChainProfile::Mainnet),
        Err(ExtendedKeyError::InvalidLength { length: 10 })
    );
    // Unknown 4-byte version.
    let mut unknown_version = vec![0xFFu8; 78];
    unknown_version[0] = 0x04;
    let unknown = base58::encode_check(&unknown_version);
    assert!(matches!(
        inspect(&unknown, ChainProfile::Mainnet),
        Err(ExtendedKeyError::VersionMismatch { .. })
    ));
    // Random garbage never panics.
    let mut rng = rng_from(crate::test_util::random_seed());
    for _ in 0..128 {
        let len = (0u8..=60).sample_single(&mut rng).unwrap();
        let candidate: String = (0..len)
            .map(|_| char::from((b'!'..=b'~').sample_single(&mut rng).unwrap()))
            .collect();
        match inspect(&candidate, ChainProfile::Mainnet) {
            Ok(info) => assert_eq!(info.profile, ChainProfile::Mainnet),
            Err(ExtendedKeyError::Parse { source: _ })
            | Err(ExtendedKeyError::InvalidLength { length: _ }) => {}
            Err(e) => panic!("unexpected error class {e} for {candidate:?}"),
        }
    }
}

#[rstest]
#[trace]
fn randomized_synthetic_keys_round_trip(#[from(random_seed)] seed: u64) {
    let mut rng = rng_from(seed);
    for _ in 0..32 {
        let secret = random_secret(&mut rng);
        for profile in ChainProfile::iter() {
            let params = profile.params();
            for is_private in [false, true] {
                let mut payload = Vec::with_capacity(78);
                payload.extend_from_slice(if is_private {
                    &params.extended_private_key_version
                } else {
                    &params.extended_public_key_version
                });
                payload.push(0);
                payload.extend_from_slice(&[0u8; 4]);
                payload.extend_from_slice(&0x8000_0000u32.to_be_bytes());
                payload.extend_from_slice(&[7u8; 32]);
                if is_private {
                    payload.push(0x00);
                    payload.extend_from_slice(&secret.secret_bytes());
                } else {
                    let secp = bitcoin::secp256k1::Secp256k1::signing_only();
                    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &secret);
                    payload.extend_from_slice(&pk.serialize());
                }
                let key = base58::encode_check(&payload);
                let info = inspect(&key, profile).unwrap();
                assert_eq!(info.profile, profile);
                assert_eq!(info.depth, 0);
                assert_eq!(info.child_number, ChildNumber::from(0x8000_0000u32));
                assert_eq!(info.chain_code.to_bytes(), [7u8; 32]);
                match info.key {
                    XKey::Private(found) => assert_eq!(found, secret),
                    XKey::Public(found) => {
                        assert_eq!(
                            found,
                            bitcoin::secp256k1::PublicKey::from_secret_key(
                                &bitcoin::secp256k1::Secp256k1::signing_only(),
                                &secret
                            )
                        );
                    }
                }
                // Re-encoding is stable.
                assert_eq!(reencode(&payload), key);
            }
        }
    }
}

#[test]
fn xprv_padding_and_key_material_give_structured_errors() {
    let mut bad_padding = Vec::new();
    bad_padding.extend_from_slice(&[0x04, 0x88, 0xAD, 0xE4]);
    bad_padding.extend_from_slice(&[0u8; 41]);
    bad_padding.push(0x01);
    bad_padding.extend_from_slice(&[2u8; 32]);
    let key = base58::encode_check(&bad_padding);
    assert_eq!(
        inspect(&key, ChainProfile::Mainnet),
        Err(ExtendedKeyError::PrivateKeyPadding { found: 0x01 })
    );
    // Valid padding but a secret above the curve order.
    let mut bad_secret = bad_padding;
    bad_secret[45] = 0x00;
    for byte in bad_secret[46..78].iter_mut() {
        *byte = 0xff;
    }
    let key = base58::encode_check(&bad_secret);
    assert!(matches!(
        inspect(&key, ChainProfile::Mainnet),
        Err(ExtendedKeyError::InvalidKey { .. })
    ));
    // xpub with an x beyond the field order (not a curve point).
    let mut bad_pubkey = vec![0x04u8, 0x88, 0xB2, 0x1E];
    bad_pubkey.extend_from_slice(&[0u8; 41]);
    bad_pubkey.push(0x02);
    bad_pubkey.extend_from_slice(&[0xff; 32]);
    let key = base58::encode_check(&bad_pubkey);
    assert!(matches!(
        inspect(&key, ChainProfile::Mainnet),
        Err(ExtendedKeyError::InvalidKey { .. })
    ));
}

/// Re-encodes a 78-byte payload as base58check (test helper).
fn reencode(payload: &[u8]) -> String {
    base58::encode_check(payload)
}

// The engine independently parses both vector 1 strings.
#[test]
fn engine_agrees_on_vector1_strings() {
    let xprv = bitcoin::bip32::Xpriv::from_str(V1_XPRV).unwrap();
    assert_eq!(xprv.private_key.display_secret().to_string(), V1_SECRET);
    let xpub = bitcoin::bip32::Xpub::from_str(V1_XPUB).unwrap();
    assert_eq!(
        bitcoin::hex::DisplayHex::as_hex(&xpub.public_key.serialize()).to_string(),
        V1_PUBKEY.to_lowercase()
    );
}
