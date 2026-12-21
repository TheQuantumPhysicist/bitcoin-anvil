use super::{VersionBytes, VersionClass, VersionValue};
use crate::profile::ChainProfile;
use bitcoin::{Network, NetworkKind, PrivateKey, base58, blockdata::constants};
use rstest::rstest;
use strum::IntoEnumIterator;

/// Expected version-byte tables, one case per profile. Sources:
/// - Base58 versions: Bitcoin Core `src/chainparams.cpp`
///   `base58Prefixes[PUBKEY_ADDRESS / SCRIPT_ADDRESS / SECRET_KEY]`; the
///   four non-mainnet profiles share the test set ({0x6f}, {0xc4}, {0xef}).
/// - BIP 32 versions: the BIP 32 serialization table (mainnet xpub
///   0x0488B21E / xprv 0x0488ADE4; shared test set tpub 0x043587CF / tprv
///   0x04358394).
#[rstest]
#[trace]
#[case::mainnet(
    ChainProfile::Mainnet,
    VersionBytes {
        pub_key_hash: 0x00,
        script_hash: 0x05,
        wif: 0x80,
        extended_public_key: [0x04, 0x88, 0xB2, 0x1E],
        extended_private_key: [0x04, 0x88, 0xAD, 0xE4],
    },
)]
#[case::testnet3(
    ChainProfile::Testnet3,
    VersionBytes {
        pub_key_hash: 0x6F,
        script_hash: 0xC4,
        wif: 0xEF,
        extended_public_key: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key: [0x04, 0x35, 0x83, 0x94],
    },
)]
#[case::testnet4(
    ChainProfile::Testnet4,
    VersionBytes {
        pub_key_hash: 0x6F,
        script_hash: 0xC4,
        wif: 0xEF,
        extended_public_key: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key: [0x04, 0x35, 0x83, 0x94],
    },
)]
#[case::signet(
    ChainProfile::Signet,
    VersionBytes {
        pub_key_hash: 0x6F,
        script_hash: 0xC4,
        wif: 0xEF,
        extended_public_key: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key: [0x04, 0x35, 0x83, 0x94],
    },
)]
#[case::regtest(
    ChainProfile::Regtest,
    VersionBytes {
        pub_key_hash: 0x6F,
        script_hash: 0xC4,
        wif: 0xEF,
        extended_public_key: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key: [0x04, 0x35, 0x83, 0x94],
    },
)]
#[case::xbt(
    ChainProfile::Xbt,
    // The fork's chaincfg keeps BITCOIN's base58 version bytes unchanged
    // (paulscode/btcd-blake2b `chaincfg/params.go`), so the expected
    // table IS the mainnet table.
    VersionBytes {
        pub_key_hash: 0x00,
        script_hash: 0x05,
        wif: 0x80,
        extended_public_key: [0x04, 0x88, 0xB2, 0x1E],
        extended_private_key: [0x04, 0x88, 0xAD, 0xE4],
    },
)]
fn version_bytes_match_the_documented_constants(
    #[case] profile: ChainProfile,
    #[case] expected: VersionBytes,
) {
    assert_eq!(profile.version_bytes(), expected);
}

#[test]
fn base58_address_versions_match_the_engine_for_every_profile() {
    // The engine's address encodings branch only on NetworkKind::Main vs Test;
    // the four non-mainnet profiles share the test values, like our table.
    for profile in ChainProfile::iter() {
        let (p2pkh, p2sh) = match NetworkKind::from(Network::from(profile)) {
            NetworkKind::Main => (
                constants::PUBKEY_ADDRESS_PREFIX_MAIN,
                constants::SCRIPT_ADDRESS_PREFIX_MAIN,
            ),
            NetworkKind::Test => (
                constants::PUBKEY_ADDRESS_PREFIX_TEST,
                constants::SCRIPT_ADDRESS_PREFIX_TEST,
            ),
        };
        let versions = profile.version_bytes();
        assert_eq!(versions.pub_key_hash, p2pkh);
        assert_eq!(versions.script_hash, p2sh);
    }
}

#[test]
fn wif_version_matches_the_engine_for_every_profile() {
    // Round trip through the engine's WIF encoding; the first base58check
    // payload byte is the version byte.
    for profile in ChainProfile::iter() {
        let key =
            PrivateKey::from_slice(&[0x01; 32], Network::from(profile)).expect("fixed 32-byte key");
        let payload = base58::decode_check(&key.to_wif()).expect("engine WIF decodes");
        assert_eq!(payload[0], profile.version_bytes().wif);
    }
}

#[test]
fn table_answers_every_class_for_every_profile() {
    for profile in ChainProfile::iter() {
        let versions = profile.version_bytes();
        for class in VersionClass::iter() {
            let answered = versions.value(class);
            let expected = match class {
                VersionClass::PubKeyHash => VersionValue::Single(versions.pub_key_hash),
                VersionClass::ScriptHash => VersionValue::Single(versions.script_hash),
                VersionClass::Wif => VersionValue::Single(versions.wif),
                VersionClass::ExtendedPublicKey => {
                    VersionValue::Extended(versions.extended_public_key)
                }
                VersionClass::ExtendedPrivateKey => {
                    VersionValue::Extended(versions.extended_private_key)
                }
            };
            assert_eq!(answered, expected, "{profile:?} mis-answers {class:?}");
        }
    }
}

#[test]
fn table_matches_the_identity_params_for_every_profile() {
    // The table and Params carry the same version bytes by construction
    // (params builds from the table); pin the correspondence so neither can
    // drift without failing here.
    for profile in ChainProfile::iter() {
        let versions = profile.version_bytes();
        let params = profile.params();
        assert_eq!(versions.pub_key_hash, params.p2pkh_address_version);
        assert_eq!(versions.script_hash, params.p2sh_address_version);
        assert_eq!(versions.wif, params.wif_version);
        assert_eq!(
            versions.extended_public_key,
            params.extended_public_key_version
        );
        assert_eq!(
            versions.extended_private_key,
            params.extended_private_key_version
        );
    }
}
