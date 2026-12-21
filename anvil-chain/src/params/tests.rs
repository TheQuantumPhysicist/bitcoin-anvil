use super::Params;
use crate::profile::ChainProfile;
use bitcoin::p2p::Magic;
use bitcoin::{Network, NetworkKind, PrivateKey, base58, blockdata::constants};
use rstest::rstest;
use strum::IntoEnumIterator;

/// Expected constants, one case per profile. Sources:
/// - Magic: Bitcoin Core `src/chainparams.cpp` `pchMessageStart` (all five chains).
/// - Base58 versions: `base58Prefixes[PUBKEY_ADDRESS / SCRIPT_ADDRESS /
///   SECRET_KEY]`; testnet3, testnet4, signet, and regtest share one set
///   ({0x6f}, {0xc4}, {0xef}).
/// - BIP 32 versions: BIP 32 serialization-format table; the shared testnet set
///   (tpub 0x043587CF / tprv 0x04358394) covers the four non-mainnet profiles.
/// - HRP: BIP 173 ("bc", "tb", "bcrt"); Bitcoin Core sets "tb" for testnet3,
///   testnet4, and signet alike, and BIP 350 keeps "tb" for taproot.
/// - RPC ports: Bitcoin Core `src/chainparamsbase.cpp`.
/// - XBT: the fork's chaincfg keeps Bitcoin mainnet's identity bytes
///   unchanged (paulscode/btcd-blake2b `chaincfg/params.go`: same magic,
///   base58 versions, HRP), and the reference node (Bitcoin Knots tag
///   `v29.4.1.knots20260508`, a Bitcoin-chainparams build) keeps the
///   mainnet RPC port, so the XBT table equals the mainnet table by
///   design, not by accident.
#[rstest]
#[trace]
#[case::mainnet(
    ChainProfile::Mainnet,
    Params {
        network_magic: Magic::from_bytes([0xF9, 0xBE, 0xB4, 0xD9]),
        p2pkh_address_version: 0x00,
        p2sh_address_version: 0x05,
        wif_version: 0x80,
        extended_public_key_version: [0x04, 0x88, 0xB2, 0x1E],
        extended_private_key_version: [0x04, 0x88, 0xAD, 0xE4],
        bech32_hrp: "bc",
        default_rpc_port: 8332,
    },
)]
#[case::testnet3(
    ChainProfile::Testnet3,
    Params {
        network_magic: Magic::from_bytes([0x0B, 0x11, 0x09, 0x07]),
        p2pkh_address_version: 0x6F,
        p2sh_address_version: 0xC4,
        wif_version: 0xEF,
        extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
        bech32_hrp: "tb",
        default_rpc_port: 18332,
    },
)]
#[case::testnet4(
    ChainProfile::Testnet4,
    Params {
        network_magic: Magic::from_bytes([0x1C, 0x16, 0x3F, 0x28]),
        p2pkh_address_version: 0x6F,
        p2sh_address_version: 0xC4,
        wif_version: 0xEF,
        extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
        bech32_hrp: "tb",
        default_rpc_port: 48332,
    },
)]
#[case::signet(
    ChainProfile::Signet,
    Params {
        network_magic: Magic::from_bytes([0x0A, 0x03, 0xCF, 0x40]),
        p2pkh_address_version: 0x6F,
        p2sh_address_version: 0xC4,
        wif_version: 0xEF,
        extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
        bech32_hrp: "tb",
        default_rpc_port: 38332,
    },
)]
#[case::regtest(
    ChainProfile::Regtest,
    Params {
        network_magic: Magic::from_bytes([0xFA, 0xBF, 0xB5, 0xDA]),
        p2pkh_address_version: 0x6F,
        p2sh_address_version: 0xC4,
        wif_version: 0xEF,
        extended_public_key_version: [0x04, 0x35, 0x87, 0xCF],
        extended_private_key_version: [0x04, 0x35, 0x83, 0x94],
        bech32_hrp: "bcrt",
        default_rpc_port: 18443,
    },
)]
#[case::xbt(
    ChainProfile::Xbt,
    // The fork's chaincfg keeps Bitcoin mainnet's identity bytes
    // unchanged (paulscode/btcd-blake2b `chaincfg/params.go`), so the
    // expected table IS the mainnet table.
    Params {
        network_magic: Magic::from_bytes([0xF9, 0xBE, 0xB4, 0xD9]),
        p2pkh_address_version: 0x00,
        p2sh_address_version: 0x05,
        wif_version: 0x80,
        extended_public_key_version: [0x04, 0x88, 0xB2, 0x1E],
        extended_private_key_version: [0x04, 0x88, 0xAD, 0xE4],
        bech32_hrp: "bc",
        default_rpc_port: 8332,
    },
)]
fn params_match_known_good_constants(#[case] profile: ChainProfile, #[case] expected: Params) {
    assert_eq!(profile.params(), expected);
}

#[test]
fn magic_matches_the_engine_for_every_profile() {
    for profile in ChainProfile::iter() {
        assert_eq!(
            profile.params().network_magic.to_bytes(),
            Network::from(profile).magic().to_bytes()
        );
    }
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
        assert_eq!(profile.params().p2pkh_address_version, p2pkh);
        assert_eq!(profile.params().p2sh_address_version, p2sh);
    }
}

#[test]
fn wif_version_matches_the_engine_for_every_profile() {
    // Round trip through the engine's WIF encoding; the first base58check
    // payload byte is the version byte.
    for profile in ChainProfile::iter() {
        let key = PrivateKey::from_slice(&[0x01; 32], Network::from(profile)).unwrap();
        let payload = base58::decode_check(&key.to_wif()).unwrap();
        assert_eq!(payload[0], profile.params().wif_version);
    }
}

#[test]
fn params_are_const_constructible() {
    const MAINNET_PARAMS: Params = ChainProfile::Mainnet.params();
    assert_eq!(MAINNET_PARAMS.bech32_hrp, "bc");
}

#[test]
fn xbt_identity_is_bitcoin_mainnets_by_design() {
    // THE fork's defining fact: paulscode/btcd-blake2b chaincfg/params.go
    // keeps Bitcoin's network magic, base58 version bytes, and bech32 HRP
    // unchanged, so an XBT address is byte-format-identical to a BTC
    // address. Pinned here so a future params edit cannot silently break
    // address-portable wallet workflows across the two chains.
    assert_eq!(ChainProfile::Xbt.params(), ChainProfile::Mainnet.params());
}

#[test]
fn every_profile_has_pairwise_distinct_params() {
    for (index, a) in ChainProfile::iter().enumerate() {
        for b in ChainProfile::iter().skip(index + 1) {
            // XBT is byte-identical to mainnet BY DESIGN (the fork keeps
            // Bitcoin's identity bytes; pinned in the table above and in
            // xbt_identity_is_bitcoin_mainnets_by_design), so exactly that
            // one pair sits outside the distinctness invariant.
            let same_by_design = a == ChainProfile::Mainnet && b == ChainProfile::Xbt;
            if same_by_design {
                assert_eq!(a.params(), b.params());
            } else {
                assert_ne!(
                    a.params(),
                    b.params(),
                    "{a:?} and {b:?} share full identity"
                );
            }
        }
    }
}
