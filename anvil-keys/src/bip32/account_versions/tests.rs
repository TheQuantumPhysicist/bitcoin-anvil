use super::{AccountVersion, AccountVersionError, ExtendedParts, VersionNetwork, reencode};
use crate::bip32::{ExtendedKeyError, XKey, inspect};
use crate::test_util::{random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::bip32::DerivationPath;
use bitcoin::hex::FromHex;
use randomness::Rng as _;
use rstest::rstest;
use std::str::FromStr as _;
use strum::IntoEnumIterator as _;

// The registered version constants, asserted against the registry
// (SLIP-0132 / BIP 84's "Extended Key Version" section) so a typo in
// `bytes()` cannot survive a variant rename: each pinned by its
// canonical string prefix, produced with an independent Python
// base58check reference over the registry's hex.
#[rstest]
#[trace]
fn version_bytes_match_the_registered_prefixes(
    #[values(
        (AccountVersion::Yprv, "yprv"),
        (AccountVersion::Ypub, "ypub"),
        (AccountVersion::Zprv, "zprv"),
        (AccountVersion::Zpub, "zpub"),
        (AccountVersion::Uprv, "uprv"),
        (AccountVersion::Upub, "upub"),
        (AccountVersion::Vprv, "vprv"),
        (AccountVersion::Vpub, "vpub"),
        (AccountVersion::MultisigYprv, "Yprv"),
        (AccountVersion::MultisigYpub, "Ypub"),
        (AccountVersion::MultisigZprv, "Zprv"),
        (AccountVersion::MultisigZpub, "Zpub"),
        (AccountVersion::MultisigUprv, "Uprv"),
        (AccountVersion::MultisigUpub, "Upub"),
        (AccountVersion::MultisigVprv, "Vprv"),
        (AccountVersion::MultisigVpub, "Vpub")
    )]
    vector: (AccountVersion, &str),
) {
    let (version, name) = vector;
    // The prefix a version's bytes produce: base58check of the version
    // followed by 74 zero bytes starts with the version's own prefix.
    let mut payload = version.bytes().to_vec();
    payload.extend_from_slice(&[0u8; 74]);
    let encoding = bitcoin::base58::encode_check(&payload);
    assert!(
        encoding.starts_with(name),
        "version {name:?} bytes {:?} encode to {encoding}",
        version.bytes()
    );
}

// PROVENANCE: the SLIP-0132 test vectors' published account keys (the
// same mnemonic the seed workbench pins, "abandon ... about"; the
// zprv/zpub pair is also bip-0084.mediawiki's own test vector). The
// standard twins below are the same payloads under the BIP 32
// standard versions, cross-computed with an independent Python
// base58check reference; reencode must reproduce the published
// strings exactly.
const XPRV_49_ACCOUNT: &str = "xprv9y7S1RkggDtZnP1RSzJ7PwUR4MUfF66Wz2jGv9TwJM52WLGmnnrQLLzBSTi7rNtBk4SGeQHBj5G4CuQvPXSn58BmhvX9vk6YzcMm37VuNYD";
const XPUB_49_ACCOUNT: &str = "xpub6C6nQwHaWbSrzs5tZ1q7m5R9cPK9eYpNMFesiXsYrgc1P8bvLLAet9JfHjYXKjToD8cBRswJXXbbFpXgwsswVPAZzKMa1jUp2kVkGVUaJa7";
const XPRV_84_ACCOUNT: &str = "xprv9ybY78BftS5UGANki6oSifuQEjkpyAC8ZmBvBNTshQnCBcxnefjHS7buPMkkqhcRzmoGZ5bokx7GuyDAiktd5HemohAU4wV1ZPMDRmLpBMm";
const XPUB_84_ACCOUNT: &str = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";

const PUBLISHED_YPRV: &str = "yprvAHwhK6RbpuS3dgCYHM5jc2ZvEKd7Bi61u9FVhYMpgMSuZS613T1xxQeKTffhrHY79hZ5PsskBjcc6C2V7DrnsMsNaGDaWev3GLRQRgV7hxF";
const PUBLISHED_YPUB: &str = "ypub6Ww3ibxVfGzLrAH1PNcjyAWenMTbbAosGNB6VvmSEgytSER9azLDWCxoJwW7Ke7icmizBMXrzBx9979FfaHxHcrArf3zbeJJJUZPf663zsP";
const PUBLISHED_ZPRV: &str = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
const PUBLISHED_ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";

#[rstest]
#[trace]
fn published_account_vectors_reencode_from_the_standard_keys(
    #[values(
        (XPRV_49_ACCOUNT, AccountVersion::Yprv, PUBLISHED_YPRV),
        (XPUB_49_ACCOUNT, AccountVersion::Ypub, PUBLISHED_YPUB),
        (XPRV_84_ACCOUNT, AccountVersion::Zprv, PUBLISHED_ZPRV),
        (XPUB_84_ACCOUNT, AccountVersion::Zpub, PUBLISHED_ZPUB)
    )]
    vector: (&str, AccountVersion, &str),
) {
    let (source, version, expected) = vector;
    assert_eq!(reencode(source, version).as_deref(), Ok(expected));
}

// The testnet twins of the same published payloads, and the testnet
// cousins they re-encode to (the registry's testnet constants).
// PROVENANCE: base58check is deterministic, so the version-prefix
// substitution's strings ARE the constants' canonical encodings;
// cross-computed with the independent Python reference. A mainnet
// key under a testnet version refuses (the network test below), so
// the sources here are the testnet twins.
const TPRV_49_ACCOUNT: &str = "tprv8fnNnm525ViePCEx7Z9cZb6QNUtsUc8XKaePnZtPnKZWHw1rnAC9r6MdMdsmrkGW7Vy3eVtwtRqrfkxfWjnitBTNEZjTb6pbui7BUmnBBd3";
const TPUB_49_ACCOUNT: &str = "tpubDCUQwB7GDsQKGfGk1CpCxzkWwWQodwKRttFB55vhCbMu8RGdQZ1k2ayVXmdJrER313963TTB4dRdx12JLjjBNpcs3v6shG93ci6A2XiGuJN";
const TPRV_84_ACCOUNT: &str = "tprv8gGUtTW1HhuYrycHNfewtKXPYsB3CgE8uK733ntLBPGfyDhse352wryMJXvQr4zkNDL3ZBDZvJh5NpkuqyEZtLvNLLNmjJD4UV6dsRECvrC";
const TPUB_84_ACCOUNT: &str = "tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz";

#[rstest]
#[trace]
fn testnet_cousins_reencode_the_same_payloads(
    #[values(
        (TPRV_84_ACCOUNT, AccountVersion::Vprv, "vprv9Kw1Vnqqb4zWZZzX3PECJViPtoTw5vD8jY9Ucag6wQ2S5RLL9MQABzHdLwqaqtJbBVZf48QgqdQB9Pz3HN4bUpHa51mcu7r31wDveZokZ6z"),
        (TPUB_84_ACCOUNT, AccountVersion::Vpub, "vpub5YvMuJNjRSYon44z9QmCfdf8SqJRVNvz6m55Qy5iVjZQxDfUgtiQjnc7CC1fAbED2tAGCZRERUfvtn2DstZGU6HMns6dXXH2wujSc2wfi2x"),
        (TPRV_49_ACCOUNT, AccountVersion::Uprv, "uprv8zce6RjwEBG8EVS4wuwEmgBuYT3KRE82EhAcZxnHAKwPM2q62pMiUA1mNqqMrevRX95rPyVWM6CQZ3aEESCjgR8y6uRtB1e6BSApsP5qyCQ"),
        (TPUB_49_ACCOUNT, AccountVersion::Upub, "upub5DbzVwGq4YpRSyWY3wUF8p8e6Usopgqsbv6DNMBtifUNDqAEaMfy1xLFE7fmL1W2zDFmBT9d9YXwbxgznndu6g7mPJGJG12MDaJp6j9WNDJ")
    )]
    vector: (&str, AccountVersion, &str),
) {
    let (source, version, expected) = vector;
    assert_eq!(reencode(source, version).as_deref(), Ok(expected));
}

// Round trips: every registered version encodes and decodes back to
// the identical string over randomized master keys, xprv and xpub
// forms both; the master's network follows the version's.
#[rstest]
#[trace]
fn randomized_round_trips_every_version(#[from(random_seed)] seed: u64) {
    let mut rng = rng_from(seed);
    let secp = bitcoin::secp256k1::Secp256k1::signing_only();
    for version in AccountVersion::iter() {
        let mut seed_material = [0u8; 64];
        rng.fill_bytes(&mut seed_material);
        let network = match version.network() {
            VersionNetwork::Mainnet => bitcoin::Network::Bitcoin,
            VersionNetwork::TestnetFamily => bitcoin::Network::Testnet,
        };
        let master = bitcoin::bip32::Xpriv::new_master(network, &seed_material)
            .expect("a 64-byte seed derives a master");
        let xprv = master.to_string();
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &master).to_string();
        // The private key serializes under a private version, its
        // sibling xpub under the public version (a kind mismatch is
        // the refusal; pinned separately).
        let source = if version.private() { &xprv } else { &xpub };
        let serialized = reencode(source, version).expect("a matching key encodes");
        let decoded = super::decode(&serialized).expect("the encoding decodes");
        assert_eq!(decoded.source_version, version.bytes());
        // The private kind survives byte for byte.
        if version.private() {
            match (decoded.key, super::decode(&xprv).unwrap().key) {
                (XKey::Private(a), XKey::Private(b)) => assert_eq!(a, b),
                _ => panic!("the private kind must survive the round trip"),
            }
        }
    }
}

// Network disagreement: a mainnet version refuses a testnet key and
// the reverse, each naming both sides.
#[rstest]
#[trace]
fn network_mismatch_refuses(
    #[values(
        ("tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m", AccountVersion::Yprv),
        ("tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m", AccountVersion::Zpub),
        ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", AccountVersion::Uprv),
        ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", AccountVersion::Vprv)
    )]
    vector: (&str, AccountVersion),
) {
    let (key, version) = vector;
    let error = reencode(key, version).expect_err("the networks disagree");
    assert!(
        matches!(error, AccountVersionError::NetworkMismatch { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("serializes"));
}

// Kind disagreement: a private version refuses a public key and the
// reverse (the SAME key re-serializes; deriving the sibling is the
// caller's move).
#[rstest]
#[trace]
fn kind_mismatch_refuses(
    #[values(
        ("xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", AccountVersion::Zprv),
        ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", AccountVersion::Ypub)
    )]
    vector: (&str, AccountVersion),
) {
    let (key, version) = vector;
    let error = reencode(key, version).expect_err("the kinds disagree");
    assert!(
        matches!(error, AccountVersionError::KindMismatch { .. }),
        "{error}"
    );
}

// An unknown source version (here Litecoin's Ltub public bytes)
// refuses by name: the network cannot be checked.
#[test]
fn unknown_source_version_refuses() {
    // A valid 78-byte payload: the generator point as the key payload.
    let mut payload = vec![0x01, 0x9d, 0x9c, 0xfe];
    payload.extend_from_slice(&[0u8; 74]);
    payload[45..78].copy_from_slice(
        &<[u8; 33]>::from_hex("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
            .expect("the generator point is hex"),
    );
    let key = bitcoin::base58::encode_check(&payload);
    let error = reencode(&key, AccountVersion::Zprv).expect_err("the version is not Bitcoin's");
    assert!(
        matches!(error, AccountVersionError::UnknownSourceVersion { .. }),
        "{error}"
    );
}

// Path-vs-version agreement: the BIP 49/84/48 purposes and their
// registered families.
#[rstest]
#[trace]
fn path_version_agreement(
    #[values(
        ("m/49'/0'/0'", AccountVersion::Yprv),
        ("m/49'/0'/0'", AccountVersion::Upub),
        ("m/84'/0'/0'", AccountVersion::Zpub),
        ("m/84'/0'/0'", AccountVersion::Vprv),
        ("m/48'/0'/0'/0'", AccountVersion::MultisigYpub),
        ("m/48'/0'/0'/1'", AccountVersion::MultisigZprv),
        ("m/48'/0'/0'/2'", AccountVersion::MultisigZpub),
        ("m/48'/1'/5'/2'", AccountVersion::MultisigVprv)
    )]
    vector: (&str, AccountVersion),
) {
    let (path, version) = vector;
    let parsed = DerivationPath::from_str(path).unwrap();
    super::check_path_version(&parsed, version)
        .unwrap_or_else(|error| panic!("{path} must carry {version}: {error}"));
}

// Path-vs-version mismatches refuse by name.
#[rstest]
#[trace]
fn path_version_mismatch_refuses(
    #[values(
        // an 84' path cannot carry the y family
        ("m/84'/0'/0'", AccountVersion::Yprv),
        // a 49' path cannot carry the z family
        ("m/49'/0'/0'", AccountVersion::Zpub),
        // a 44' path serializes as the standard xprv/xpub only
        ("m/44'/0'/0'", AccountVersion::Zprv),
        // an 86' path likewise
        ("m/86'/0'/0'", AccountVersion::Ypub),
        // a 48' multisig path cannot carry the single-sig families
        ("m/48'/0'/0'/1'", AccountVersion::Zprv),
        ("m/48'/0'/0'/0'", AccountVersion::Yprv)
    )]
    vector: (&str, AccountVersion),
) {
    let (path, version) = vector;
    let parsed = DerivationPath::from_str(path).unwrap();
    let error = super::check_path_version(&parsed, version)
        .expect_err("the path and version name different schemes");
    assert!(
        matches!(error, AccountVersionError::PathVersionMismatch { .. }),
        "{error}"
    );
    assert!(error.to_string().contains(path));
}

// A 48' path without the script-version component refuses with the
// shape sentence (the check cannot pick a family).
#[test]
fn bip48_path_without_script_component_refuses() {
    let parsed = DerivationPath::from_str("m/48'/0'/0'").unwrap();
    let error = super::check_path_version(&parsed, AccountVersion::MultisigZprv)
        .expect_err("the script-version component is missing");
    assert!(error.to_string().contains("script-version component"));
}

// Version-name parsing: exact registry spellings, case included.
#[rstest]
#[trace]
fn version_names_parse(
    #[values(
        ("yprv", AccountVersion::Yprv),
        ("zpub", AccountVersion::Zpub),
        ("upub", AccountVersion::Upub),
        ("vprv", AccountVersion::Vprv),
        ("Ypub", AccountVersion::MultisigYpub),
        ("Zprv", AccountVersion::MultisigZprv)
    )]
    vector: (&str, AccountVersion),
) {
    let (name, expected) = vector;
    let parsed: AccountVersion = name.parse().expect("a registered spelling parses");
    assert_eq!(parsed, expected);
    let rendered = parsed.to_string();
    assert_eq!(rendered, name);
}

#[rstest]
#[case("xprv")]
#[case("Xprv")]
#[case("yPub")]
#[case("standard")]
fn version_names_refuse_unknown_spellings(#[case] name: &str) {
    // The parse is exact-string (strum): the registry's spellings
    // only, case included.
    assert!(name.parse::<AccountVersion>().is_err());
    // The boundary refusal's sentence lists the registered spellings.
    let refusal = AccountVersionError::VersionName {
        provided: name.to_string(),
    };
    let sentence = refusal.to_string();
    assert!(
        sentence.contains("the registered spellings are"),
        "{sentence}"
    );
    assert!(sentence.contains(name), "{sentence}");
}

// The decode side: an account-version string decodes to the same
// parts its standard twin carries (the version is the only
// difference).
#[test]
fn decode_carries_the_parts_across_the_version_change() {
    let standard = super::decode(XPUB_84_ACCOUNT).unwrap();
    let account: ExtendedParts = super::decode(PUBLISHED_ZPUB).unwrap();
    assert_eq!(standard.source_version, [0x04, 0x88, 0xb2, 0x1e]);
    assert_eq!(account.source_version, AccountVersion::Zpub.bytes());
    assert_eq!(standard.depth, account.depth);
    assert_eq!(standard.parent_fingerprint, account.parent_fingerprint);
    assert_eq!(standard.child_number, account.child_number);
    assert_eq!(standard.chain_code, account.chain_code);
    assert_eq!(standard.key, account.key);
}

// The refuse path keeps the underlying parse errors' sentences (the
// boundary renders them verbatim).
#[test]
fn parse_failures_pass_through_named() {
    let error = super::decode("not a key").expect_err("garbage refuses");
    match error {
        AccountVersionError::Key { source } => {
            assert!(matches!(source, ExtendedKeyError::Parse { .. }))
        }
        other => panic!("unexpected: {other}"),
    }
}

// inspect and decode agree on the shared fields for a profile-valid
// key (the two parsers stay one implementation).
#[test]
fn inspect_and_decode_agree() {
    let info = inspect(XPRV_84_ACCOUNT, ChainProfile::Mainnet).expect("the version is mainnet's");
    let decoded = super::decode(XPRV_84_ACCOUNT).unwrap();
    assert_eq!(info.depth, decoded.depth);
    assert_eq!(info.chain_code, decoded.chain_code);
    assert_eq!(info.child_number, decoded.child_number);
    // The XBT profile shares mainnet's version bytes by design.
    assert!(inspect(XPRV_84_ACCOUNT, ChainProfile::Xbt).is_ok());
    // The other profiles' versions differ and refuse.
    assert!(inspect(XPRV_84_ACCOUNT, ChainProfile::Testnet3).is_err());
    assert!(inspect(XPRV_84_ACCOUNT, ChainProfile::Signet).is_err());
}
