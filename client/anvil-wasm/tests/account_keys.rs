//! Native tests of the account-level version serialization door (the
//! BIP 49/84 y/z prefixes and the SLIP-0132 multisig registry): the
//! published vector keys re-serialize under their versions, the
//! refusals name both sides, and every round trip is exact.

use anvil_keys::AccountVersionError;
use anvil_wasm::key::account_key_serialize_typed;
use rstest::rstest;

// PROVENANCE: the SLIP-0132 test vectors' published account keys (the
// seed workbench's mnemonic, "abandon ... about"; the zprv/zpub pair
// is also bip-0084.mediawiki's own vector) and their standard twins,
// cross-computed with an independent Python base58check reference.
const XPRV_84_ACCOUNT: &str = "xprv9ybY78BftS5UGANki6oSifuQEjkpyAC8ZmBvBNTshQnCBcxnefjHS7buPMkkqhcRzmoGZ5bokx7GuyDAiktd5HemohAU4wV1ZPMDRmLpBMm";
const XPUB_84_ACCOUNT: &str = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
const PUBLISHED_ZPRV: &str = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
const PUBLISHED_ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const PUBLISHED_YPUB: &str = "ypub6XR9pJPUsVBFKweLeV85HtwdxjjmKEuUr6djm9mNdkh47X7ASsD6byaXFotRAKByFoWgSzCuoTjaYdrv2yoJroLAPtBuHFjVm5vNmhyNehE";

#[rstest]
#[trace]
fn published_vectors_serialize_through_the_door(
    #[values(
        (XPRV_84_ACCOUNT, "zprv", "m/84'/0'/0'", PUBLISHED_ZPRV),
        (XPUB_84_ACCOUNT, "zpub", "m/84'/0'/0'", PUBLISHED_ZPUB)
    )]
    vector: (&str, &str, &str, &str),
) {
    let (key, version, path, expected) = vector;
    let serialized =
        account_key_serialize_typed(key, version, path).expect("the published vector serializes");
    assert_eq!(serialized.key, expected);
    assert_eq!(serialized.version, version);
    assert_eq!(serialized.path, path);
}

// The BIP 49 family: the same account node's ypub (the published
// vector above is cross-computed with the Python reference).
#[test]
fn the_ypub_vector_serializes_through_the_door() {
    let serialized = account_key_serialize_typed(XPUB_84_ACCOUNT, "ypub", "m/49'/0'/0'")
        .expect("the published vector serializes");
    assert_eq!(serialized.key, PUBLISHED_YPUB);
    assert_eq!(serialized.version, "ypub");
}

// The same extended key under BOTH single-sig families: the door
// serializes whatever the version names, the path check permitting.
#[test]
fn the_same_key_serializes_under_each_family() {
    let zprv = account_key_serialize_typed(XPRV_84_ACCOUNT, "zprv", "m/84'/0'/0'")
        .expect("zprv")
        .key;
    let zpub = account_key_serialize_typed(XPUB_84_ACCOUNT, "zpub", "m/84'/0'/0'")
        .expect("zpub")
        .key;
    assert_eq!(zprv, PUBLISHED_ZPRV);
    assert_eq!(zpub, PUBLISHED_ZPUB);
    // A private source key under a PUBLIC version refuses: the door
    // re-serializes the SAME key's bytes, it does not derive the
    // watch-only twin (that is the key module's inspect door's job).
    let error = account_key_serialize_typed(XPRV_84_ACCOUNT, "zpub", "m/84'/0'/0'")
        .expect_err("the kinds disagree");
    assert!(
        matches!(error, AccountVersionError::KindMismatch { .. }),
        "{error}"
    );
}

#[rstest]
#[case("xprv")]
#[case("Ypub ")]
#[case("zpub!")]
fn unknown_version_names_refuse(#[case] version: &str) {
    let error = account_key_serialize_typed(XPRV_84_ACCOUNT, version, "m/84'/0'/0'")
        .expect_err("an unregistered spelling refuses");
    assert!(
        matches!(error, AccountVersionError::VersionName { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("the registered spellings are"));
}

#[rstest]
#[case(XPUB_84_ACCOUNT, "zprv", "m/84'/0'/0'")] // a private version for an xpub
#[case(XPUB_84_ACCOUNT, "yprv", "m/49'/0'/0'")] // a public key under a private version
fn kind_mismatches_refuse(#[case] key: &str, #[case] version: &str, #[case] path: &str) {
    let error = account_key_serialize_typed(key, version, path).expect_err("the kinds disagree");
    assert!(
        matches!(error, AccountVersionError::KindMismatch { .. }),
        "{error}"
    );
}

#[rstest]
#[case(
    "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m",
    "zprv",
    "m/84'/0'/0'"
)]
#[case(XPRV_84_ACCOUNT, "vprv", "m/84'/0'/0'")]
fn network_mismatches_refuse(#[case] key: &str, #[case] version: &str, #[case] path: &str) {
    let error = account_key_serialize_typed(key, version, path).expect_err("the networks disagree");
    assert!(
        matches!(error, AccountVersionError::NetworkMismatch { .. }),
        "{error}"
    );
    // The sentence names both sides.
    assert!(error.to_string().contains("serializes"));
}

#[rstest]
#[case(XPRV_84_ACCOUNT, "zprv", "m/49'/0'/0'")] // a 49' path under the z family
#[case(XPRV_84_ACCOUNT, "zprv", "m/44'/0'/0'")] // a 44' path (xprv/xpub only)
#[case(XPRV_84_ACCOUNT, "zprv", "m/86'/0'/0'")] // an 86' path
#[case(XPRV_84_ACCOUNT, "zprv", "m/48'/0'/0'/1'")] // a 48' path under single-sig z
fn path_version_mismatches_refuse(#[case] key: &str, #[case] version: &str, #[case] path: &str) {
    let error = account_key_serialize_typed(key, version, path)
        .expect_err("the path and version name different schemes");
    assert!(
        matches!(error, AccountVersionError::PathVersionMismatch { .. }),
        "{error}"
    );
    assert!(error.to_string().contains(path), "{error}");
}

#[rstest]
#[case(XPRV_84_ACCOUNT, "zprv", "m/48'/0'/0'/1'")] // the multisig 48' path under the single-sig z family
#[case(XPRV_84_ACCOUNT, "Zprv", "m/84'/0'/0'")] // the multisig version on a single-sig path
fn cross_registry_mismatches_refuse(#[case] key: &str, #[case] version: &str, #[case] path: &str) {
    let error = account_key_serialize_typed(key, version, path)
        .expect_err("the registry families do not mix");
    assert!(
        matches!(error, AccountVersionError::PathVersionMismatch { .. }),
        "{error}"
    );
}

#[rstest]
#[case(XPRV_84_ACCOUNT, "zprv", "m")] // the bare master carries no purpose
#[case(XPRV_84_ACCOUNT, "zprv", "no root")]
#[case(XPRV_84_ACCOUNT, "zprv", "m/84'/x'/0'")]
fn malformed_paths_refuse(#[case] key: &str, #[case] version: &str, #[case] path: &str) {
    let error = account_key_serialize_typed(key, version, path).expect_err("{path:?} refuses");
    assert!(
        matches!(
            error,
            AccountVersionError::PathShape { .. } | AccountVersionError::PathVersionMismatch { .. }
        ),
        "{error}"
    );
}

#[test]
fn garbage_keys_refuse() {
    let error =
        account_key_serialize_typed("garbage", "zprv", "m/84'/0'/0'").expect_err("garbage refuses");
    assert!(matches!(error, AccountVersionError::Key { .. }), "{error}");
}
