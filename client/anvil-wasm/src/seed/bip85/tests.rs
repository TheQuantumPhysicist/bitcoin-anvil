use super::*;
use crate::seed::SeedRefusal;
use rstest::rstest;
use std::str::FromStr as _;

// PROVENANCE NOTES. The vectors below are the published bip-0085 spec
// vectors (fetched to bip-0085.mediawiki, version 2.1.1); the port's
// implementation model (path building, digest layout) followed
// SamSigner's crypto/src/bip85 (MIT licensed), whose test vectors are
// the spec's own. The 15/21-word BIP 39 phrases have no official
// published vectors (the trezor set covers 12/18/24 only); they are
// cross-computed with an independent Python reference implementing
// the spec's words table (BIP 39 mnemonic + PBKDF2-HMAC-SHA512
// checksum), pinned below.

// PROVENANCE: the spec's master (bip-0085's test vectors, "MASTER
// BIP32 ROOT KEY"): the published xprv string.
const MASTER_XPRV: &str = "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";

// The spec's base test cases: the full 64-byte HMAC digest at
// m/83696968'/0'/0' and m/83696968'/0'/1', byte-exact.
#[test]
fn official_base_case_1_digest() {
    let digest = derived_entropy(MASTER_XPRV, 0, &[0]).expect("the derivation succeeds");
    assert_eq!(
        bitcoin::hex::DisplayHex::as_hex(&digest).to_string(),
        "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7"
    );
}

#[test]
fn official_base_case_2_digest() {
    let digest = derived_entropy(MASTER_XPRV, 0, &[1]).expect("the derivation succeeds");
    assert_eq!(
        bitcoin::hex::DisplayHex::as_hex(&digest).to_string(),
        "70c6e3e8ebee8dc4c0dbba66076819bb8c09672527c4277ca8729532ad711872218f826919f6b67218adde99018a6df9095ab2b58d803b5b93ec9802085a690e"
    );
}

// PROVENANCE: the spec's published mnemonic vectors (12, 18, and 24
// words, all at index 0): the DERIVED ENTROPY and the DERIVED BIP39
// MNEMONIC lines, byte-exact.
#[rstest]
#[trace]
fn official_mnemonic_vectors(
    #[values(
        (12u32, "6250b68daf746d12a24d58b4787a714b", "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose"),
        (18u32, "938033ed8b12698449d4bbca3c853c66b293ea1b1ce9d9dc", "near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token"),
        (24u32, "ae131e2312cdc61331542efe0d1077bac5ea803adf24b313a4f0e48e9c51f37f", "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano")
    )]
    vector: (u32, &str, &str),
) {
    let (words, expected_entropy, expected_phrase) = vector;
    let derived = bip85_mnemonic_typed(MASTER_XPRV, words, 0).expect("the spec vector derives");
    assert_eq!(derived.entropy_hex, expected_entropy);
    assert_eq!(derived.words.join(" "), expected_phrase);
    assert_eq!(derived.words.len(), usize::try_from(words).unwrap());
    assert_eq!(derived.path, format!("m/83696968'/39'/0'/{words}'/0'"));
}

// PROVENANCE: no official 15/21-word vectors are published with the
// spec or the trezor BIP 39 test set (it covers 12/18/24 only), so
// the pins below are cross-computed with an independent Python
// reference (HMAC-SHA512 CKD + the BIP 39 English word mapping, the
// reference that reproduces the official 12/18/24 rows and the
// bip39 crate's own vectors): the m/83696968'/39'/0'/{15,21}'/0'
// entropies and phrases.
#[rstest]
#[trace]
fn fifteen_and_twenty_one_word_vectors_from_the_reference(
    #[values(
        (15u32, "04200996b62ec834559877e289ca38825ce360c0", "aerobic able grant hobby uncle boss filter auction tip exact mixed again soda race absorb"),
        (21u32, "54a9d904d174a83535806dd81c86be9fe5d7890cba3aec4d212b28be", "feed excite donkey pepper enhance box stock asset submit tomorrow quick divert frost setup cream elder unable harbor enlist fabric this")
    )]
    vector: (u32, &str, &str),
) {
    let (words, expected_entropy, expected_phrase) = vector;
    let derived =
        bip85_mnemonic_typed(MASTER_XPRV, words, 0).expect("the reference vector derives");
    assert_eq!(derived.entropy_hex, expected_entropy);
    assert_eq!(derived.words.join(" "), expected_phrase);
    assert_eq!(derived.words.len(), usize::try_from(words).unwrap());
}

// The derived phrase is a first-class BIP 39 phrase: it parses with
// its checksum passing (the spec's recursive-keychain property).
#[rstest]
#[trace]
fn derived_phrases_parse_and_checksum(#[values(12u32, 15, 18, 21, 24)] words: u32) {
    let derived =
        bip85_mnemonic_typed(MASTER_XPRV, words, 7).expect("the derivation succeeds at any index");
    let check = crate::seed::mnemonic_check_typed(derived.words.clone());
    assert!(check.valid && check.checksum_ok, "at {words} words");
    assert_eq!(check.word_count, u64::from(words));
}

// PROVENANCE: the spec's WIF vector (m/83696968'/2'/0'): the DERIVED
// ENTROPY (the leading 32 bytes) and the DERIVED WIF.
#[test]
fn official_wif_vector() {
    let derived = bip85_wif_typed(MASTER_XPRV, 0).expect("the spec vector derives");
    assert_eq!(derived.path, "m/83696968'/2'/0'");
    assert_eq!(
        derived.wif,
        "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp"
    );
}

// PROVENANCE: the spec's XPRV vector (m/83696968'/32'/0'): the DERIVED
// ENTROPY (the private-key half, the digest's second 32 bytes) and
// the DERIVED XPRV (a master-form xprv).
#[test]
fn official_xprv_vector() {
    let derived = bip85_xprv_typed(MASTER_XPRV, 0).expect("the spec vector derives");
    assert_eq!(derived.path, "m/83696968'/32'/0'");
    assert_eq!(
        derived.xprv,
        "xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX"
    );
}

// PROVENANCE: the spec's HEX vector (m/83696968'/128169'/64'/0'): the
// DERIVED ENTROPY, 64 bytes hex.
#[test]
fn official_hex_vector() {
    let derived = bip85_hex_typed(MASTER_XPRV, 64, 0).expect("the spec vector derives");
    assert_eq!(derived.path, "m/83696968'/128169'/64'/0'");
    assert_eq!(
        derived.hex,
        "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c"
    );
}

// PROVENANCE: the spec's PWD BASE64 vector (m/83696968'/707764'/21'/0'):
// the DERIVED ENTROPY (all 64 bytes) and the DERIVED PWD (21 chars,
// the base64's first 21).
#[test]
fn official_base64_vector() {
    let derived = bip85_base64_typed(MASTER_XPRV, 21, 0).expect("the spec vector derives");
    assert_eq!(derived.path, "m/83696968'/707764'/21'/0'");
    assert_eq!(derived.password, "dKLoepugzdVJvdL56ogNV");
}

// Other password lengths slice their OWN digest (the pwd_len is a
// path component, so every length derives fresh entropy).
// PROVENANCE: cross-computed with the independent Python reference at
// the same paths.
#[rstest]
#[trace]
fn base64_passwords_slice_their_own_digest(
    #[values(
        (20u32, "RrH7uVI0XlpddCbiuYV+"),
        (40u32, "QEr8C16ZEnfl0jzI/ePJQgerRp7vEzr1mzpaDHsh"),
        (86u32, "CWjr5L/WrSdDTlCK4oOq01Gz6jCmx3feszswVa9Yg+TiecCLZk+DOiTJM/CnNcPFkHZka7suxM0D53RpP0eNRw")
    )]
    vector: (u32, &str),
) {
    let (pwd_len, expected) = vector;
    let derived = bip85_base64_typed(MASTER_XPRV, pwd_len, 0).expect("the derivation succeeds");
    assert_eq!(derived.password, expected);
    // The password never carries base64 padding: '=' can only appear
    // at the encoding's tail, past position 86.
    assert!(!derived.password.contains('='));
}

// Determinism and separation: the same inputs derive the same output;
// a different index, app, or word count derives a different one.
#[rstest]
#[trace]
fn derivations_deterministic_and_separated(#[values(0u32, 1, 42)] index: u32) {
    let first = bip85_hex_typed(MASTER_XPRV, 32, index).expect("the derivation succeeds");
    let again = bip85_hex_typed(MASTER_XPRV, 32, index).expect("the derivation succeeds");
    assert_eq!(first, again);
    let other = bip85_hex_typed(MASTER_XPRV, 32, index + 1).expect("the derivation succeeds");
    assert_ne!(first.hex, other.hex, "indexes separate");
    let mnemonic_app =
        bip85_mnemonic_typed(MASTER_XPRV, 24, index).expect("the derivation succeeds");
    assert_ne!(first.hex, mnemonic_app.entropy_hex, "apps separate");
}

// A testnet-family master (a tprv) derives its own tree, and the
// key-shaped apps emit the test set's encodings (the input master's
// network decides the version bytes, per the spec's TPRV note).
#[test]
fn testnet_master_emits_test_set_encodings() {
    // The BIP 32 test vector 1 master's tprv twin (anvil-keys' bip32
    // tests pin the pair; different payload from the BIP-85 spec's
    // master above).
    let tprv = "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m";
    let wif = bip85_wif_typed(tprv, 0).expect("the derivation succeeds");
    assert!(
        wif.wif.starts_with('c') && wif.wif.len() == 52,
        "a testnet-family master emits test-set WIFs: {}",
        wif.wif
    );
    let xprv = bip85_xprv_typed(tprv, 0).expect("the derivation succeeds");
    assert!(
        xprv.xprv.starts_with("tprv"),
        "a testnet-family master emits tprv: {}",
        xprv.xprv
    );
    // Different masters (different payloads) derive different trees.
    let hex_mainnet = bip85_hex_typed(MASTER_XPRV, 16, 0).expect("the derivation succeeds");
    let hex_testnet = bip85_hex_typed(tprv, 16, 0).expect("the derivation succeeds");
    assert_ne!(hex_mainnet.hex, hex_testnet.hex);
}

// A child xprv (depth > 0) refuses as the BIP-85 master: the paths
// are absolute over the master root key.
#[test]
fn child_key_as_master_refuses() {
    let path = DerivationPath::from_str("m/0'").expect("a valid BIP 32 path");
    let child = anvil_sign::derive_xprv(MASTER_XPRV, &path)
        .expect("the master derives children")
        .to_string();
    let error = bip85_wif_typed(&child, 0).expect_err("a child key refuses as the master");
    assert!(
        matches!(error, SeedRefusal::Bip85MasterKey { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("depth"), "{error}");
}

#[test]
fn garbage_master_refuses() {
    let error = bip85_hex_typed("not a key", 16, 0).expect_err("garbage refuses");
    assert!(
        matches!(error, SeedRefusal::Bip85MasterKey { .. }),
        "{error}"
    );
}

// The length refusals: the spec's bounds, each named.
#[rstest]
#[case(0)]
#[case(15)]
#[case(65)]
#[case(u32::MAX)]
fn hex_lengths_outside_16_to_64_refuse(#[case] num_bytes: u32) {
    let error = bip85_hex_typed(MASTER_XPRV, num_bytes, 0)
        .expect_err("the length is outside the spec's bounds");
    assert!(
        matches!(error, SeedRefusal::Bip85HexLength { provided } if provided == num_bytes),
        "{error}"
    );
}

#[rstest]
#[case(0)]
#[case(19)]
#[case(87)]
#[case(u32::MAX)]
fn password_lengths_outside_20_to_86_refuse(#[case] pwd_len: u32) {
    let error = bip85_base64_typed(MASTER_XPRV, pwd_len, 0)
        .expect_err("the length is outside the spec's bounds");
    assert!(
        matches!(error, SeedRefusal::Bip85PasswordLength { provided } if provided == pwd_len),
        "{error}"
    );
}

#[rstest]
#[case(0)]
#[case(11)]
#[case(13)]
#[case(25)]
#[case(u32::MAX)]
fn word_counts_outside_the_table_refuse(#[case] words: u32) {
    let error = bip85_mnemonic_typed(MASTER_XPRV, words, 0)
        .expect_err("the count is outside the spec's words table");
    assert!(
        matches!(error, SeedRefusal::Bip85WordCount { provided } if provided == words),
        "{error}"
    );
}

#[test]
fn invalid_parameters_never_preview_child_zero() {
    for index in ["", "2147483648", "4294967296", "-1"] {
        assert_eq!(
            resolve_parameters("wif", index, "", "", ""),
            Err(InvalidParameter::Index)
        );
    }
    assert_eq!(
        resolve_parameters("wif", "0", "", "", ""),
        Ok((Bip85App::Wif, 0))
    );
    assert_eq!(
        resolve_parameters("mnemonic", "0", "13", "", ""),
        Err(InvalidParameter::Words)
    );
    assert_eq!(
        resolve_parameters("hex", "0", "", "65", ""),
        Err(InvalidParameter::Bytes)
    );
    assert_eq!(
        resolve_parameters("base64", "0", "", "", ""),
        Err(InvalidParameter::PasswordLength)
    );
    assert_eq!(
        resolve_parameters("unknown", "0", "", "", ""),
        Err(InvalidParameter::Application)
    );
}

#[test]
fn hardened_bit_index_refuses() {
    let error = bip85_wif_typed(MASTER_XPRV, 0x8000_0000).expect_err("the index refuses");
    assert!(
        matches!(error, SeedRefusal::Bip85Index { index: 0x8000_0000 }),
        "{error}"
    );
    let last =
        bip85_wif_typed(MASTER_XPRV, 0x7FFF_FFFF).expect("the last valid hardened index derives");
    assert!(
        last.wif.starts_with('K') || last.wif.starts_with('L'),
        "a compressed mainnet WIF: {}",
        last.wif
    );
}

// The UI's live preview line composes through the same path builders
// the doors derive at (the audit's untested claim, pinned): for every
// application, the preview path EQUALS the door's returned path.
#[rstest]
#[trace]
fn preview_paths_equal_the_doors(#[values(0u32, 42)] index: u32) {
    let cases = [
        (
            Bip85App::Mnemonic { words: 12 },
            bip85_mnemonic_typed(MASTER_XPRV, 12, index)
                .expect("the mnemonic door derives")
                .path,
        ),
        (
            Bip85App::Hex { num_bytes: 64 },
            bip85_hex_typed(MASTER_XPRV, 64, index)
                .expect("the hex door derives")
                .path,
        ),
        (
            Bip85App::Wif,
            bip85_wif_typed(MASTER_XPRV, index)
                .expect("the WIF door derives")
                .path,
        ),
        (
            Bip85App::Xprv,
            bip85_xprv_typed(MASTER_XPRV, index)
                .expect("the xprv door derives")
                .path,
        ),
        (
            Bip85App::Base64 { pwd_len: 20 },
            bip85_base64_typed(MASTER_XPRV, 20, index)
                .expect("the base64 door derives")
                .path,
        ),
    ];
    for (app, door_path) in cases {
        assert_eq!(bip85_preview_path(app, index), door_path, "{app:?}");
    }
    // The spec's purpose constant names every path's root.
    assert!(bip85_preview_path(Bip85App::Wif, index).starts_with("m/83696968'/"));
}
