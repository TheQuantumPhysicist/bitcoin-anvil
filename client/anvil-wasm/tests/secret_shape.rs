//! Native tests of the secret-shape classifier (`key::is_secret_shaped_key`,
//! the row-cell gate's live verdict): published fixtures for every refused
//! class, and the public material that must never classify.

use anvil_chain::ChainProfile;
use anvil_keys::wif;
use anvil_wasm::key::is_secret_shaped_key;
use bitcoin::secp256k1::SecretKey;
use rstest::rstest;

// The published canon:
// - BIP 32 official test vector 1's master xprv and its testnet twin
//   (the same pins anvil-wasm/tests/xkey.rs and persist.rs carry).
// - BIP 39's published vector 1 (trezor's official vector set): twelve
//   "abandon" words ending "about".
// - The canonical secret-key-1 WIF (anvil-keys/src/wif/tests.rs).
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const V1_TESTNET_TPRV: &str = "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m";
const BIP39_VECTOR1_WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SECRET_KEY_1_MAINNET_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/// A WIF of ANY shipped chain classifies: the same secret key's
/// testnet WIF, encoded through the engine's own seam, is refused
/// even though its version byte names no mainnet WIF.
#[test]
fn a_testnet_wif_classifies_through_the_engine_scan() {
    let secret = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let testnet_wif = wif::encode(&secret, true, ChainProfile::Testnet3);
    assert_ne!(testnet_wif, SECRET_KEY_1_MAINNET_WIF);
    assert!(is_secret_shaped_key(&testnet_wif));
    assert!(is_secret_shaped_key(SECRET_KEY_1_MAINNET_WIF));
}

#[rstest]
#[case::the_master_xprv(V1_XPRV, true)]
#[case::the_published_testnet_tprv(V1_TESTNET_TPRV, true)]
#[case::the_bip39_vector(BIP39_VECTOR1_WORDS, true)]
#[case::an_xpub_is_public(
    "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
    false
)]
#[case::a_pubkey_hex_is_public(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    false
)]
#[case::a_sentinel("private-sentinel", false)]
#[case::an_empty_string("", false)]
#[case::a_txid_hex(
    "1111111111111111111111111111111111111111111111111111111111111111",
    false
)]
#[case::twelve_unknown_words_are_no_phrase(
    "one two three four five six seven eight nine ten eleven twelve",
    false
)]
#[case::a_phrase_with_an_unknown_word_is_no_phrase(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword",
    false
)]
fn the_classifier_names_secret_shaped_material(#[case] value: &str, #[case] want: bool) {
    assert_eq!(
        is_secret_shaped_key(value),
        want,
        "the classifier's decision for {:.24}...",
        value
    );
}
