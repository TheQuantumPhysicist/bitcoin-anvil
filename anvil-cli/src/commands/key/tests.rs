//! Tests for `anvil key inspect` via direct calls on parsed argument structs.
//! Vectors: the Coinbin key 0x...01 (MIT, (c) 2014 OutCast3k), BIP 32 vector 1
//! master keys, BIP 173 example address. The load-bearing property: no secret
//! bytes ever reach the output.

use super::*;
use crate::cli::{Format, KeyInspectArgs};
use crate::error::CliError;
use crate::test_util::{random_secret, random_seed, rng_from};
use rstest::rstest;
use serde_json::Value;

/// WIF (uncompressed) of the Coinbin key privkey 0x...01, mainnet.
const COINBIN_WIF_UNCOMPRESSED: &str = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";

/// WIF (compressed) of the same key.
const COINBIN_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/// The same key as 64-character private-key hex.
const COINBIN_PRIVKEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000001";

/// Compressed public key of the generator point.
const GENERATOR_PUBKEY_COMPRESSED: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// Uncompressed public key of the generator point.
const GENERATOR_PUBKEY_UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

/// The BIP 32 vector 1 master public key (from the master xprv's secret).
const BIP32_MASTER_PUBKEY: &str =
    "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";

/// BIP 32 vector 1 master xprv (mainnet).
const BIP32_MASTER_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

/// BIP 32 vector 1 master xpub (mainnet).
const BIP32_MASTER_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

fn inspect_args(key: &str, format: Format) -> KeyInspectArgs {
    KeyInspectArgs {
        key: key.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format,
    }
}

#[test]
fn wif_uncompressed_reports_public_chain() {
    let output =
        inspect(inspect_args(COINBIN_WIF_UNCOMPRESSED, Format::Json)).expect("wif inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["input_kind"], "wif");
    assert_eq!(parsed["compressed"], false);
    assert_eq!(parsed["has_secret_material"], true);
    assert_eq!(parsed["pubkey_compressed"], GENERATOR_PUBKEY_COMPRESSED);
    assert_eq!(parsed["pubkey_uncompressed"], GENERATOR_PUBKEY_UNCOMPRESSED);
    assert_eq!(
        parsed["hash160_compressed"],
        "751e76e8199196d454941c45d1b3a323f1433bd6"
    );
    // The BIP 173 example address for the compressed key's hash160.
    assert_eq!(
        parsed["addresses"]["p2wpkh"],
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
    assert_eq!(
        parsed["addresses"]["p2pkh_compressed_key"],
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    );
    assert!(parsed["extended"].is_null());
}

#[test]
fn wif_compressed_carries_the_flag() {
    let output =
        inspect(inspect_args(COINBIN_WIF_COMPRESSED, Format::Human)).expect("wif inspects");
    assert!(output.stdout.contains("input kind: wif"));
    assert!(output.stdout.contains("compressed: yes"));
    assert!(
        output
            .stdout
            .contains("secret material: present, never printed")
    );
}

#[test]
fn privkey_hex_has_no_compression_flag() {
    let output =
        inspect(inspect_args(COINBIN_PRIVKEY_HEX, Format::Json)).expect("privkey hex inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["input_kind"], "privkey_hex");
    assert_eq!(parsed["compressed"], Value::Null);
    // Same key material, same public chain as the WIF form.
    assert_eq!(parsed["pubkey_compressed"], GENERATOR_PUBKEY_COMPRESSED);
    assert_eq!(parsed["has_secret_material"], true);
}

#[test]
fn xprv_reports_bip32_fields_and_derived_pubkey() {
    let output = inspect(inspect_args(BIP32_MASTER_XPRV, Format::Json)).expect("xprv inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["input_kind"], "xprv");
    assert_eq!(parsed["extended"]["depth"], 0);
    assert_eq!(parsed["extended"]["parent_fingerprint"], "00000000");
    assert_eq!(
        parsed["extended"]["chain_code"],
        "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
    );
    assert_eq!(parsed["extended"]["hardened"], false);
    // The BIP 32 vector's master public key, derived from the secret.
    assert_eq!(parsed["extended"]["pubkey"], BIP32_MASTER_PUBKEY);
    assert_eq!(parsed["has_secret_material"], true);
}

#[test]
fn xpub_carries_no_secret() {
    let output = inspect(inspect_args(BIP32_MASTER_XPUB, Format::Json)).expect("xpub inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["input_kind"], "xpub");
    assert_eq!(parsed["has_secret_material"], false);
    assert_eq!(parsed["extended"]["pubkey"], BIP32_MASTER_PUBKEY);
}

#[test]
fn secret_bytes_never_appear_in_any_output() {
    for key in [
        COINBIN_WIF_UNCOMPRESSED,
        COINBIN_PRIVKEY_HEX,
        BIP32_MASTER_XPRV,
    ] {
        let json = inspect(inspect_args(key, Format::Json)).expect("inspects");
        let human = inspect(inspect_args(key, Format::Human)).expect("inspects");
        // The master xprv's secret, the Coinbin secret hex, and the input
        // encodings themselves must be absent from every document.
        assert!(
            !json
                .stdout
                .contains("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
        );
        assert!(!json.stdout.contains(COINBIN_PRIVKEY_HEX));
        assert!(!json.stdout.contains(BIP32_MASTER_XPRV));
        assert!(!human.stdout.contains(COINBIN_PRIVKEY_HEX));
        assert!(!human.stdout.contains(BIP32_MASTER_XPRV));
        let parsed: Value = serde_json::from_str(&json.stdout).expect("valid JSON");
        // No field is even named like a secret.
        assert!(parsed.get("secret").is_none());
        assert!(parsed.get("privkey").is_none());
        assert!(parsed.get("wif").is_none());
    }
}

#[test]
fn unrecognized_input_fails_with_all_three_attempts() {
    let error = inspect(inspect_args("garbage-input", Format::Json))
        .expect_err("unrecognized input must fail");
    match error {
        CliError::Data(message) => {
            let text = format!("{message:#}");
            assert!(text.contains("extended key:"), "{text}");
            assert!(text.contains("WIF:"), "{text}");
            assert!(text.contains("private-key hex:"), "{text}");
        }
        other => panic!("expected data error, got {other:?}"),
    }
}

#[test]
fn wrong_network_wif_is_data_error() {
    // The Coinbin key's testnet WIF checked against mainnet.
    let error = inspect(inspect_args(
        "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx",
        Format::Json,
    ))
    .expect_err("testnet WIF must fail on mainnet");
    assert!(matches!(error, CliError::Data(_)));
}

#[rstest]
#[trace]
fn random_wif_round_trip_reports_derived_pubkey(random_seed: u64) {
    // Every key has a value space: a random secret goes in as WIF, the
    // derived public key must come out, the secret must not.
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let wif = anvil_keys::wif::encode(&secret, true, anvil_chain::ChainProfile::Mainnet);
    let output = inspect(inspect_args(&wif, Format::Json)).expect("wif inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    let expected = anvil_keys::pubkey::from_secret(&secret, true);
    assert_eq!(parsed["pubkey_compressed"], expected.to_string());
    assert_eq!(parsed["input_kind"], "wif");
    assert_eq!(parsed["compressed"], true);
    assert!(
        !output
            .stdout
            .contains(&anvil_keys::wif::privkey_hex(&secret))
    );
}

/// The stdin form resolves through the shared `-` resolver (secrets stay out
/// of argv) and must produce byte-identical output to the argv form.
#[test]
fn stdin_form_matches_argv_form() {
    // What `printf '\n<WIF>\n' | anvil key inspect -` hands the resolver: the
    // key with surrounding whitespace, which `-` trims.
    let from_stdin =
        crate::commands::read_trimmed(&mut format!("\n{COINBIN_WIF_COMPRESSED}\n").as_bytes())
            .expect("stdin read succeeds");
    let via_stdin = inspect(inspect_args(&from_stdin, Format::Json)).expect("stdin form inspects");
    let via_argv =
        inspect(inspect_args(COINBIN_WIF_COMPRESSED, Format::Json)).expect("argv form inspects");
    assert_eq!(via_stdin.stdout, via_argv.stdout);
    // Both forms report the same public material and never the secret.
    assert_eq!(via_stdin.exit_code, via_argv.exit_code);
}

#[test]
fn read_input_uses_non_dash_arguments_verbatim() {
    let resolved =
        crate::commands::read_input(COINBIN_WIF_COMPRESSED).expect("verbatim resolution");
    assert_eq!(resolved, COINBIN_WIF_COMPRESSED);
}
