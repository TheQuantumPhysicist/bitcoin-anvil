//! Tests for `anvil key inspect` and `anvil key decompress` via direct calls
//! on parsed argument structs.
//! Vectors: the Coinbin key 0x...01 (MIT, (c) 2014 OutCast3k), BIP 32 vector 1
//! master keys, BIP 173 example address. The load-bearing property: no secret
//! bytes ever reach the output.

use super::*;
use crate::cli::{Cli, Format, KeyDecompressArgs, KeyDeriveArgs, KeyInspectArgs};
use crate::error::CliError;
use crate::test_util::{random_below, random_secret, random_seed, rng_from};
use bitcoin::Network;
use bitcoin::bip32::{ChildNumber, Xpriv};
use clap::Parser as _;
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

/// BIP 32 vector 1, the m/0'/1/2'/2/1000000000 node (published chain).
const BIP32_V1_LEAF_XPRV: &str = "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76";

fn derive_args(xprv: &str, path: &str, format: Format) -> KeyDeriveArgs {
    KeyDeriveArgs {
        xprv: xprv.to_owned(),
        path: path.to_owned(),
        format,
    }
}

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

/// BIP 32 vector 1: the derived leaf xprv is the published chain value, and
/// the fingerprints are the first 4 bytes of HASH160 of the published
/// public keys (child 022a4714... -> d69aa102, parent m/0'/1/2'/2
/// 02e84450... -> d880d7d8; computed independently of the CLI).
#[test]
fn derive_pins_bip32_vector1_leaf() {
    let output = derive(derive_args(
        BIP32_MASTER_XPRV,
        "m/0'/1/2'/2/1000000000",
        Format::Json,
    ))
    .expect("derives");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["xprv"], BIP32_V1_LEAF_XPRV);
    assert_eq!(parsed["fingerprint"], "d69aa102");
    assert_eq!(parsed["parent_fingerprint"], "d880d7d8");
}

#[test]
fn derive_human_renders_the_same_facts() {
    let output = derive(derive_args(
        BIP32_MASTER_XPRV,
        "m/0'/1/2'/2/1000000000",
        Format::Human,
    ))
    .expect("derives");
    assert!(
        output
            .stdout
            .contains(&format!("xprv: {BIP32_V1_LEAF_XPRV}"))
    );
    assert!(output.stdout.contains("fingerprint: d69aa102"));
    assert!(output.stdout.contains("parent fingerprint: d880d7d8"));
}

/// The stdout carries secret key material BY DESIGN (the command derives
/// keys for CLI composition): the derived child xprv is present in every
/// output form. Pinned here so a future "fix" that strips it is a
/// deliberate decision, not a silent one.
#[test]
fn derive_output_carries_the_secret_xprv_by_design() {
    for format in [Format::Json, Format::Human] {
        let output = derive(derive_args(BIP32_MASTER_XPRV, "m/0'", format)).expect("derives");
        assert!(output.stdout.contains("xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"));
    }
}

/// The stdin form resolves through the shared `-` resolver; the argv form
/// for key material no longer exists (the slot refuses every value but
/// `-`, exit 2).
#[test]
fn derive_stdin_path_matches_direct_derivation() {
    let from_stdin =
        crate::commands::read_trimmed(&mut format!("\n{BIP32_MASTER_XPRV}\n").as_bytes())
            .expect("stdin read succeeds");
    let via_stdin = derive(derive_args(
        &from_stdin,
        "m/0'/1/2'/2/1000000000",
        Format::Json,
    ))
    .expect("stdin form derives");
    let direct = derive(derive_args(
        BIP32_MASTER_XPRV,
        "m/0'/1/2'/2/1000000000",
        Format::Json,
    ))
    .expect("derives");
    assert_eq!(via_stdin.stdout, direct.stdout);
}

/// A malformed path string is a data error (exit 3): content-level
/// validation, like txids and hex. The pin lives here because the exit
/// classification is the CLI's contract.
#[test]
fn derive_bad_path_is_data_error() {
    let error = derive(derive_args(BIP32_MASTER_XPRV, "m/not-a-step", Format::Json))
        .expect_err("malformed path must fail");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

/// A missing --path flag is a usage error (exit 2): argument shape, clap's
/// domain. The key slot carries `-` so the slot parser is not the error
/// that fires.
#[test]
fn derive_missing_path_flag_is_usage_error() {
    let error =
        Cli::try_parse_from(["anvil", "key", "derive", "-"]).expect_err("--path is required");
    assert_eq!(error.exit_code(), 2);
    assert!(!error.to_string().contains("no argv form for key material"));
}

/// Both key subcommands' key slots accept only `-`: there is no argv form
/// for key material at all (spec section 18). A key-looking value in the
/// slot is a usage error (exit 2) carrying the explanation.
#[test]
fn key_slots_accept_only_dash() {
    for argv in [
        vec![
            "anvil",
            "key",
            "inspect",
            COINBIN_WIF_COMPRESSED,
            "--profile",
            "mainnet",
        ],
        vec![
            "anvil",
            "key",
            "derive",
            BIP32_MASTER_XPRV,
            "--path",
            "m/0'",
        ],
    ] {
        let error = Cli::try_parse_from(argv).expect_err("a key on argv must not parse");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("no argv form for key material"));
    }
}

/// An xpub names no spendable key: refused with a data error naming the
/// defect (the engine's unknown-version failure for an xpub string).
#[test]
fn derive_xpub_is_data_error() {
    let error = derive(derive_args(BIP32_MASTER_XPUB, "m/0'", Format::Json))
        .expect_err("an xpub cannot derive private children");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

/// Randomized: a random master key and a random short path derive through
/// the command to exactly what anvil-sign's engine derivation produces.
#[rstest]
#[trace]
fn randomized_cli_derive_matches_engine(random_seed: u64) {
    use randomness::distributions::Distribution as _;
    use randomness::distributions::StandardUniform;
    let mut rng = rng_from(random_seed);
    let seed: [u8; 16] = core::array::from_fn(|_| StandardUniform.sample(&mut rng));
    let master = Xpriv::new_master(Network::Bitcoin, &seed).expect("random seed derives");
    let steps: Vec<ChildNumber> = (0..random_below(&mut rng, 4))
        .map(|_| {
            let index = random_below(&mut rng, 0x100);
            if index.is_multiple_of(2) {
                ChildNumber::from_hardened_idx(u32::try_from(index).expect("small index"))
                    .expect("index is below 2^31")
            } else {
                ChildNumber::from(u32::try_from(index).expect("small index"))
            }
        })
        .collect();
    let path = bitcoin::bip32::DerivationPath::from(steps);
    let path_string = path.to_string();
    let output =
        derive(derive_args(&master.to_string(), &path_string, Format::Json)).expect("derives");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    let engine = anvil_sign::derive_xprv(&master.to_string(), &path).expect("engine derives");
    assert_eq!(parsed["xprv"], engine.to_string());
}

/// The Coinbin pubkey-decompress fixture case (demo/fixtures/
/// pubkey-decompress/compressed-to-uncompressed.json;
/// `coinjs.pubkeydecompress`, MIT (c) 2014 OutCast3k, commit cda4559).
const COINBIN_DECOMPRESS_INPUT: &str =
    "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820";
const COINBIN_DECOMPRESS_EXPECTED: &str = "043a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820f2668c876be4a49aa4de5241a9f6edc967541042cf70e8eaa14aa488926c0806";

/// A 33-byte serialization whose x-coordinate lies beyond the field prime
/// (2^256 - 977 > secp256k1's p), so it is not a curve point.
const NOT_A_CURVE_POINT: &str =
    "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";

fn decompress_args(pubkey: &str, format: Format) -> KeyDecompressArgs {
    KeyDecompressArgs {
        pubkey: pubkey.to_owned(),
        format,
    }
}

#[test]
fn decompress_matches_the_coinbin_fixture_form() {
    let output = decompress(decompress_args(COINBIN_DECOMPRESS_INPUT, Format::Json))
        .expect("fixture key decompresses");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["pubkey_uncompressed"], COINBIN_DECOMPRESS_EXPECTED);
    // The human render carries the same single fact.
    let human = decompress(decompress_args(COINBIN_DECOMPRESS_INPUT, Format::Human))
        .expect("fixture key decompresses");
    assert!(human.stdout.contains(&format!(
        "pubkey (uncompressed): {COINBIN_DECOMPRESS_EXPECTED}"
    )));
}

#[test]
fn decompress_matches_the_published_generator_pair() {
    // BIP 32 vector 1 master public key: the published compressed/uncompressed
    // serialization pair.
    let output = decompress(decompress_args(GENERATOR_PUBKEY_COMPRESSED, Format::Json))
        .expect("generator key decompresses");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["pubkey_uncompressed"], GENERATOR_PUBKEY_UNCOMPRESSED);
}

#[test]
fn decompress_is_idempotent_on_uncompressed_input() {
    let output = decompress(decompress_args(GENERATOR_PUBKEY_UNCOMPRESSED, Format::Json))
        .expect("uncompressed key decompresses");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["pubkey_uncompressed"], GENERATOR_PUBKEY_UNCOMPRESSED);
}

#[rstest]
#[case::bad_hex("zz")]
#[case::wrong_length("02ab")]
#[case::not_a_curve_point(NOT_A_CURVE_POINT)]
fn decompress_malformed_keys_are_data_errors(#[case] input: &str) {
    let error = decompress(decompress_args(input, Format::Json))
        .expect_err("malformed key material must fail");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}
