//! Tests for `anvil sign message` via direct calls on parsed argument
//! structs (plus the clap boundary for the key slot). Fixtures: the Coinbin
//! throwaway key (MIT, (c) 2014 OutCast3k; secret scalar 1) and the
//! engine's recoverable-ECDSA round trip as the verification path. Keys are
//! throwaways (spec section 2).

use super::*;
use crate::cli::{Cli, Format, SignMessageArgs};
use crate::commands::read_trimmed;
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_below, random_secret, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::sign_message::{MessageSignature, signed_msg_hash};
use clap::Parser as _;
use randomness::distributions::{Alphanumeric, Distribution};
use rstest::rstest;
use serde_json::Value;

/// The Coinbin key (secret scalar 1) as compressed WIF, mainnet.
const COINBIN_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/// The same key as uncompressed WIF, mainnet.
const COINBIN_WIF_UNCOMPRESSED: &str = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";

/// The same key as testnet WIF (for wrong-network refusals).
const COINBIN_WIF_TESTNET: &str = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";

/// The pinned P2PKH address of the Coinbin key's compressed form (BIP 173
/// era ground truth, also pinned by the `key inspect` tests).
const COINBIN_ADDRESS_COMPRESSED: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";

/// The Coinbin key's secret: scalar 1 (31 zero bytes, then 0x01 -- a
/// throwaway; spec section 2), the key whose WIF forms are pinned above.
fn coinbin_secret() -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[31] = 0x01;
    SecretKey::from_slice(&bytes).expect("scalar 1 is a valid key")
}

fn message_args(message: &str, key: &str, format: Format) -> SignMessageArgs {
    SignMessageArgs {
        message: message.to_owned(),
        profile: ChainProfile::Mainnet,
        key: key.to_owned(),
        format,
    }
}

/// The recovered public key of a signed message must be the signer's key,
/// with the compressed flag the header declared.
fn assert_recovers_pubkey(
    base64_signature: &str,
    message: &str,
    secret: &SecretKey,
    compressed: bool,
) {
    let signature = MessageSignature::from_base64(base64_signature)
        .expect("the command emits Core-format base64");
    let secp = Secp256k1::new();
    let recovered = signature
        .recover_pubkey(&secp, signed_msg_hash(message))
        .expect("a valid compact signature recovers its key");
    assert_eq!(recovered.compressed, compressed);
    assert_eq!(recovered.inner, secret.public_key(&secp));
}

#[test]
fn message_sign_pins_the_address_and_signature_shape() {
    let output = message(message_args(
        "hello offline signing",
        COINBIN_WIF_COMPRESSED,
        Format::Json,
    ))
    .expect("signs");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    // The signing address is the P2PKH address of the compressed key.
    assert_eq!(parsed["address"], COINBIN_ADDRESS_COMPRESSED);
    assert_eq!(parsed["profile"], "Mainnet");
    // The signature is base64 of the 65-byte compact form.
    let signature = parsed["signature"].as_str().expect("signature is a string");
    let bytes = MessageSignature::from_base64(signature)
        .expect("valid Core-format base64")
        .serialize();
    assert_eq!(bytes.len(), 65);
    // Core's convention: the compression flag is bit 2 above the 27 base,
    // so the check is on header - 27, not the raw byte.
    assert_eq!(
        (bytes[0] - 27) & 0x04,
        0x04,
        "compressed WIF sets the header bit"
    );
    // The key material never reaches the output.
    assert!(!output.stdout.contains(COINBIN_WIF_COMPRESSED));
}

#[test]
fn message_signature_is_deterministic_and_recovers_the_key() {
    let first = message(message_args(
        "hello offline signing",
        COINBIN_WIF_COMPRESSED,
        Format::Json,
    ))
    .expect("signs");
    let second = message(message_args(
        "hello offline signing",
        COINBIN_WIF_COMPRESSED,
        Format::Json,
    ))
    .expect("signs");
    // RFC 6979 deterministic nonces: same key and message, same signature.
    assert_eq!(first.stdout, second.stdout);
    let parsed: Value = serde_json::from_str(&first.stdout).expect("valid JSON");
    assert_recovers_pubkey(
        parsed["signature"].as_str().expect("signature is a string"),
        "hello offline signing",
        &coinbin_secret(),
        true,
    );
}

#[test]
fn message_sign_header_follows_the_wif_compression_flag() {
    let compressed = message(message_args(
        "flag test",
        COINBIN_WIF_COMPRESSED,
        Format::Json,
    ))
    .expect("signs");
    let uncompressed = message(message_args(
        "flag test",
        COINBIN_WIF_UNCOMPRESSED,
        Format::Json,
    ))
    .expect("signs");
    let compressed_parsed: Value = serde_json::from_str(&compressed.stdout).expect("valid JSON");
    let uncompressed_parsed: Value =
        serde_json::from_str(&uncompressed.stdout).expect("valid JSON");
    assert_recovers_pubkey(
        compressed_parsed["signature"].as_str().expect("string"),
        "flag test",
        &coinbin_secret(),
        true,
    );
    assert_recovers_pubkey(
        uncompressed_parsed["signature"].as_str().expect("string"),
        "flag test",
        &coinbin_secret(),
        false,
    );
    let compressed_header =
        MessageSignature::from_base64(compressed_parsed["signature"].as_str().expect("string"))
            .expect("base64")
            .serialize()[0];
    let uncompressed_header =
        MessageSignature::from_base64(uncompressed_parsed["signature"].as_str().expect("string"))
            .expect("base64")
            .serialize()[0];
    assert_eq!((compressed_header - 27) & 0x04, 0x04);
    assert_eq!((uncompressed_header - 27) & 0x04, 0);
    // The compression convention changes the signing address (the
    // uncompressed key hashes to a different P2PKH).
    assert_ne!(
        compressed_parsed["address"].as_str().expect("string"),
        uncompressed_parsed["address"].as_str().expect("string")
    );
    // The r/s payload is identical; only the header differs.
    let compressed_bytes =
        MessageSignature::from_base64(compressed_parsed["signature"].as_str().expect("string"))
            .expect("base64")
            .serialize();
    let uncompressed_bytes =
        MessageSignature::from_base64(uncompressed_parsed["signature"].as_str().expect("string"))
            .expect("base64")
            .serialize();
    assert_eq!(uncompressed_bytes[1..], compressed_bytes[1..]);
}

#[test]
fn message_sign_xprv_signs_with_the_compressed_convention() {
    // BIP 32 vector 1 master xprv; extended keys carry compressed public
    // keys by definition.
    let master = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    let output = message(message_args("xprv signing", master, Format::Json)).expect("signs");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    let secret =
        anvil_keys::bip32::inspect(master, ChainProfile::Mainnet).expect("vector xprv inspects");
    let anvil_keys::XKey::Private(secret) = secret.key else {
        panic!("xprv carries a private key");
    };
    assert_recovers_pubkey(
        parsed["signature"].as_str().expect("string"),
        "xprv signing",
        &secret,
        true,
    );
}

#[test]
fn message_sign_key_slot_accepts_only_dash() {
    // A key-looking value in the slot is a usage error (exit 2): there is
    // no argv form for key material at all.
    let error = Cli::try_parse_from([
        "anvil",
        "sign",
        "message",
        "hello",
        "--profile",
        "mainnet",
        COINBIN_WIF_COMPRESSED,
    ])
    .expect_err("a key on argv must not parse");
    assert_eq!(error.exit_code(), 2);
    assert!(error.to_string().contains("no argv form for key material"));

    // The slot is required: omitting it is a usage error too.
    let error = Cli::try_parse_from(["anvil", "sign", "message", "hello", "--profile", "mainnet"])
        .expect_err("the stdin key slot is required");
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn message_sign_wrong_network_wif_is_data_error() {
    let error = message(message_args("hello", COINBIN_WIF_TESTNET, Format::Json))
        .expect_err("a testnet WIF must not sign on mainnet");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("version"), "{error}");
}

#[test]
fn message_sign_stdin_key_path_works_end_to_end() {
    // What `printf '\n<WIF>\n' | anvil sign message <MSG> -` hands the
    // resolver: the same key material signs identically however it entered
    // the function (the clap boundary refuses every argv form but `-`).
    let from_stdin = read_trimmed(&mut format!("\n{COINBIN_WIF_COMPRESSED}\n").as_bytes())
        .expect("stdin read succeeds");
    let via_stdin = message(message_args("hello", &from_stdin, Format::Json)).expect("stdin signs");
    let direct =
        message(message_args("hello", COINBIN_WIF_COMPRESSED, Format::Json)).expect("signs");
    assert_eq!(via_stdin.stdout, direct.stdout);
    assert_eq!(via_stdin.exit_code, direct.exit_code);
}

#[test]
fn message_sign_human_renders_the_same_facts() {
    let human =
        message(message_args("hello", COINBIN_WIF_COMPRESSED, Format::Human)).expect("signs");
    let json = message(message_args("hello", COINBIN_WIF_COMPRESSED, Format::Json)).expect("signs");
    let parsed: Value = serde_json::from_str(&json.stdout).expect("valid JSON");
    assert!(human.stdout.contains(&format!(
        "signature: {}",
        parsed["signature"].as_str().expect("string")
    )));
    assert!(human.stdout.contains(&format!(
        "address: {}",
        parsed["address"].as_str().expect("string")
    )));
    assert!(!human.stdout.contains(COINBIN_WIF_COMPRESSED));
}

/// Randomized round trip: a random key and message sign through the
/// command and recover to the signer's key.
#[rstest]
#[trace]
fn randomized_sign_recover_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let length = random_below(&mut rng, 65);
    let chars: Vec<u8> = (0..length).map(|_| Alphanumeric.sample(&mut rng)).collect();
    let message_text = String::from_utf8(chars).expect("alphanumeric is ascii");
    let wif = anvil_keys::wif::encode(&secret, true, ChainProfile::Mainnet);
    let output = message(message_args(&message_text, &wif, Format::Json)).expect("signs");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_recovers_pubkey(
        parsed["signature"].as_str().expect("string"),
        &message_text,
        &secret,
        true,
    );
}
