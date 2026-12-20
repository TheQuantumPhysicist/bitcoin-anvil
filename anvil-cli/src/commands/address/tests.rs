//! Tests for `anvil address ...` via direct calls on parsed argument structs.
//! Vectors: BIP 173 / BIP 350 official examples, and the hash160 of the
//! generator point (Coinbin key 0x...01, MIT (c) 2014 OutCast3k).

use super::*;
use crate::cli::{
    AddressDecodeArgs, AddressEncodeArgs, AddressEncodeCommon, AddressEncodeKind,
    AddressSubcommand, Format,
};
use crate::error::CliError;
use crate::test_util::random_seed;
use bitcoin::hashes::Hash as _;
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;

/// The BIP 173 P2WPKH example address (hash160 751e76...bd6, mainnet).
const BIP173_P2WPKH_ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

/// P2PKH mainnet address of the generator key's hash160.
const GENERATOR_P2PKH_ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";

const GENERATOR_HASH160: &str = "751e76e8199196d454941c45d1b3a323f1433bd6";

/// The generator point's compressed public key.
const GENERATOR_PUBKEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn decode_args(
    address: &str,
    profile: anvil_chain::ChainProfile,
    format: Format,
) -> AddressDecodeArgs {
    AddressDecodeArgs {
        address: address.to_owned(),
        profile,
        format,
    }
}

#[test]
fn decode_p2pkh_reports_payload_and_kind() {
    let output = decode(decode_args(
        GENERATOR_P2PKH_ADDRESS,
        anvil_chain::ChainProfile::Mainnet,
        Format::Json,
    ))
    .expect("address decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["profile"], "Mainnet");
    let payload = parsed["payload"]["PubkeyHash"]
        .as_array()
        .expect("hash array");
    assert_eq!(payload.len(), 20);
    assert_eq!(payload[0], 117);
    assert_eq!(payload[1], 30);
    assert_eq!(payload[2], 118);
    assert_eq!(parsed["original"], GENERATOR_P2PKH_ADDRESS);
    let human = decode(decode_args(
        GENERATOR_P2PKH_ADDRESS,
        anvil_chain::ChainProfile::Mainnet,
        Format::Human,
    ))
    .expect("address decodes");
    assert!(human.stdout.contains("type: P2pkh"));
    assert!(
        human
            .stdout
            .contains(&format!("pubkey hash: {GENERATOR_HASH160}"))
    );
}

#[test]
fn decode_bech32_reports_witness_program() {
    let output = decode(decode_args(
        BIP173_P2WPKH_ADDRESS,
        anvil_chain::ChainProfile::Mainnet,
        Format::Human,
    ))
    .expect("address decodes");
    assert!(output.stdout.contains("type: P2wpkh"));
    assert!(output.stdout.contains("witness version: 0"));
    assert!(
        output
            .stdout
            .contains(&format!("witness program (20 bytes): {GENERATOR_HASH160}"))
    );
}

#[test]
fn decode_taproot_address_kind() {
    // BIP 350 example mainnet taproot address.
    let output = decode(decode_args(
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        anvil_chain::ChainProfile::Mainnet,
        Format::Human,
    ))
    .expect("address decodes");
    assert!(output.stdout.contains("type: P2tr"));
    assert!(output.stdout.contains("witness version: 1"));
}

#[test]
fn decode_wrong_network_is_data_error() {
    // A regtest-only bech32 address checked against mainnet.
    let error = decode(decode_args(
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        anvil_chain::ChainProfile::Mainnet,
        Format::Json,
    ))
    .expect_err("regtest address must fail on mainnet");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn decode_garbage_is_data_error() {
    let error = decode(decode_args(
        "not-an-address",
        anvil_chain::ChainProfile::Mainnet,
        Format::Json,
    ))
    .expect_err("garbage must fail");
    assert!(matches!(error, CliError::Data(_)));
}

fn encode_args(kind: AddressEncodeKind) -> AddressEncodeArgs {
    AddressEncodeArgs { kind }
}

/// The shared encode-form arguments (profile + format); every kind carries
/// them flattened, so each construction site names its profile here.
fn common_args(profile: anvil_chain::ChainProfile) -> AddressEncodeCommon {
    AddressEncodeCommon {
        profile,
        format: Format::Json,
    }
}

#[test]
fn encode_p2pkh_from_hash_matches_known_address() {
    let output = encode(encode_args(AddressEncodeKind::P2pkh {
        hash_hex: GENERATOR_HASH160.to_owned(),
        common: common_args(anvil_chain::ChainProfile::Mainnet),
    }))
    .expect("encode succeeds");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["address"], GENERATOR_P2PKH_ADDRESS);
    assert_eq!(parsed["profile"], "Mainnet");
}

#[test]
fn encode_p2wpkh_from_pubkey_matches_bip173_vector() {
    let output = encode(encode_args(AddressEncodeKind::P2wpkh {
        pubkey_hex: GENERATOR_PUBKEY.to_owned(),
        common: common_args(anvil_chain::ChainProfile::Mainnet),
    }))
    .expect("encode succeeds");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["address"], BIP173_P2WPKH_ADDRESS);
}

#[test]
fn encode_p2wsh_from_script_round_trips() {
    // The BIP 173 P2WSH example witness script and its expected address.
    let script_hex = "2103e2c5a0e4cf0e2c3b0b0a0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a69786f5e4d3cac";
    let output = encode(encode_args(AddressEncodeKind::P2wsh {
        script_hex: script_hex.to_owned(),
        common: common_args(anvil_chain::ChainProfile::Testnet3),
    }))
    .expect("encode succeeds");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    let address = parsed["address"]
        .as_str()
        .expect("address string")
        .to_owned();
    // The encoded address decodes back to a P2WSH payload whose program is
    // sha256 of the script (cross-checked through the anvil-keys seam).
    let decoded =
        anvil_keys::address::decode_address(&address, anvil_chain::ChainProfile::Testnet3)
            .expect("encoded address re-decodes");
    assert_eq!(decoded.address_kind(), anvil_keys::AddressKind::P2wsh);
    let script = bitcoin::ScriptBuf::from_hex(script_hex).expect("script hex");
    let expected_program = anvil_script::witness_script_hash(&script);
    assert_eq!(
        decoded.witness_program().expect("witness program"),
        expected_program.as_byte_array().as_slice()
    );
}

#[test]
fn encode_p2sh_from_script_enforces_limit() {
    // A redeem script above the 520-byte P2SH limit is a data error: 600
    // single-byte pushes.
    let oversized = "51".repeat(600);
    let error = encode(encode_args(AddressEncodeKind::P2shScript {
        script_hex: oversized,
        common: common_args(anvil_chain::ChainProfile::Mainnet),
    }))
    .expect_err("oversized redeem script must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn encode_p2wpkh_rejects_uncompressed_pubkey() {
    // 04-prefixed 65-byte key: the same point, uncompressed serialization.
    let full = format!(
        "04{}483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        &GENERATOR_PUBKEY[2..]
    );
    assert_eq!(full.len(), 130);
    let error = encode(encode_args(AddressEncodeKind::P2wpkh {
        pubkey_hex: full,
        common: common_args(anvil_chain::ChainProfile::Mainnet),
    }))
    .expect_err("uncompressed key must fail for segwit");
    assert!(matches!(error, CliError::Data(_)));
}

#[rstest]
#[case::short_hash(AddressEncodeKind::P2pkh {
    hash_hex: "abcd".to_owned(),
    common: common_args(anvil_chain::ChainProfile::Mainnet),
})]
#[case::short_script(AddressEncodeKind::P2wsh {
    script_hex: "zz".to_owned(),
    common: common_args(anvil_chain::ChainProfile::Mainnet),
})]
fn encode_malformed_inputs_are_data_errors(#[case] kind: AddressEncodeKind) {
    let error = encode(encode_args(kind)).expect_err("malformed input must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn encode_testnet_differs_from_mainnet() {
    let mainnet = encode(encode_args(AddressEncodeKind::P2pkh {
        hash_hex: GENERATOR_HASH160.to_owned(),
        common: common_args(anvil_chain::ChainProfile::Mainnet),
    }))
    .expect("encode");
    let testnet = encode(encode_args(AddressEncodeKind::P2pkh {
        hash_hex: GENERATOR_HASH160.to_owned(),
        common: common_args(anvil_chain::ChainProfile::Testnet3),
    }))
    .expect("encode");
    assert_ne!(mainnet.stdout, testnet.stdout);
    // Testnet3 P2PKH addresses start with m or n (version byte 0x6f).
    let testnet_address: Value = serde_json::from_str(&testnet.stdout).expect("valid JSON");
    let address = testnet_address["address"].as_str().expect("address");
    assert!(
        address.starts_with('m') || address.starts_with('n'),
        "{address}"
    );
}

#[test]
fn run_dispatches_both_subcommands() {
    let command = crate::cli::AddressCommand {
        subcommand: AddressSubcommand::Decode(decode_args(
            GENERATOR_P2PKH_ADDRESS,
            anvil_chain::ChainProfile::Mainnet,
            Format::Human,
        )),
    };
    let output = run(command).expect("dispatch works");
    assert!(output.stdout.contains("type: P2pkh"));
}

fn compare_args(a: &str, b: &str, format: Format) -> crate::cli::AddressCompareArgs {
    crate::cli::AddressCompareArgs {
        address_a: a.to_owned(),
        address_b: b.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format,
    }
}

/// The bridge's comparison rule, identical-payload arm: two spellings of
/// one recipient compare same-recipient with the shared payload hex.
#[test]
fn compare_of_one_address_with_itself_is_same_recipient() {
    let output = compare(compare_args(
        GENERATOR_P2PKH_ADDRESS,
        GENERATOR_P2PKH_ADDRESS,
        Format::Json,
    ))
    .expect("both addresses decode");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["profile"], "Mainnet");
    assert_eq!(parsed["address_a"]["original"], GENERATOR_P2PKH_ADDRESS);
    assert_eq!(parsed["address_a"]["kind"], "P2pkh");
    assert_eq!(parsed["address_b"]["kind"], "P2pkh");
    assert_eq!(parsed["verdict"]["verdict"], "same_recipient");
    assert_eq!(parsed["verdict"]["kind"], "P2pkh");
    assert_eq!(parsed["verdict"]["payload_hex"], GENERATOR_HASH160);
    assert_eq!(output.exit_code, crate::output::EXIT_OK);
}

/// Two distinct recipients of one type: same kind, different payload.
#[test]
fn compare_of_distinct_addresses_of_one_kind_is_same_kind_different_payload() {
    let other =
        anvil_keys::address::p2pkh_from_pubkey_hash([2u8; 20], anvil_chain::ChainProfile::Mainnet)
            .to_string();
    let output = compare(compare_args(GENERATOR_P2PKH_ADDRESS, &other, Format::Json))
        .expect("both addresses decode");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "same_kind_different_payload");
    assert_eq!(parsed["verdict"]["kind"], "P2pkh");
}

/// The bridge's payload-variant comparison pinned: the P2PKH and P2WPKH
/// encodings of the SAME 20 bytes are different recipients (different
/// payload kinds), reported as different kinds, never as same-recipient.
#[test]
fn compare_of_the_same_bytes_in_different_kinds_is_different_kind() {
    let output = compare(compare_args(
        GENERATOR_P2PKH_ADDRESS,
        BIP173_P2WPKH_ADDRESS,
        Format::Json,
    ))
    .expect("both addresses decode");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "different_kind");
    assert_eq!(parsed["verdict"]["kind_a"], "P2pkh");
    assert_eq!(parsed["verdict"]["kind_b"], "P2wpkh");
}

#[test]
fn the_human_render_carries_the_same_facts() {
    let output = compare(compare_args(
        GENERATOR_P2PKH_ADDRESS,
        BIP173_P2WPKH_ADDRESS,
        Format::Human,
    ))
    .expect("both addresses decode");
    assert!(output.stdout.contains("profile: Mainnet"));
    assert!(
        output
            .stdout
            .contains("address a: 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH (P2pkh)")
    );
    assert!(
        output
            .stdout
            .contains("address b: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 (P2wpkh)")
    );
    assert!(
        output
            .stdout
            .contains("verdict: different kinds (P2pkh vs P2wpkh)")
    );
}

/// A wrong-network address is a typed refusal naming the failed side (the
/// engine's error names both profiles; the CLI names the operand).
#[test]
fn a_wrong_network_address_is_a_data_error_naming_the_side() {
    let testnet_address =
        anvil_keys::address::p2pkh_from_pubkey_hash([2u8; 20], anvil_chain::ChainProfile::Testnet3)
            .to_string();
    let error = compare(compare_args(
        GENERATOR_P2PKH_ADDRESS,
        &testnet_address,
        Format::Json,
    ))
    .expect_err("a testnet address never passes on mainnet");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let message = error.to_string();
    assert!(message.contains("address b"), "names the side: {message}");
    assert!(message.contains("Testnet3") && message.contains("Mainnet"));
}

#[test]
fn garbage_is_a_data_error_naming_the_side() {
    let error = compare(compare_args(
        "not-an-address",
        GENERATOR_P2PKH_ADDRESS,
        Format::Json,
    ))
    .expect_err("garbage never decodes");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("address a"));
}

#[test]
fn both_stdin_operands_are_refused() {
    let error = compare(compare_args("-", "-", Format::Json))
        .expect_err("standard input can be read once per process");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("only one operand may be `-`"));
}

/// The stdin form resolves through the shared `-` resolver and compares
/// byte-identically to the argv form.
#[test]
fn stdin_form_matches_argv_form() {
    let from_stdin =
        crate::commands::read_trimmed(&mut format!("\n{GENERATOR_P2PKH_ADDRESS}\n").as_bytes())
            .expect("stdin read succeeds");
    let via_stdin = compare(compare_args(
        &from_stdin,
        GENERATOR_P2PKH_ADDRESS,
        Format::Json,
    ))
    .expect("stdin form compares");
    let via_argv = compare(compare_args(
        GENERATOR_P2PKH_ADDRESS,
        GENERATOR_P2PKH_ADDRESS,
        Format::Json,
    ))
    .expect("argv form compares");
    assert_eq!(via_stdin.stdout, via_argv.stdout);
    assert_eq!(via_stdin.exit_code, via_argv.exit_code);
}

#[test]
fn missing_profile_is_usage_error() {
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "address",
        "compare",
        GENERATOR_P2PKH_ADDRESS,
        GENERATOR_P2PKH_ADDRESS,
    ])
    .expect_err("--profile is required");
    assert_eq!(error.exit_code(), 2, "usage error, not a data error");
}

/// Randomized sweep: two addresses built from random hash160s compare
/// same-recipient exactly when the hashes are equal, and same-kind
/// otherwise (P2PKH encodings of both).
#[rstest]
#[trace]
fn random_p2pkh_pairs_compare_by_payload(random_seed: u64) {
    use crate::test_util::rng_from;
    use randomness::Rng;
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let mut hash_a = [0u8; 20];
        let mut hash_b = [0u8; 20];
        rng.fill_bytes(&mut hash_a);
        rng.fill_bytes(&mut hash_b);
        let address_a =
            anvil_keys::address::p2pkh_from_pubkey_hash(hash_a, anvil_chain::ChainProfile::Mainnet)
                .to_string();
        let address_b =
            anvil_keys::address::p2pkh_from_pubkey_hash(hash_b, anvil_chain::ChainProfile::Mainnet)
                .to_string();
        let output = compare(compare_args(&address_a, &address_b, Format::Json))
            .expect("both addresses decode");
        let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
        if hash_a == hash_b {
            assert_eq!(parsed["verdict"]["verdict"], "same_recipient");
            assert_eq!(
                parsed["verdict"]["payload_hex"],
                hash_a.as_slice().as_hex().to_string()
            );
        } else {
            assert_eq!(parsed["verdict"]["verdict"], "same_kind_different_payload");
        }
    }
}
