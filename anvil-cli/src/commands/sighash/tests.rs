//! Tests for `anvil sighash explain` via the clap parse boundary (every
//! argv goes through `Cli::try_parse_from`, so names, flags, and their
//! interactions are exercised exactly as a user types them). Fixtures: the
//! Coinbin signed transaction and the BIP 143 example (same bytes as
//! anvil-core's fixtures.rs; provenance there).

use super::*;
use crate::cli::{Format, SighashExplainArgs, SighashSubcommand};
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::hex::{DisplayHex, FromHex};
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;

/// Coinbin test.html test 18, signed variant (scriptSig carries the ECDSA
/// signature; MIT (c) 2014 OutCast3k, pinned commit cda4559).
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// BIP 143 native P2WPKH unsigned transaction (BIP 143, as embedded in
/// bitcoin 0.32's sighash tests): 2 inputs, 2 outputs, locktime 17.
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

/// BIP 143 example 1 (native P2WPKH), input 1, SIGHASH_ALL digest. Published
/// in BIP 143 and asserted by bitcoin 0.32's own `bip143_p2wpkh` test.
const BIP143_NATIVE_ALL: &str = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670";

/// The Coinbin signed fixture's digest over its reconstructed P2PKH script
/// code (pinned by anvil-core's sighash tests, where the embedded signature
/// verifies against it).
const COINBIN_LEGACY_ALL: &str = "9302bda273a887cb40c13e02a50b4071a31fd3aae3ae04021b0b843dd61ad18e";

/// The BIP 143 example's second input spends this output script and value.
const BIP143_UTXO_SCRIPT_HEX: &str = "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1";
const BIP143_UTXO_VALUE_SAT: u64 = 600_000_000;

/// Parses one explain invocation through the real clap boundary. Generic over
/// string slices so runtime-built specs and static fixtures flow through
/// unchanged.
fn parse_explain_args<S: AsRef<str>>(argv: &[S]) -> SighashExplainArgs {
    match crate::cli::Cli::try_parse_from(
        ["anvil", "sighash"]
            .into_iter()
            .chain(argv.iter().map(|arg| arg.as_ref())),
    ) {
        Ok(parsed) => match parsed.command {
            crate::cli::Command::Sighash(sighash) => match sighash.subcommand {
                SighashSubcommand::Explain(args) => args,
            },
            _ => panic!("wrong command"),
        },
        Err(error) => panic!("argv should parse: {error}"),
    }
}

/// The Coinbin scriptSig's pushes: [signature, pubkey], hex.
fn coinbin_sig_and_pubkey() -> (String, String) {
    let raw = Vec::from_hex(COINBIN_MAINNET_SIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let pushes: Vec<String> = anvil_script::disassemble(&tx.input[0].script_sig)
        .into_iter()
        .filter_map(|item| match item.payload {
            anvil_script::ItemPayload::Push { opcode: _, data } => Some(data.as_hex().to_string()),
            anvil_script::ItemPayload::Opcode(_)
            | anvil_script::ItemPayload::Truncated { opcode: _ } => None,
        })
        .collect();
    (pushes[0].clone(), pushes[1].clone())
}

fn coinbin_verify_argv(sighash_type: &str, sig: &str, pubkey: &str) -> Vec<String> {
    vec![
        "explain".to_owned(),
        COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        "--input".to_owned(),
        "0".to_owned(),
        "--sighash-type".to_owned(),
        sighash_type.to_owned(),
        "--sig".to_owned(),
        sig.to_owned(),
        "--pubkey".to_owned(),
        pubkey.to_owned(),
        "--format".to_owned(),
        "json".to_owned(),
    ]
}

#[test]
fn coinbin_explains_with_verdict_valid() {
    let (sig, pubkey) = coinbin_sig_and_pubkey();
    let argv = coinbin_verify_argv("ALL", &sig, &pubkey);
    let output = explain(parse_explain_args(&argv)).expect("legacy P2PKH needs no prevouts");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(parsed["status"], "explained");
    assert_eq!(parsed["explanation"]["digest_hex"], COINBIN_LEGACY_ALL);
    assert_eq!(parsed["explanation"]["algorithm"], "Legacy");
    assert_eq!(parsed["explanation"]["sighash_type"], "All");
    assert_eq!(parsed["explanation"]["coverage"]["inputs"], "All");
    assert_eq!(parsed["verdict"], "Valid");
}

#[test]
fn coinbin_human_renders_the_same_facts() {
    let (sig, pubkey) = coinbin_sig_and_pubkey();
    let argv = coinbin_verify_argv("ALL", &sig, &pubkey);
    let mut args = parse_explain_args(&argv);
    args.format = Format::Human;
    let output = explain(args).expect("legacy P2PKH needs no prevouts");
    assert!(
        output
            .stdout
            .contains("digest: 9302bda273a887cb40c13e02a50b4071a31fd3aae3ae04021b0b843dd61ad18e")
    );
    assert!(output.stdout.contains("algorithm: legacy"));
    assert!(output.stdout.contains("sighash type: All (0x01)"));
    assert!(output.stdout.contains("commits to inputs: all"));
    assert!(output.stdout.contains("commits to outputs: all"));
    assert!(
        output
            .stdout
            .contains("script code (25 bytes): 76a914010966776006953d5567439e5e39f86a0d273bee88ac")
    );
    assert!(output.stdout.contains("verdict: valid"));
}

#[test]
fn wrong_sighash_type_verdict_is_invalid_and_exits_three() {
    // The embedded signature carries SIGHASH_ALL; requesting NONE recomputes
    // a different digest and the signature's own suffix says ALL: a failed
    // verification verdict, reported with exit 3 while still printed.
    let (sig, pubkey) = coinbin_sig_and_pubkey();
    let argv = coinbin_verify_argv("NONE", &sig, &pubkey);
    let output = explain(parse_explain_args(&argv)).expect("the request itself is well-formed");
    assert_eq!(output.exit_code, crate::output::EXIT_VALIDATION_FAILED);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(
        parsed["verdict"]["Invalid"]["reason"]["SighashTypeMismatch"]["signature_type"],
        1
    );
    assert_eq!(
        parsed["verdict"]["Invalid"]["reason"]["SighashTypeMismatch"]["requested"],
        2
    );
}

#[test]
fn unparsable_signature_renders_not_verifiable_and_exits_zero() {
    let (_, pubkey) = coinbin_sig_and_pubkey();
    let argv = coinbin_verify_argv("ALL", "zz", &pubkey);
    let output = explain(parse_explain_args(&argv))
        .expect("material that cannot be parsed is an explicit state");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(
        parsed["verdict"]["NotVerifiable"]["why"],
        "SignatureEncoding"
    );
}

#[test]
fn segwit_v0_without_prevouts_is_data_error() {
    let args = parse_explain_args(&[
        "explain",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--input",
        "1",
        "--sighash-type",
        "ALL",
    ]);
    let error = explain(args).expect_err("BIP 143 needs the prevout amount and script");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("prevout"));
}

/// The BIP 143 example with the full prevout spec (value AND script): the
/// digest matches the value published in the BIP.
#[test]
fn bip143_digest_matches_the_published_value() {
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let outpoint = tx.input[1].previous_output;
    let spec = format!(
        "{}:{}:{}:{}",
        outpoint.txid, outpoint.vout, BIP143_UTXO_VALUE_SAT, BIP143_UTXO_SCRIPT_HEX
    );
    let args = parse_explain_args(&[
        "explain",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--input",
        "1",
        "--sighash-type",
        "ALL",
        "--prevout",
        &spec,
        "--format",
        "json",
    ]);
    let output = explain(args).expect("the full prevout produces the digest");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(parsed["explanation"]["digest_hex"], BIP143_NATIVE_ALL);
    assert_eq!(parsed["explanation"]["algorithm"], "SegwitV0");
    assert_eq!(parsed["explanation"]["prevout_amount"], 600000000);
    assert_eq!(parsed["explanation"]["coverage"]["outputs"], "All");
}

#[test]
fn taproot_without_prevouts_renders_the_explicit_state() {
    // A taproot-looking input (P2TR prevout script supplied for input 0 only)
    // on a two-input transaction: the key-path digest needs every prevout,
    // and the report says exactly that instead of computing anything.
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let outpoint = tx.input[0].previous_output;
    let spec = format!(
        "{}:{}:1000:5120{}",
        outpoint.txid,
        outpoint.vout,
        "11".repeat(32)
    );
    let args = parse_explain_args(&[
        "explain",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--input",
        "0",
        "--sighash-type",
        "ALL",
        "--prevout",
        &spec,
        "--format",
        "json",
    ]);
    let output = explain(args).expect("the state renders, it is not an error");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(parsed["status"], "taproot_needs_prevouts");
    assert_eq!(parsed["input"], 0);
    assert_eq!(parsed["missing"], 1);
}

#[test]
fn taproot_state_human_render_names_the_supply_shape() {
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let outpoint = tx.input[0].previous_output;
    let spec = format!(
        "{}:{}:1000:5120{}",
        outpoint.txid,
        outpoint.vout,
        "11".repeat(32)
    );
    let args = parse_explain_args(&[
        "explain",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--input",
        "0",
        "--sighash-type",
        "ALL",
        "--prevout",
        &spec,
        "--format",
        "human",
    ]);
    let output = explain(args).expect("the state renders");
    assert!(output.stdout.contains("digest: not computed"));
    assert!(output.stdout.contains("taproot input 0"));
    assert!(output.stdout.contains("--prevout TXID:VOUT:SATS:SCRIPT"));
}

#[test]
fn prevout_spec_without_script_is_data_error() {
    // The digest commits to the scriptPubKey; a bare amount cannot produce
    // one, so the 3-field fee-style spec is refused with the 4-field shape
    // named.
    let error = explain(parse_explain_args(&[
        "explain",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--input",
        "1",
        "--sighash-type",
        "ALL",
        "--prevout",
        "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a:1:600000000",
    ]))
    .expect_err("an amount without its script is refused");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("TXID:VOUT:SATS:SCRIPT"));
}

#[test]
fn conflicting_prevout_specs_are_data_error() {
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let outpoint = tx.input[1].previous_output;
    let spec = |value: u64| {
        format!(
            "{}:{}:{}:{}",
            outpoint.txid, outpoint.vout, value, BIP143_UTXO_SCRIPT_HEX
        )
    };
    let spec_a = spec(600_000_000);
    let spec_b = spec(600_000_001);
    let error = explain(parse_explain_args(&[
        "explain",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--input",
        "1",
        "--sighash-type",
        "ALL",
        "--prevout",
        &spec_a,
        "--prevout",
        &spec_b,
    ]))
    .expect_err("conflicting prevout values must not silently pick one");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[rstest]
#[case("single")]
#[case("single|anyonecanpay")]
fn single_beyond_outputs_is_data_error(#[case] name: &str) {
    // A second input appended to the Coinbin transaction: SIGHASH_SINGLE over
    // input 1 then has no output at the same index, which the library refuses
    // instead of the legacy one-hash behavior (spec section 20).
    let raw = Vec::from_hex(COINBIN_MAINNET_SIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let outcome = anvil_core::add_input(&tx, tx.input[0].clone(), &[]).expect("append applies");
    let two_input_hex = bitcoin::consensus::serialize(&outcome.transaction).to_lower_hex_string();
    let error = explain(parse_explain_args(&[
        "explain",
        &two_input_hex,
        "--input",
        "1",
        "--sighash-type",
        name,
    ]))
    .expect_err("SINGLE beyond the outputs is refused");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("no output at the same index"));
}

#[test]
fn default_requires_taproot() {
    let error = explain(parse_explain_args(&[
        "explain",
        COINBIN_MAINNET_SIGNED_HEX,
        "--input",
        "0",
        "--sighash-type",
        "default",
    ]))
    .expect_err("SIGHASH_DEFAULT applies only to taproot");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn input_index_beyond_transaction_is_data_error() {
    let error = explain(parse_explain_args(&[
        "explain",
        COINBIN_MAINNET_SIGNED_HEX,
        "--input",
        "5",
        "--sighash-type",
        "ALL",
    ]))
    .expect_err("input 5 of a 1-input transaction is rejected");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn malformed_tx_hex_is_data_error() {
    let error = explain(parse_explain_args(&[
        "explain",
        "not-hex",
        "--input",
        "0",
        "--sighash-type",
        "ALL",
    ]))
    .expect_err("malformed hex is a data error");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn sig_without_pubkey_is_usage_error() {
    let (sig, _) = coinbin_sig_and_pubkey();
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "sighash",
        "explain",
        COINBIN_MAINNET_SIGNED_HEX,
        "--input",
        "0",
        "--sighash-type",
        "ALL",
        "--sig",
        sig.as_str(),
    ])
    .expect_err("--sig without --pubkey is a usage error");
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn unknown_sighash_type_name_is_usage_error() {
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "sighash",
        "explain",
        COINBIN_MAINNET_SIGNED_HEX,
        "--input",
        "0",
        "--sighash-type",
        "SOMETIMES",
    ])
    .expect_err("an unknown type name is a usage error");
    assert_eq!(error.exit_code(), 2);
}

/// A randomized check that the prevout amount is committed: segwit v0
/// digests over the same transaction and script but different amounts differ
/// from each other and from the published 600000000-sat digest.
#[rstest]
#[trace]
fn committed_amount_changes_the_digest(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex");
    let tx = anvil_core::parse_tx(&raw).expect("parses");
    let outpoint = tx.input[1].previous_output;
    let digest_for = |value: u64| {
        let spec = format!(
            "{}:{}:{}:{}",
            outpoint.txid, outpoint.vout, value, BIP143_UTXO_SCRIPT_HEX
        );
        let args = parse_explain_args(&[
            "explain",
            BIP143_P2WPKH_UNSIGNED_HEX,
            "--input",
            "1",
            "--sighash-type",
            "ALL",
            "--prevout",
            &spec,
            "--format",
            "json",
        ]);
        let output = explain(args).expect("full prevout computes the digest");
        let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
        parsed["explanation"]["digest_hex"]
            .as_str()
            .expect("digest hex")
            .to_owned()
    };
    let wrong_amount = 600_000_001 + random_below(&mut rng, 1_000_000) as u64;
    let first = digest_for(wrong_amount);
    let second = digest_for(wrong_amount + 1);
    assert_ne!(first, digest_for(600_000_000), "the amount is committed");
    assert_ne!(first, second, "different amounts produce different digests");
}
