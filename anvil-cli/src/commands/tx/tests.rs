//! Tests for `anvil tx decode|validate|diff` via direct calls on parsed
//! argument structs. Fixture hex is pinned with the provenance noted in
//! anvil-core's fixtures.rs (Coinbin test 18, MIT (c) 2014 OutCast3k; BIP 143).

use super::*;
use crate::cli::{Format, TxDecodeArgs, TxDiffArgs, TxValidateArgs};
use crate::error::CliError;
use crate::output::EXIT_OK;
use bitcoin::hex::DisplayHex as _;
use clap::Parser as _;
use serde_json::Value;

/// Coinbin test.html test 18, unsigned, legacy mainnet (MIT, (c) 2014
/// OutCast3k, pinned commit cda4559; same bytes as anvil-core's fixture).
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant (scriptSig carries the ECDSA signature).
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// BIP 143 native P2WPKH unsigned transaction (BIP 143, as embedded in
/// bitcoin 0.32's sighash tests): 2 inputs, 2 outputs, locktime 17.
/// Provenance of the txid pin in the decode assertions below: the engine's
/// `compute_txid()` over exactly these bytes (recomputed at pin time; no
/// external publication carries this vector's txid).
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

fn decode_args(tx: &str, format: Format, structure: bool) -> TxDecodeArgs {
    TxDecodeArgs {
        tx: tx.to_owned(),
        profile: None,
        structure,
        format,
        prevout: Vec::new(),
    }
}

/// Builds one `TXID:VOUT:SATS` spec from a fixture's own input outpoint, so
/// no hand-reversed txid can drift from the bytes.
fn prevout_spec(tx_hex: &str, input_index: usize, sats: u64) -> String {
    let tx = anvil_core::parse_tx(&Vec::<u8>::from_hex(tx_hex).expect("hex")).expect("parses");
    let outpoint = tx.input[input_index].previous_output;
    format!("{}:{}:{}", outpoint.txid, outpoint.vout, sats)
}

#[test]
fn decode_json_fixture_has_exact_satoshis() {
    let output = decode(decode_args(BIP143_P2WPKH_UNSIGNED_HEX, Format::Json, false))
        .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(parsed["locktime"], 17);
    assert_eq!(parsed["outputs"][0]["value"], 112340000);
    assert_eq!(parsed["outputs"][1]["value"], 223450000);
    assert_eq!(parsed["inputs"][0]["sequence"], 4294967278u64);
    assert_eq!(parsed["inputs"][0]["rbf"], true);
    assert_eq!(parsed["inputs"][1]["rbf"], false);
    assert_eq!(parsed["weight"], 640);
}

#[test]
fn decode_human_renders_exact_values() {
    let output = decode(decode_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        Format::Human,
        false,
    ))
    .expect("fixture decodes");
    assert!(
        output
            .stdout
            .contains("txid: 3335ffae0df20c5407e8de12b49405c8e912371f00fe4132bfaf95ad49c40243")
    );
    assert!(output.stdout.contains("value 112340000 sat"));
    assert!(output.stdout.contains("type: P2PKH"));
    assert!(output.stdout.contains("rbf yes"));
    // Money never appears in BTC-fraction form.
    assert!(!output.stdout.contains("0.11"));
}

#[test]
fn decode_human_profile_context_line() {
    let output = decode(TxDecodeArgs {
        tx: BIP143_P2WPKH_UNSIGNED_HEX.to_owned(),
        profile: Some(anvil_chain::ChainProfile::Mainnet),
        structure: false,
        format: Format::Human,
        prevout: Vec::new(),
    })
    .expect("fixture decodes");
    assert!(output.stdout.starts_with("profile: Mainnet\n"));
    // JSON stays the raw report struct when no view is requested: the
    // demo harness and regtest scripts consume this exact shape.
    let json = decode(decode_args(BIP143_P2WPKH_UNSIGNED_HEX, Format::Json, false))
        .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&json.stdout).expect("valid JSON");
    assert!(parsed.get("profile").is_none());
}

/// The envelope (structure or fee view present) carries the user-supplied
/// profile label, matching the human channel's `profile:` line.
#[test]
fn decode_envelope_carries_the_profile_label() {
    let json = decode(TxDecodeArgs {
        tx: BIP143_P2WPKH_UNSIGNED_HEX.to_owned(),
        profile: Some(anvil_chain::ChainProfile::Mainnet),
        structure: true,
        format: Format::Json,
        prevout: Vec::new(),
    })
    .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&json.stdout).expect("valid JSON");
    assert_eq!(parsed["profile"], "Mainnet");
    assert!(parsed["transaction"]["txid"].is_string());
    assert!(parsed["structure"].is_object());
}

#[test]
fn decode_structure_view_offsets() {
    let output = decode(decode_args(BIP143_P2WPKH_UNSIGNED_HEX, Format::Json, true))
        .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["structure"]["input_count"]["value"], 2);
    assert_eq!(parsed["structure"]["output_count"]["value"], 2);
    assert_eq!(parsed["structure"]["total_len"], 160);
    // Legacy serialization: no marker/flag pair.
    assert!(parsed["structure"]["marker_flag"].is_null());
    assert_eq!(parsed["structure"]["lock_time"]["byte_len"], 4);
    let human = decode(decode_args(BIP143_P2WPKH_UNSIGNED_HEX, Format::Human, true))
        .expect("fixture decodes");
    assert!(human.stdout.contains("structure:"));
    assert!(human.stdout.contains("segwit marker/flag: none"));
    assert!(human.stdout.contains("total: 160 bytes"));
}

#[rstest::rstest]
#[case::not_hex("zz")]
#[case::odd_length("abc")]
#[case::truncated("01000000")]
#[case::empty("")]
fn decode_malformed_input_is_data_error(#[case] bad: &str) {
    let error =
        decode(decode_args(bad, Format::Json, false)).expect_err("malformed input must fail");
    assert!(matches!(error, CliError::Data(_)));
}

/// The Coinbin signed fixture's single input is funded by a 199,900,000 sat
/// output (anvil-core fee tests): fee = 100,000,000 sat over 223 vbytes.
#[test]
fn decode_json_reports_exact_fee_from_covering_prevouts() {
    let spec = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000);
    let output = decode(TxDecodeArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: None,
        structure: false,
        format: Format::Json,
        prevout: vec![spec],
    })
    .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["fee"]["exact"]["fee_sats"], 100_000_000u64);
    assert_eq!(parsed["fee"]["exact"]["sat_per_vbyte_floor"], 448_430u64);
}

#[test]
fn decode_human_reports_exact_fee_line() {
    let spec = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000);
    let output = decode(TxDecodeArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: None,
        structure: false,
        format: Format::Human,
        prevout: vec![spec],
    })
    .expect("fixture decodes");
    assert!(
        output
            .stdout
            .contains("fee: 100000000 sat (448430 sat/vbyte floor)")
    );
}

#[test]
fn decode_reports_unknown_fee_with_missing_count() {
    // Only one of the BIP 143 fixture's two inputs is covered.
    let spec = prevout_spec(BIP143_P2WPKH_UNSIGNED_HEX, 0, 1);
    let json = decode(TxDecodeArgs {
        tx: BIP143_P2WPKH_UNSIGNED_HEX.to_owned(),
        profile: None,
        structure: false,
        format: Format::Json,
        prevout: vec![spec.clone()],
    })
    .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&json.stdout).expect("valid JSON");
    assert_eq!(parsed["fee"]["unknown"]["missing_count"], 1);
    let human = decode(TxDecodeArgs {
        tx: BIP143_P2WPKH_UNSIGNED_HEX.to_owned(),
        profile: None,
        structure: false,
        format: Format::Human,
        prevout: vec![spec],
    })
    .expect("fixture decodes");
    assert!(human.stdout.contains("fee: unknown (1 missing)"));
}

#[test]
fn decode_without_prevout_has_no_fee_field() {
    let output = decode(decode_args(COINBIN_MAINNET_SIGNED_HEX, Format::Json, false))
        .expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert!(parsed.get("fee").is_none());
}

#[rstest::rstest]
#[case::not_a_spec("beef")]
#[case::two_fields("9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff:0")]
#[case::four_fields("9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff:0:1:2")]
#[case::bad_txid("zz:0:1")]
#[case::short_txid("abcd:0:1")]
#[case::bad_vout("9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff:x:1")]
#[case::negative_vout("9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff:-1:1")]
#[case::bad_sats("9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff:0:sats")]
#[case::sats_above_consensus_cap(
    "9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff:0:2100000000000001"
)]
fn decode_malformed_prevout_spec_is_data_error(#[case] spec: &str) {
    let error = decode(TxDecodeArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: None,
        structure: false,
        format: Format::Json,
        prevout: vec![spec.to_owned()],
    })
    .expect_err("malformed prevout spec must fail");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn decode_conflicting_prevout_values_are_data_error() {
    let a = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000);
    let b = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_001);
    let error = decode(TxDecodeArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: None,
        structure: false,
        format: Format::Json,
        prevout: vec![a, b],
    })
    .expect_err("conflicting prevout values must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn validate_json_attaches_fee_and_keeps_validity_report() {
    let spec = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000);
    let output = validate(TxValidateArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format: Format::Json,
        prevout: vec![spec],
    })
    .expect("validate completes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["validity"]["parse"], "Ok");
    assert_eq!(parsed["fee"]["exact"]["fee_sats"], 100_000_000u64);
}

#[test]
fn validate_human_reports_fee_line() {
    let spec = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000);
    let output = validate(TxValidateArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format: Format::Human,
        prevout: vec![spec],
    })
    .expect("validate completes");
    assert!(
        output
            .stdout
            .contains("fee: 100000000 sat (448430 sat/vbyte floor)")
    );
}

#[test]
fn validate_unparseable_tx_with_prevout_omits_fee() {
    // No parsed inputs exist to cover, so there is no fee view to attach;
    // the parse error in the raw report is the verdict (exit 3).
    let spec = prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000);
    let output = validate(TxValidateArgs {
        tx: "0100000002fff7".to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format: Format::Json,
        prevout: vec![spec],
    })
    .expect("validate completes on parseable-but-broken input");
    assert_eq!(output.exit_code, 3);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(
        parsed["validity"]["parse"],
        serde_json::json!({"Error": "Truncated"})
    );
    assert!(parsed.get("fee").is_none());
    assert_eq!(parsed["profile"], "Mainnet");
}

#[test]
fn validate_signed_fixture_ok() {
    let output = validate(TxValidateArgs {
        tx: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format: Format::Human,
        prevout: Vec::new(),
    })
    .expect("validate completes on parseable input");
    assert_eq!(output.exit_code, EXIT_OK);
    assert!(output.stdout.contains("parse: ok"));
    assert!(output.stdout.contains("structure: ok"));
    assert!(output.stdout.contains("input 0: signed (scriptSig)"));
}

#[test]
fn validate_error_layer_yields_exit_code_three() {
    // Truncated transaction: parse layer fails, later layers not reached.
    let output = validate(TxValidateArgs {
        tx: "0100000002fff7".to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format: Format::Json,
        prevout: Vec::new(),
    })
    .expect("validate completes on parseable-but-broken input");
    assert_eq!(output.exit_code, 3);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    // The envelope always carries the required profile label; the fee view
    // is absent because no input parsed to cover.
    assert_eq!(
        parsed["validity"]["parse"],
        serde_json::json!({"Error": "Truncated"})
    );
    assert_eq!(parsed["validity"]["structure"], "NotReached");
    assert_eq!(parsed["validity"]["signatures"], "NotReached");
    assert_eq!(parsed["profile"], "Mainnet");
}

#[test]
fn validate_empty_outputs_is_structural_error() {
    // 1-in 0-out transaction: parses, fails the structural layer.
    let tx = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff0000000000";
    let output = validate(TxValidateArgs {
        tx: tx.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format: Format::Human,
        prevout: Vec::new(),
    })
    .expect("validate completes");
    assert_eq!(output.exit_code, 3);
    assert!(output.stdout.contains("structure: error"));
    assert!(output.stdout.contains("no outputs"));
}

#[test]
fn diff_identity_is_empty() {
    let output = diff(TxDiffArgs {
        tx_a: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
        tx_b: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
        format: Format::Human,
    })
    .expect("identity diff");
    assert!(output.stdout.contains("no differences"));
}

#[test]
fn diff_json_reports_scriptsig_change_with_integer_sats() {
    let output = diff(TxDiffArgs {
        tx_a: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
        tx_b: COINBIN_MAINNET_SIGNED_HEX.to_owned(),
        format: Format::Json,
    })
    .expect("diff of the signed variant");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["version"], Value::Null);
    assert_eq!(parsed["lock_time"], Value::Null);
    assert!(parsed["inputs"]["changed"][0]["script_sig"].is_string());
    assert_eq!(
        parsed["outputs"]["changed"]
            .as_array()
            .expect("array")
            .len(),
        0
    );
    // A value change would be an integer satoshi count; here none changed.
    assert_eq!(parsed["inputs"]["added"], serde_json::json!([]));
}

#[test]
fn diff_value_change_is_integer_satoshis() {
    // Same transaction with output 0 lowered by 1 sat via anvil-core edit:
    // build the second operand through the edit seam, not by hand.
    let tx = anvil_core::parse_tx(&Vec::<u8>::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).expect("hex"))
        .expect("fixture parses");
    let edited = anvil_core::replace_output(
        &tx,
        0,
        bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(99_999_999),
            script_pubkey: tx.output[0].script_pubkey.clone(),
        },
        &[],
    )
    .expect("valid edit");
    let edited_hex = bitcoin::consensus::serialize(&edited.transaction)
        .as_hex()
        .to_string();
    let output = diff(TxDiffArgs {
        tx_a: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
        tx_b: edited_hex,
        format: Format::Json,
    })
    .expect("diff");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["outputs"]["changed"][0]["value"], 99_999_999);
}

#[test]
fn diff_rejects_two_stdin_operands() {
    let error = diff(TxDiffArgs {
        tx_a: "-".to_owned(),
        tx_b: "-".to_owned(),
        format: Format::Human,
    })
    .expect_err("two `-` operands must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn profile_names_parse_case_insensitively() {
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "decode",
        BIP143_P2WPKH_UNSIGNED_HEX,
        "--profile",
        "MAINNET",
    ])
    .expect("uppercase profile accepted");
    match parsed.command {
        crate::cli::Command::Tx(tx) => match tx.subcommand {
            crate::cli::TxSubcommand::Decode(args) => {
                assert_eq!(args.profile, Some(anvil_chain::ChainProfile::Mainnet));
            }
            crate::cli::TxSubcommand::Validate(_)
            | crate::cli::TxSubcommand::Diff(_)
            | crate::cli::TxSubcommand::Dust(_)
            | crate::cli::TxSubcommand::Edit(_)
            | crate::cli::TxSubcommand::ReplayMark(_)
            | crate::cli::TxSubcommand::ToPsbt(_)
            | crate::cli::TxSubcommand::RbfCheck(_)
            | crate::cli::TxSubcommand::Cpfp(_)
            | crate::cli::TxSubcommand::ReplayCheck(_) => panic!("wrong subcommand"),
        },
        crate::cli::Command::Script(_)
        | crate::cli::Command::Address(_)
        | crate::cli::Command::Key(_)
        | crate::cli::Command::Psbt(_)
        | crate::cli::Command::Sighash(_)
        | crate::cli::Command::Sign(_)
        | crate::cli::Command::Node(_)
        | crate::cli::Command::Rpc(_)
        | crate::cli::Command::Network(_) => panic!("wrong command"),
    }
}

#[rstest::rstest]
#[case::missing_positional(&["anvil", "tx", "decode"])]
#[case::unknown_profile(&["anvil", "tx", "decode", "abcd", "--profile", "fakenet"])]
#[case::missing_tx_flag(&["anvil", "tx", "edit", "reorder-inputs", "0"])]
#[case::bad_number(&["anvil", "tx", "edit", "--tx", "abcd", "set-version", "abc"])]
fn usage_errors_exit_with_code_two(#[case] argv: &[&str]) {
    let error = crate::cli::Cli::try_parse_from(argv.iter().copied()).expect_err("usage error");
    assert_eq!(error.exit_code(), 2);
}
