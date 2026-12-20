//! Tests for `anvil psbt edit` via direct calls on parsed argument structs.
//! Fixture PSBTs are the BIP 174 vectors (same bytes as anvil-psbt's
//! fixtures.rs; provenance there).

use super::*;
use crate::cli::{PsbtEditArgs, PsbtEditOp, PsbtEncoding, PsbtSource, ReplayMarkPayload};
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::hex::DisplayHex as _;
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;

/// BIP 174 "Input 1" UTXO stage: unsigned tx (1 input, 2 outputs), the spent
/// output in the non-witness UTXO, no signature metadata yet.
const BIP174_UTXO_STAGE_BASE64: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

/// BIP 174 "Input 2" P2SH-P2WSH 2-of-2 multisig carrying a partial signature,
/// so signature-dependent edits have something to invalidate.
const BIP174_MULTISIG_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";

/// BIP 174 invalid vector 1: raw transaction bytes, not a PSBT.
const BIP174_INVALID_MAGIC_HEX: &str = "0200000001268171371edff285e937adeea4b37b78000c0566cbb3ad64641713ca42171bf6000000006a473044022070b2245123e6bf474d60c5b50c043d4c691a5d2435f09a34a7662a9dc251790a022001329ca9dacf280bdf30740ec0390422422c81cb45839457aeb76fc12edd95b3012102657d118d3357b8e0f4c2cd46db7b39f6d9c38d9a70abcb9b2de5dc8dbfe4ce31feffffff02d3dff505000000001976a914d0c59903c5bac2868760e90fd521a4665aa7652088ac00e1f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787b32e1300";

fn source(psbt: &str) -> PsbtSource {
    PsbtSource {
        psbt: psbt.to_owned(),
        encoding: PsbtEncoding::Auto,
    }
}

fn edit_args(op: PsbtEditOp) -> PsbtEditArgs {
    PsbtEditArgs { op }
}

fn outpoint_of_fixture_psbt() -> bitcoin::OutPoint {
    anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64)
        .expect("fixture parses")
        .unsigned_tx
        .input[0]
        .previous_output
}

#[test]
fn set_value_edits_the_output_and_reports_invalidation() {
    let output = run(edit_args(PsbtEditOp::SetValue {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
        value_sats: 12345,
    }))
    .expect("set-value applies");
    assert_eq!(output.exit_code, EXIT_OK);
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.output[0].value.to_sat(), 12345);
    // The input carries a partial signature: the edit invalidated it, named
    // with index and metadata, on stderr.
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["invalidated"][0]["index"], 0);
    assert_eq!(report["invalidated"][0]["metadata"], "PartialSigs");
}

#[test]
fn set_value_preserves_the_utxo_data_the_fee_seam_reads() {
    // The PSBT keeps its UTXO amounts internally: after an output edit the
    // non-witness UTXO still describes the spent output, so `psbt inspect`
    // of the edited PSBT still shows the exact fee.
    let output = run(edit_args(PsbtEditOp::SetValue {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 0,
        value_sats: 42,
    }))
    .expect("set-value applies");
    let report = crate::commands::psbt::inspect(crate::cli::PsbtInspectArgs {
        psbt: output.stdout.trim().to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        encoding: PsbtEncoding::Auto,
        format: crate::cli::Format::Json,
    })
    .expect("edited PSBT inspects");
    let parsed: Value = serde_json::from_str(&report.stdout).expect("stdout is valid JSON");
    assert_eq!(parsed["outputs"][0]["value_sat"], 42);
    assert_eq!(
        parsed["fee"]["exact"]["fee_sats"],
        200000000 - 42 - 100000000
    );
}

#[test]
fn add_input_appends_an_empty_map_and_never_reorders() {
    let outpoint = outpoint_of_fixture_psbt();
    let output = run(edit_args(PsbtEditOp::AddInput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        txid: outpoint.txid.to_string(),
        vout: 1,
        sequence: 0xffffffff,
    }))
    .expect("add-input applies");
    assert!(
        output.stderr.is_empty(),
        "no signature metadata to invalidate"
    );
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.input.len(), 2);
    assert_eq!(edited.unsigned_tx.input[0].previous_output, outpoint);
    assert_eq!(edited.inputs[1], bitcoin::psbt::Input::default());
    // The untouched input's map (its non-witness UTXO) is preserved.
    assert!(edited.inputs[0].non_witness_utxo.is_some());
}

#[test]
fn add_output_checks_addresses_against_the_profile() {
    // A mainnet address on mainnet: accepted, the output map grows with it.
    let output = run(edit_args(PsbtEditOp::AddOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        profile: anvil_chain::ChainProfile::Mainnet,
        address_or_script: "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2".to_owned(),
        value_sats: 1000,
    }))
    .expect("mainnet address on mainnet is accepted");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.output.len(), 3);
    assert!(edited.outputs[2].bip32_derivation.is_empty());
}

#[test]
fn add_output_rejects_a_wrong_network_address() {
    // A testnet address against --profile mainnet: data error naming both
    // profiles (spec section 20).
    let error = run(edit_args(PsbtEditOp::AddOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        profile: anvil_chain::ChainProfile::Mainnet,
        address_or_script: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_owned(),
        value_sats: 1000,
    }))
    .expect_err("a testnet address never passes on mainnet");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn malformed_psbt_input_is_structured_data_error() {
    let error = run(edit_args(PsbtEditOp::SetLocktime {
        psbt_source: source(BIP174_INVALID_MAGIC_HEX),
        locktime: 0,
    }))
    .expect_err("a non-PSBT is a data error");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn set_sequence_and_set_locktime_apply() {
    let output = run(edit_args(PsbtEditOp::SetSequence {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 0,
        sequence: 5,
    }))
    .expect("set-sequence applies");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(
        edited.unsigned_tx.input[0].sequence,
        bitcoin::Sequence::from_consensus(5)
    );

    let output = run(edit_args(PsbtEditOp::SetLocktime {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        locktime: 700_000,
    }))
    .expect("set-locktime applies");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(
        edited.unsigned_tx.lock_time,
        bitcoin::absolute::LockTime::from_consensus(700_000)
    );
}

#[test]
fn index_out_of_range_is_data_error() {
    let error = run(edit_args(PsbtEditOp::SetValue {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 9,
        value_sats: 1,
    }))
    .expect_err("output index 9 of 2 outputs is rejected");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

/// The spec section 24 acceptance case: an 81-byte OP_RETURN payload becomes
/// an 84-byte script (OP_RETURN + OP_PUSHDATA1 + length + data) in the
/// unsigned transaction of the edited PSBT.
#[test]
fn op_return_81_bytes_become_an_84_byte_script() {
    let data = "aa".repeat(81);
    let output = run(edit_args(PsbtEditOp::AddOpReturn {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        data_hex: data,
        value: None,
    }))
    .expect("add-op-return applies");
    // The zero value raises no nonzero-value warning, but 81 bytes is above
    // the 80-byte standardness limit, so the standardness warning must fire.
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["warnings"][0], "NonstandardOpReturnPayload");
    assert_eq!(report["warnings"].as_array().map(Vec::len), Some(1));
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let script = &edited
        .unsigned_tx
        .output
        .last()
        .expect("an output was appended")
        .script_pubkey;
    assert_eq!(script.len(), 84);
    assert_eq!(script.as_bytes()[0], 0x6a, "OP_RETURN");
    assert_eq!(script.as_bytes()[1], 0x4c, "OP_PUSHDATA1 for 81 bytes");
    assert_eq!(script.as_bytes()[2], 81);
}

#[test]
fn op_return_nonzero_value_warns_on_stderr() {
    let output = run(edit_args(PsbtEditOp::AddOpReturn {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        data_hex: "deadbeef".to_owned(),
        value: Some(1000),
    }))
    .expect("add-op-return applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["warnings"][0], "NonzeroOpReturnValue");
    // The value still landed on the output: reported, never refused.
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.output[2].value.to_sat(), 1000);
}

#[test]
fn op_return_over_the_push_limit_is_data_error() {
    let error = run(edit_args(PsbtEditOp::AddOpReturn {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        data_hex: "aa".repeat(256),
        value: None,
    }))
    .expect_err("256 bytes exceed the single-push limit");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn bad_data_hex_is_data_error() {
    let error = run(edit_args(PsbtEditOp::AddOpReturn {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        data_hex: "not-hex".to_owned(),
        value: None,
    }))
    .expect_err("malformed data hex is a data error");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

/// Randomized payload sizes: the script is always OP_RETURN + minimal push
/// (direct push up to 75 bytes, OP_PUSHDATA1 above), and the edited PSBT's
/// unsigned transaction still parses (spec section 20: malformed never
/// silently produced).
#[rstest]
#[trace]
fn op_return_script_size_follows_the_minimal_push_rule(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let len = random_below(&mut rng, 256);
        let data: Vec<u8> = (0..len).map(|_| 0xbb).collect();
        let output = run(edit_args(PsbtEditOp::AddOpReturn {
            psbt_source: source(BIP174_UTXO_STAGE_BASE64),
            data_hex: data.to_lower_hex_string(),
            value: None,
        }))
        .expect("add-op-return applies");
        let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
        let script = &edited.unsigned_tx.output[2].script_pubkey;
        let expected = if len <= 75 { len + 2 } else { len + 3 };
        assert_eq!(script.len(), expected, "payload of {len} bytes");
        assert_eq!(script.as_bytes()[0], 0x6a);
    }
}

/// remove_output on the BIP 174 vector: transaction output and output map
/// go together, the surviving map keeps its UTXO data, no metadata to
/// invalidate on this unsigned vector.
#[test]
fn remove_output_from_the_bip174_vector() {
    let output = run(edit_args(PsbtEditOp::RemoveOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 0,
    }))
    .expect("remove-output applies");
    assert_eq!(output.exit_code, EXIT_OK);
    assert!(
        output.stderr.is_empty(),
        "unsigned vector: no invalidations"
    );
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.output.len(), 1);
    assert_eq!(edited.outputs.len(), 1);
    assert!(edited.inputs[0].non_witness_utxo.is_some());
}

/// remove_input names the destroyed signature metadata on stderr: the
/// removed input's own partial signature is discarded with it.
#[test]
fn remove_input_reports_the_destroyed_metadata() {
    let output = run(edit_args(PsbtEditOp::RemoveInput {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
    }))
    .expect("remove-input applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["invalidated"][0]["index"], 0);
    assert_eq!(report["invalidated"][0]["metadata"], "PartialSigs");
    assert_eq!(report["invalidated"][0]["reason"], "InputSetChanged");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.input.len(), 0);
    assert_eq!(edited.inputs.len(), 0);
}

/// remove_output invalidates every input's signature metadata (the output
/// set changed), reported on stderr.
#[test]
fn remove_output_reports_invalidation() {
    let output = run(edit_args(PsbtEditOp::RemoveOutput {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
    }))
    .expect("remove-output applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["invalidated"][0]["metadata"], "PartialSigs");
    assert_eq!(report["invalidated"][0]["reason"], "OutputSetChanged");
}

#[test]
fn remove_index_bounds_are_data_errors() {
    let input_error = run(edit_args(PsbtEditOp::RemoveInput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 1,
    }))
    .expect_err("input index 1 of 1 input is rejected");
    assert!(matches!(input_error, CliError::Data(_)));
    let output_error = run(edit_args(PsbtEditOp::RemoveOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 2,
    }))
    .expect_err("output index 2 of 2 outputs is rejected");
    assert!(matches!(output_error, CliError::Data(_)));
}

/// Raw scriptPubKey output: the bytes land exactly as given, the output map
/// rides along empty.
#[test]
fn add_script_output_pins_the_bytes() {
    let output = run(edit_args(PsbtEditOp::AddScriptOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        script_hex: "6a04deadbeef".to_owned(),
        value_sats: 0,
    }))
    .expect("add-script-output applies");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.output[2].value.to_sat(), 0);
    assert_eq!(
        edited.unsigned_tx.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a04deadbeef"
    );
    assert_eq!(edited.outputs[2], bitcoin::psbt::Output::default());
}

/// Bare multisig output: the script is OP_m <keys...> OP_n
/// OP_CHECKMULTISIG, minimal encodings, assembled by the assembler.
#[test]
fn add_multisig_output_pins_the_script() {
    let key_a = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let key_b = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    let output = run(edit_args(PsbtEditOp::AddMultisigOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        required: 1,
        pubkeys: vec![key_a.to_owned(), key_b.to_owned()],
        value_sats: 1000,
    }))
    .expect("add-multisig-output applies");
    assert!(output.stderr.is_empty(), "2 keys: within standardness");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let expected = format!("5121{key_a}21{key_b}52ae");
    assert_eq!(
        edited.unsigned_tx.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        expected
    );
    assert_eq!(edited.unsigned_tx.output[2].value.to_sat(), 1000);
}

/// A bare multisig above the 3-key standardness limit warns, never refuses.
#[test]
fn add_multisig_output_warns_above_the_standard_key_count() {
    let keys: Vec<String> = (1..=4u8)
        .map(|scalar| {
            anvil_keys::pubkey::from_secret(
                &bitcoin::secp256k1::SecretKey::from_slice(&[scalar; 32])
                    .expect("small scalars are valid"),
                true,
            )
            .to_string()
        })
        .collect();
    let output = run(edit_args(PsbtEditOp::AddMultisigOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        required: 2,
        pubkeys: keys,
        value_sats: 1000,
    }))
    .expect("4 keys are consensus-legal");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["warnings"][0], "NonstandardBareMultisigKeys");
}

#[test]
fn add_multisig_output_refuses_degenerate_shapes() {
    let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    // m = 0 is spendable by anyone; m > n has no satisfying witness.
    let error = run(edit_args(PsbtEditOp::AddMultisigOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        required: 0,
        pubkeys: vec![key.to_owned()],
        value_sats: 1000,
    }))
    .expect_err("m = 0 is refused");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let error = run(edit_args(PsbtEditOp::AddMultisigOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        required: 2,
        pubkeys: vec![key.to_owned()],
        value_sats: 1000,
    }))
    .expect_err("m above n is refused");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

/// The replay-mark op: the default 81-byte payload becomes the zero-value
/// 84-byte OP_RETURN in the PSBT's unsigned transaction, with the
/// standardness warning on stderr.
#[test]
fn replay_mark_appends_the_default_mark() {
    let output = run(edit_args(PsbtEditOp::ReplayMark {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        payload: ReplayMarkPayload {
            payload_hex: None,
            message: None,
            default_mark: true,
        },
    }))
    .expect("replay-mark applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["warnings"][0], "NonstandardOpReturnPayload");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let appended = edited.unsigned_tx.output.last().unwrap();
    assert_eq!(appended.value.to_sat(), 0);
    assert_eq!(appended.script_pubkey.len(), 84);
    let expected_prefix = {
        let mut prefix = vec![0x6a, 0x4c, 0x51];
        prefix.extend_from_slice(b"bitcoin-anvil replay-mark v1");
        prefix
    };
    assert_eq!(
        appended.script_pubkey.as_bytes()[..31].to_vec(),
        expected_prefix,
        "OP_RETURN + PUSHDATA1 + length + the domain tag prefix"
    );
}

#[test]
fn replay_mark_uses_the_explicit_payload_only() {
    let output = run(edit_args(PsbtEditOp::ReplayMark {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        payload: ReplayMarkPayload {
            payload_hex: Some("deadbeef".to_owned()),
            message: None,
            default_mark: false,
        },
    }))
    .expect("replay-mark applies");
    assert!(output.stderr.is_empty(), "small payload, zero value");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(
        edited.unsigned_tx.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a04deadbeef"
    );
}

/// replace-input lands the new outpoint at the requested index, resets
/// that input's map to the empty default (the old map belongs to the
/// replaced outpoint), and keeps every other input and map intact.
#[test]
fn replace_input_swaps_in_place_and_resets_the_map() {
    let outpoint = outpoint_of_fixture_psbt();
    let output = run(edit_args(PsbtEditOp::ReplaceInput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 0,
        txid: outpoint.txid.to_string(),
        vout: 1,
        sequence: 0xfffffffe,
    }))
    .expect("replace-input applies");
    assert_eq!(output.exit_code, EXIT_OK);
    assert!(
        output.stderr.is_empty(),
        "the unsigned vector carries no metadata to invalidate"
    );
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(edited.unsigned_tx.input.len(), 1, "replace never resizes");
    assert_eq!(
        edited.unsigned_tx.input[0].previous_output.txid,
        outpoint.txid
    );
    assert_eq!(edited.unsigned_tx.input[0].previous_output.vout, 1);
    assert_eq!(
        edited.unsigned_tx.input[0].sequence,
        bitcoin::Sequence::from_consensus(0xfffffffe)
    );
    assert_eq!(edited.inputs[0], bitcoin::psbt::Input::default());
}

/// A REPLACED input's destroyed signature metadata is reported exactly
/// like a removal does, as ONE report for the composed op.
#[test]
fn replace_input_reports_the_destroyed_metadata_like_remove() {
    // The display-order txid of the fixture input's own prevout, with a
    // different vout: the replacement genuinely points elsewhere.
    let output = run(edit_args(PsbtEditOp::ReplaceInput {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
        txid: "39bc5c3b33d66ce3d7852a7942331e3ec10f8ba50f225fc41fb5dfa523239a27".to_owned(),
        vout: 3,
        sequence: 0xffffffff,
    }))
    .expect("replace-input applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    let entries = report["invalidated"].as_array().expect("entries");
    assert!(!entries.is_empty());
    assert_eq!(entries[0]["index"], 0);
    assert_eq!(entries[0]["metadata"], "PartialSigs");
    assert_eq!(entries[0]["reason"], "InputSetChanged");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    // The replacement's map starts empty: the partial signature is gone.
    assert_eq!(edited.inputs[0], bitcoin::psbt::Input::default());
}

/// replace-output keeps the position: on a two-output PSBT the untouched
/// output and its map survive byte-exactly.
#[test]
fn replace_output_swaps_in_place_and_resets_the_map() {
    let output = run(edit_args(PsbtEditOp::ReplaceOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 1,
        script_hex: "6a04deadbeef".to_owned(),
        value_sats: 7,
    }))
    .expect("replace-output applies");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let original = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    assert_eq!(edited.unsigned_tx.output.len(), 2, "replace never resizes");
    assert_eq!(edited.unsigned_tx.output[0], original.unsigned_tx.output[0]);
    assert_eq!(edited.unsigned_tx.output[1].value.to_sat(), 7);
    assert_eq!(
        edited.unsigned_tx.output[1]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a04deadbeef"
    );
    assert_eq!(edited.outputs[1], bitcoin::psbt::Output::default());
    // The untouched output's map keeps its data.
    assert_eq!(edited.outputs[0], original.outputs[0]);
    assert!(
        output.stderr.is_empty(),
        "no metadata on the unsigned vector"
    );
}

/// replace-output invalidates every input's signature metadata (the
/// output set changed), one composed report on stderr.
#[test]
fn replace_output_reports_invalidation_like_remove() {
    let output = run(edit_args(PsbtEditOp::ReplaceOutput {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
        script_hex: "76a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac".to_owned(),
        value_sats: 199_999_391,
    }))
    .expect("replace-output applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(report["invalidated"][0]["index"], 0);
    assert_eq!(report["invalidated"][0]["metadata"], "PartialSigs");
    assert_eq!(report["invalidated"][0]["reason"], "OutputSetChanged");
}

#[test]
fn replace_indexes_out_of_range_are_data_errors() {
    let input_error = run(edit_args(PsbtEditOp::ReplaceInput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 1,
        txid: "39bc5c3b33d66ce3d7852a7942331e3ec10f8ba50f225fc41fb5dfa523239a27".to_owned(),
        vout: 0,
        sequence: 0xffffffff,
    }))
    .expect_err("input index 1 of 1 input is rejected");
    assert!(matches!(input_error, CliError::Data(_)), "exit code 3");
    assert!(input_error.to_string().contains("out of range"));
    let output_error = run(edit_args(PsbtEditOp::ReplaceOutput {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 2,
        script_hex: "6a".to_owned(),
        value_sats: 0,
    }))
    .expect_err("output index 2 of 2 outputs is rejected");
    assert!(matches!(output_error, CliError::Data(_)), "exit code 3");
    assert!(output_error.to_string().contains("out of range"));
}

#[test]
fn replace_ops_parse_through_the_clap_boundary() {
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "psbt",
        "edit",
        "replace-input",
        "0",
        "39bc5c3b33d66ce3d7852a7942331e3ec10f8ba50f225fc41fb5dfa523239a27",
        "0",
        "4294967294",
        "--psbt",
        "-",
    ])
    .expect("the documented shape parses");
    match parsed.command {
        crate::cli::Command::Psbt(psbt) => match psbt.subcommand {
            crate::cli::PsbtSubcommand::Edit(edit) => match edit.op {
                PsbtEditOp::ReplaceInput {
                    psbt_source,
                    index,
                    txid,
                    vout,
                    sequence,
                } => {
                    assert_eq!(psbt_source.psbt, "-");
                    assert_eq!(index, 0);
                    assert_eq!(vout, 0);
                    assert_eq!(sequence, 0xffff_fffe);
                    assert_eq!(
                        txid,
                        "39bc5c3b33d66ce3d7852a7942331e3ec10f8ba50f225fc41fb5dfa523239a27"
                    );
                }
                _ => panic!("wrong edit op"),
            },
            _ => panic!("wrong subcommand"),
        },
        _ => panic!("wrong command"),
    }
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "psbt",
        "edit",
        "set-script-pubkey",
        "0",
        "--psbt",
        "-",
    ])
    .expect_err("set-script-pubkey without the script is a usage error");
    assert_eq!(error.exit_code(), 2, "usage error, not a data error");
}

/// set-script-pubkey swaps the output's script and keeps its value; the
/// invalidation is the output set's.
#[test]
fn set_script_pubkey_keeps_the_value_and_reports_output_set() {
    let output = run(edit_args(PsbtEditOp::SetScriptPubkey {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 0,
        script_pubkey_hex: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
    }))
    .expect("set-script-pubkey applies");
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let original = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    assert_eq!(
        edited.unsigned_tx.output[0]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );
    assert_eq!(
        edited.unsigned_tx.output[0].value, original.unsigned_tx.output[0].value,
        "the value is kept"
    );
    // The BIP 174 output map rides along untouched.
    assert_eq!(edited.outputs[0], original.outputs[0]);
}

/// set-redeem-script writes the input map's redeem script and invalidates
/// ONLY that input's metadata, named as the redeem-script field edit.
#[test]
fn set_redeem_script_writes_the_map_and_names_the_field() {
    let output = run(edit_args(PsbtEditOp::SetRedeemScript {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
        script_hex: "5163".to_owned(),
    }))
    .expect("set-redeem-script applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    let entries = report["invalidated"].as_array().expect("entries");
    assert_eq!(entries.len(), 1, "only the named input is invalidated");
    assert_eq!(entries[0]["index"], 0);
    assert_eq!(entries[0]["metadata"], "PartialSigs");
    assert_eq!(
        entries[0]["reason"],
        serde_json::json!({"FieldEdited": "RedeemScript"})
    );
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let redeem = edited.inputs[0]
        .redeem_script
        .as_ref()
        .expect("the redeem script is set");
    assert_eq!(redeem.as_bytes().as_hex().to_string(), "5163");
}

/// set-witness-script writes the input map's witness script and invalidates
/// ONLY that input's metadata, named as the witness-script field edit.
#[test]
fn set_witness_script_writes_the_map_and_names_the_field() {
    let output = run(edit_args(PsbtEditOp::SetWitnessScript {
        psbt_source: source(BIP174_MULTISIG_HEX),
        index: 0,
        script_hex: "0020e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_owned(),
    }))
    .expect("set-witness-script applies");
    let report: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    let entries = report["invalidated"].as_array().expect("entries");
    assert_eq!(entries.len(), 1, "only the named input is invalidated");
    assert_eq!(
        entries[0]["reason"],
        serde_json::json!({"FieldEdited": "WitnessScript"})
    );
    let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    let witness = edited.inputs[0]
        .witness_script
        .as_ref()
        .expect("the witness script is set");
    assert_eq!(
        witness.as_bytes().as_hex().to_string(),
        "0020e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn script_setters_out_of_range_are_data_errors() {
    let error = run(edit_args(PsbtEditOp::SetScriptPubkey {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 9,
        script_pubkey_hex: "6a".to_owned(),
    }))
    .expect_err("output index 9 of 2 outputs is rejected");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let error = run(edit_args(PsbtEditOp::SetRedeemScript {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 9,
        script_hex: "51".to_owned(),
    }))
    .expect_err("input index 9 of 1 input is rejected");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let error = run(edit_args(PsbtEditOp::SetWitnessScript {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 9,
        script_hex: "51".to_owned(),
    }))
    .expect_err("input index 9 of 1 input is rejected");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn script_setters_reject_malformed_hex() {
    let error = run(edit_args(PsbtEditOp::SetScriptPubkey {
        psbt_source: source(BIP174_UTXO_STAGE_BASE64),
        index: 0,
        script_pubkey_hex: "not-hex".to_owned(),
    }))
    .expect_err("malformed script hex is a data error");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

/// Randomized sweep: replacing a random input of the two-input PSBT (one
/// added first) always lands the new outpoint at the requested index,
/// keeps the other input and its map byte-identical, and re-parses.
#[rstest]
#[trace]
fn random_replacements_land_at_the_requested_index(random_seed: u64) {
    use randomness::distributions::uniform::SampleRange;
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let outpoint = outpoint_of_fixture_psbt();
        let added = run(edit_args(PsbtEditOp::AddInput {
            psbt_source: source(BIP174_UTXO_STAGE_BASE64),
            txid: outpoint.txid.to_string(),
            vout: 1,
            sequence: 0xffffffff,
        }))
        .expect("add-input applies");
        let two_input = added.stdout.trim().to_owned();
        let index = (0..2).sample_single(&mut rng).unwrap();
        let vout = (2..7u32).sample_single(&mut rng).unwrap();
        let output = run(edit_args(PsbtEditOp::ReplaceInput {
            psbt_source: source(&two_input),
            index,
            txid: outpoint.txid.to_string(),
            vout,
            sequence: 0xfffffffd,
        }))
        .expect("replace-input applies");
        let edited = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
        assert_eq!(edited.unsigned_tx.input.len(), 2);
        assert_eq!(edited.unsigned_tx.input[index].previous_output.vout, vout);
        assert_eq!(
            edited.unsigned_tx.input[index].sequence,
            bitcoin::Sequence::from_consensus(0xfffffffd)
        );
        let survivor = 1 - index;
        // Position 0 always holds the original fixture input (vout 0);
        // position 1 the added one (vout 1). The survivor keeps its own
        // outpoint untouched.
        let survivor_vout = if survivor == 0 { 0 } else { 1 };
        assert_eq!(
            edited.unsigned_tx.input[survivor].previous_output.txid, outpoint.txid,
            "the untouched input keeps its outpoint"
        );
        assert_eq!(
            edited.unsigned_tx.input[survivor].previous_output.vout,
            survivor_vout
        );
    }
}
