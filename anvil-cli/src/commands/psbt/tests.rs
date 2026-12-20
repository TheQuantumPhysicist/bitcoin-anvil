//! Tests for `anvil psbt inspect|combine|finalize|extract` via direct calls
//! on parsed argument structs. Fixture PSBTs are the BIP 174 vectors (same
//! bytes as anvil-psbt's fixtures.rs; provenance there), fed through
//! anvil-psbt's public parse API.

use super::*;
use crate::cli::{
    Format, PsbtCombineArgs, PsbtEncoding, PsbtExtractArgs, PsbtFinalizeArgs, PsbtInspectArgs,
};
use crate::error::CliError;
use crate::output::EXIT_OK;
use bitcoin::hashes::Hash as _;
use bitcoin::hex::FromHex as _;
use clap::Parser as _;
use serde_json::Value;

/// BIP 174 "Input 1" UTXO stage: unsigned tx (1 input, 2 outputs), the spent
/// output in the non-witness UTXO, no signatures yet.
const BIP174_UTXO_STAGE_BASE64: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

/// BIP 174 "Input 2" P2SH-P2WSH 2-of-2 multisig with ONE of the two partial
/// signatures and the witness UTXO.
const BIP174_MULTISIG_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";

/// BIP 174 unknown-field vector: an unsigned transaction with no UTXO data
/// for its input, so the input type is Unknown.
const BIP174_UNKNOWN_FIELD_HEX: &str = "70736274ff01003f0200000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff010000000000000000036a010000000000000a0f0102030405060708090f0102030405060708090a0b0c0d0e0f0000";

/// BIP 174 invalid vector 1: raw transaction bytes, not a PSBT (magic fails).
const BIP174_INVALID_MAGIC_HEX: &str = "0200000001268171371edff285e937adeea4b37b78000c0566cbb3ad64641713ca42171bf6000000006a473044022070b2245123e6bf474d60c5b50c043d4c691a5d2435f09a34a7662a9dc251790a022001329ca9dacf280bdf30740ec0390422422c81cb45839457aeb76fc12edd95b3012102657d118d3357b8e0f4c2cd46db7b39f6d9c38d9a70abcb9b2de5dc8dbfe4ce31feffffff02d3dff505000000001976a914d0c59903c5bac2868760e90fd521a4665aa7652088ac00e1f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787b32e1300";

fn inspect_args(psbt: &str, format: Format) -> PsbtInspectArgs {
    PsbtInspectArgs {
        psbt: psbt.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        encoding: PsbtEncoding::Auto,
        format,
    }
}

#[test]
fn inspect_json_pins_fields_and_fee() {
    let output =
        inspect(inspect_args(BIP174_UTXO_STAGE_BASE64, Format::Json)).expect("fixture inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    // The fee comes from the PSBT's own non-witness UTXO on the same seam as
    // tx decode: 200,000,000 sat in, 99,999,699 + 100,000,000 sat out.
    assert_eq!(parsed["fee"]["exact"]["fee_sats"], 301);
    assert_eq!(parsed["fee"]["exact"]["sat_per_vbyte_floor"], 2);
    assert_eq!(parsed["inputs"].as_array().unwrap().len(), 1);
    assert_eq!(
        parsed["inputs"][0]["non_witness_utxo"]["spent_output"]["value_sat"],
        200000000
    );
    assert_eq!(parsed["outputs"].as_array().unwrap().len(), 2);
    // Money never appears as a float.
    assert!(!output.stdout.contains("0.2"));
    // Missing-for-finalization is per input: the P2PKH input lacks its
    // signature.
    assert_eq!(parsed["missing"]["inputs"][0]["input_type"], "P2pkh");
    let missing = parsed["missing"]["inputs"][0]["missing_for_finalization"]
        .as_array()
        .unwrap();
    assert!(
        missing.iter().any(|field| field == "PartialSignature"),
        "P2PKH input misses its signature: {missing:?}"
    );
}

#[test]
fn inspect_human_renders_the_same_facts() {
    let output =
        inspect(inspect_args(BIP174_UTXO_STAGE_BASE64, Format::Human)).expect("fixture inspects");
    assert!(output.stdout.contains("psbt: txid "));
    assert!(output.stdout.contains("input 0: type P2pkh"));
    assert!(output.stdout.contains("non-witness utxo: "));
    assert!(output.stdout.contains("missing for signing: "));
    assert!(
        output
            .stdout
            .contains("missing for finalization: PartialSignature")
    );
    assert!(output.stdout.contains("fee: 301 sat (2 sat/vbyte floor)"));
}

#[test]
fn inspect_hex_form_matches_base64_form() {
    let bytes = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    let hex_form = bitcoin::psbt::Psbt::serialize(&bytes).to_lower_hex_string();
    let from_base64 = inspect(inspect_args(BIP174_UTXO_STAGE_BASE64, Format::Json))
        .expect("base64 form inspects");
    let from_hex = inspect(inspect_args(&hex_form, Format::Json)).expect("hex form inspects");
    assert_eq!(from_base64.stdout, from_hex.stdout);
}

#[test]
fn inspect_explicit_encoding_overrides_detection() {
    let forced_base64 = PsbtInspectArgs {
        encoding: PsbtEncoding::Base64,
        ..inspect_args(BIP174_UTXO_STAGE_BASE64, Format::Json)
    };
    inspect(forced_base64).expect("explicit base64 accepts a base64 string");

    let forced_hex = PsbtInspectArgs {
        encoding: PsbtEncoding::Hex,
        ..inspect_args(BIP174_UTXO_STAGE_BASE64, Format::Json)
    };
    let error = inspect(forced_hex).expect_err("explicit hex refuses a base64 string");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn inspect_malformed_input_is_structured_data_error() {
    let error = inspect(inspect_args(BIP174_INVALID_MAGIC_HEX, Format::Json))
        .expect_err("a non-PSBT is a data error");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("magic"));
}

#[test]
fn inspect_fee_is_unknown_when_utxo_data_is_absent() {
    let output =
        inspect(inspect_args(BIP174_UNKNOWN_FIELD_HEX, Format::Json)).expect("fixture inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    assert_eq!(parsed["fee"]["unknown"]["missing_count"], 1);
    assert_eq!(parsed["missing"]["inputs"][0]["input_type"], "Unknown");
}

/// The JSON pins the exact spend: per-input outpoint (txid + vout) and
/// sequence from the unsigned transaction, plus the raw unsigned-transaction
/// hex whose TXID is the reported global txid (spec section 10).
#[test]
fn inspect_json_pins_outpoint_sequence_and_unsigned_tx_hex() {
    let psbt = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    let output = inspect(inspect_args(BIP174_UTXO_STAGE_BASE64, Format::Json)).expect("inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("stdout is valid JSON");
    let outpoint = &parsed["inputs"][0]["outpoint"];
    assert_eq!(
        outpoint["txid"],
        psbt.unsigned_tx.input[0].previous_output.txid.to_string()
    );
    assert_eq!(outpoint["vout"], 0);
    assert_eq!(parsed["inputs"][0]["sequence"], 0xffff_fffe_u32);
    // Consistent fixture: no input warnings.
    assert_eq!(parsed["inputs"][0]["warnings"].as_array().unwrap().len(), 0);
    let hex = parsed["global"]["unsigned_tx_hex"].as_str().unwrap();
    assert_eq!(
        hex,
        bitcoin::consensus::serialize(&psbt.unsigned_tx).to_lower_hex_string()
    );
    // The txid cross-check: the reported txid is the raw hex's own TXID.
    let raw = Vec::<u8>::from_hex(hex).expect("hex decodes");
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).expect("tx parses");
    assert_eq!(tx.compute_txid().to_string(), parsed["global"]["txid"]);
}

/// A non-witness UTXO that is not the outpoint's own transaction is
/// refused: its value must never reach the fee view (exit 3, policy
/// refusal).
#[test]
fn inspect_refuses_non_witness_utxo_txid_mismatch() {
    let mut psbt = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    let mut embedded = psbt.inputs[0]
        .non_witness_utxo
        .take()
        .expect("fixture has one");
    embedded.output[0].value = Amount::from_sat(embedded.output[0].value.to_sat() + 1);
    let tampered = anvil_psbt::to_base64(&{
        psbt.inputs[0].non_witness_utxo = Some(embedded);
        psbt
    });
    let error = inspect(inspect_args(&tampered, Format::Json))
        .expect_err("a substituted UTXO is a policy refusal");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let message = error.to_string();
    assert!(
        message.contains("does not match the outpoint's txid"),
        "{message}"
    );
    assert!(message.contains("input 0"), "{message}");
}

fn combine_args(operands: &[&str]) -> PsbtCombineArgs {
    PsbtCombineArgs {
        psbt_a: operands[0].to_owned(),
        psbt_b: operands[1].to_owned(),
        more: operands[2..]
            .iter()
            .map(|operand| operand.to_string())
            .collect(),
        encoding: PsbtEncoding::Auto,
    }
}

#[test]
fn combine_self_is_idempotent_and_output_reparss() {
    let output = combine(combine_args(&[BIP174_MULTISIG_HEX, BIP174_MULTISIG_HEX]))
        .expect("self combine merges");
    assert_eq!(output.exit_code, EXIT_OK);
    let merged = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(merged.inputs[0].partial_sigs.len(), 1);
}

#[test]
fn combine_folds_three_operands() {
    let output = combine(combine_args(&[
        BIP174_MULTISIG_HEX,
        BIP174_MULTISIG_HEX,
        BIP174_MULTISIG_HEX,
    ]))
    .expect("three-way self combine merges");
    anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
}

#[test]
fn combine_disjoint_signers_merge_into_one_sig_set() {
    let mut second_signer = anvil_psbt::parse_hex(BIP174_MULTISIG_HEX).expect("fixture parses");
    let (key, signature) = random_partial_sig();
    second_signer.inputs[0].partial_sigs.insert(key, signature);
    let second_base64 = anvil_psbt::to_base64(&second_signer);
    let output = combine(combine_args(&[BIP174_MULTISIG_HEX, &second_base64]))
        .expect("disjoint signatures merge");
    let merged = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert_eq!(merged.inputs[0].partial_sigs.len(), 2);
}

#[test]
fn combine_different_transactions_is_data_error() {
    let error = combine(combine_args(&[
        BIP174_UTXO_STAGE_BASE64,
        BIP174_MULTISIG_HEX,
    ]))
    .expect_err("different unsigned transactions cannot combine");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("different transactions"));
}

#[test]
fn combine_conflicting_witness_utxo_is_data_error() {
    let mut conflicting = anvil_psbt::parse_hex(BIP174_MULTISIG_HEX).expect("fixture parses");
    let mut utxo = conflicting.inputs[0].witness_utxo.clone().unwrap();
    utxo.value = Amount::from_sat(utxo.value.to_sat() + 1);
    conflicting.inputs[0].witness_utxo = Some(utxo);
    let conflicting_base64 = anvil_psbt::to_base64(&conflicting);
    let error = combine(combine_args(&[BIP174_MULTISIG_HEX, &conflicting_base64]))
        .expect_err("conflicting values must not silently pick a side");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("conflicting"));
}

#[test]
fn finalize_blocked_signature_is_structured_data_error() {
    // 2-of-2 multisig with one signature: the missing second signature is
    // named, and the report still names the input type.
    let error = finalize(PsbtFinalizeArgs {
        psbt: BIP174_MULTISIG_HEX.to_owned(),
        encoding: PsbtEncoding::Auto,
    })
    .expect_err("one of two signatures cannot finalize");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let message = error.to_string();
    assert!(message.contains("cannot be finalized"));
    assert!(message.contains("PartialSignature"));
}

#[test]
fn finalize_unsupported_type_is_data_error() {
    // No UTXO data: the input type cannot be determined, so finalization
    // refuses instead of guessing.
    let error = finalize(PsbtFinalizeArgs {
        psbt: BIP174_UNKNOWN_FIELD_HEX.to_owned(),
        encoding: PsbtEncoding::Auto,
    })
    .expect_err("an undetermined input type never finalizes");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("UnsupportedType"));
}

#[test]
fn finalize_signer_output_reparss_with_final_fields() {
    let psbt = signed_p2wpkh_psbt();
    let base64 = anvil_psbt::to_base64(&psbt);
    let output = finalize(PsbtFinalizeArgs {
        psbt: base64,
        encoding: PsbtEncoding::Auto,
    })
    .expect("signed P2WPKH finalizes");
    let finalized = anvil_psbt::parse_base64(output.stdout.trim()).expect("output is base64 PSBT");
    assert!(
        finalized.inputs[0].final_script_witness.is_some(),
        "finalization filled the witness"
    );
}

#[test]
fn extract_yields_the_finalized_transaction_hex() {
    let base64 = anvil_psbt::to_base64(&signed_p2wpkh_psbt());
    let output = extract(PsbtExtractArgs {
        psbt: base64,
        encoding: PsbtEncoding::Auto,
    })
    .expect("signed P2WPKH extracts");
    assert_eq!(output.exit_code, EXIT_OK);
    let raw = Vec::<u8>::from_hex(output.stdout.trim()).expect("output is transaction hex");
    let tx = anvil_core::parse_tx(&raw).expect("extracted transaction parses");
    assert_eq!(tx.input[0].witness.len(), 2, "witness is [sig, pubkey]");
}

#[test]
fn usage_errors_exit_with_code_two() {
    // add-output requires --profile (clap-enforced, spec 20).
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "psbt",
        "edit",
        "add-output",
        "--psbt",
        BIP174_UTXO_STAGE_BASE64,
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "1000",
    ])
    .expect_err("missing --profile is a usage error");
    assert_eq!(error.exit_code(), 2);
}

/// A throwaway valid ECDSA partial signature over a random message; the
/// finalizer serializes signatures and never verifies them.
fn random_partial_sig() -> (bitcoin::PublicKey, bitcoin::ecdsa::Signature) {
    use crate::test_util::{random_secret, rng_from};
    use bitcoin::secp256k1::{Message, Secp256k1};
    let secp = Secp256k1::signing_only();
    let secret = random_secret(&mut rng_from(7));
    let message = Message::from_digest([42; 32]);
    let signature = secp.sign_ecdsa(&message, &secret);
    (
        bitcoin::PublicKey::new(secret.public_key(&secp)),
        bitcoin::ecdsa::Signature::sighash_all(signature),
    )
}

/// A signed 1-input P2WPKH PSBT: witness UTXO present, one partial
/// signature, output values below the input so the engine's extraction fee
/// check passes. Throwaway key material only.
fn signed_p2wpkh_psbt() -> bitcoin::psbt::Psbt {
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Version;
    use bitcoin::psbt;
    use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid};
    let (key, signature) = random_partial_sig();
    let spk = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_raw_hash(
        bitcoin::hashes::hash160::Hash::hash(&key.to_bytes()),
    ));
    let utxo = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: spk.clone(),
    };
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([7u8; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: spk,
        }],
    };
    let mut psbt = psbt::Psbt::from_unsigned_tx(tx).expect("unsigned tx is PSBT-legal");
    psbt.inputs[0].witness_utxo = Some(utxo);
    psbt.inputs[0].partial_sigs.insert(key, signature);
    psbt
}
