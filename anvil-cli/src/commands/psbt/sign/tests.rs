//! Tests for `anvil psbt sign` via direct calls on parsed argument structs
//! (plus the clap boundary for the key slot). Fixtures: the BIP 174 "Input
//! 1" UTXO-stage vector (same bytes as the sibling psbt tests; provenance
//! there) and the Coinbin throwaway key (MIT, (c) 2014 OutCast3k), whose
//! secret is scalar 1. The load-bearing property: the key material
//! never appears in any output, and every produced partial signature
//! verifies through anvil-core's independent sighash path.

use super::*;
use crate::cli::{Cli, PsbtSignArgs};
use crate::commands::read_trimmed;
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_chain::ChainProfile;
use anvil_core::{SighashMode, SignatureValidity, verify};
use bitcoin::hashes::Hash;
use bitcoin::hashes::hash160::Hash as Hash160;
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::PsbtSighashType;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, ScriptHash, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
    Witness, absolute::LockTime, blockdata::transaction::Version,
};
use clap::CommandFactory as _;
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;
use std::str::FromStr as _;

/// BIP 174 "Input 1" UTXO stage: unsigned tx (1 input, 2 outputs), the spent
/// output in the non-witness UTXO, no signatures yet.
const BIP174_UTXO_STAGE_BASE64: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

/// BIP 174 "Input 2" P2SH-P2WSH 2-of-2 multisig with one partial signature.
const BIP174_MULTISIG_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";

/// BIP 174 unknown-field vector: an unsigned transaction with no UTXO data
/// for its input, so the input type is unknown and signing cannot proceed.
const BIP174_UNKNOWN_FIELD_HEX: &str = "70736274ff01003f0200000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff010000000000000000036a010000000000000a0f0102030405060708090f0102030405060708090a0b0c0d0e0f0000";

/// The Coinbin key (secret scalar 1) as compressed WIF, mainnet.
const COINBIN_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

/// The same key as UNCOMPRESSED WIF, mainnet: the encoding a legacy
/// uncompressed-key workflow uses.
const COINBIN_WIF_UNCOMPRESSED: &str = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";

/// The same key as testnet WIF (for wrong-network refusals).
const COINBIN_WIF_TESTNET: &str = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";

/// The Coinbin key's secret: scalar 1 (31 zero bytes, then 0x01 -- a
/// throwaway; spec section 2), the key whose WIF forms are pinned above.
fn coinbin_secret() -> SecretKey {
    let mut bytes = [0u8; 32];
    bytes[31] = 0x01;
    SecretKey::from_slice(&bytes).expect("scalar 1 is a valid key")
}

/// The P2WPKH witness program for a compressed public key.
fn p2wpkh_program(pubkey: &bitcoin::secp256k1::PublicKey) -> ScriptBuf {
    let pubkey_hash = WPubkeyHash::from_raw_hash(Hash160::hash(&pubkey.serialize()));
    ScriptBuf::new_p2wpkh(&pubkey_hash)
}

fn sign_args(psbt: &str, key: &str, inputs: &[usize]) -> PsbtSignArgs {
    PsbtSignArgs {
        psbt: psbt.to_owned(),
        profile: ChainProfile::Mainnet,
        input: inputs.to_vec(),
        path: None,
        key: key.to_owned(),
    }
}

/// The BIP 174 UTXO-stage vector with input 0's spent output re-pointed to
/// the Coinbin key's P2PKH, so the vector's own deterministic key can sign
/// it. `compressed` picks the pubkey form the prevout pays. Returns the
/// PSBT base64 and the (mutated) spent output for verification. The vector
/// stays immutable on disk; the mutation builds the signable scenario in
/// memory.
fn p2pkh_scenario(compressed: bool) -> (String, TxOut) {
    let mut psbt = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    let pubkey_hash = anvil_keys::pubkey::hash160(&anvil_keys::pubkey::from_secret(
        &coinbin_secret(),
        compressed,
    ));
    let script_pubkey = ScriptBuf::new_p2pkh(&pubkey_hash);
    let funding = psbt.inputs[0]
        .non_witness_utxo
        .as_mut()
        .expect("vector carries it");
    funding.output[0].script_pubkey = script_pubkey;
    let spent = funding.output[0].clone();
    (anvil_psbt::to_base64(&psbt), spent)
}

/// A one-input P2WPKH PSBT over `secret`'s compressed key: unsigned tx
/// spending txid 0x22..22, witness UTXO set. Returns the PSBT base64 and
/// the witness UTXO for verification.
fn p2wpkh_scenario(secret: &SecretKey) -> (String, TxOut) {
    let pubkey = secret.public_key(&Secp256k1::signing_only());
    let txout = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: p2wpkh_program(&pubkey),
    };
    let unsigned = Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                    [0x22u8; 32],
                )),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(unsigned).expect("unsigned tx is valid");
    psbt.inputs[0].witness_utxo = Some(txout.clone());
    (anvil_psbt::to_base64(&psbt), txout)
}

/// The single partial signature of input 0 as (pubkey bytes, sig hex).
/// The pubkey is the map key's own serialized form (compressed or
/// uncompressed per the flag it carries).
fn first_partial_sig(psbt: &bitcoin::psbt::Psbt) -> (Vec<u8>, String) {
    let entry = psbt.inputs[0]
        .partial_sigs
        .iter()
        .next()
        .expect("one partial signature");
    (entry.0.to_bytes(), entry.1.to_vec().as_hex().to_string())
}

#[test]
fn psbt_sign_p2pkh_adds_partial_signature_and_verifies() {
    let (psbt_base64, spent) = p2pkh_scenario(true);
    let output = run(sign_args(&psbt_base64, COINBIN_WIF_COMPRESSED, &[0])).expect("signs");
    assert_eq!(output.exit_code, EXIT_OK);
    // stdout is the signed PSBT in the interchange format; the partial
    // signature is there.
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
    let (pubkey_bytes, sig_hex) = first_partial_sig(&signed);
    // The signature verifies through anvil-core's independent sighash path.
    let validity = verify(
        &signed.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &sig_hex,
        &pubkey_bytes,
        &[Some(spent)],
    )
    .expect("digest computes");
    assert_eq!(validity, SignatureValidity::Valid);
    // stderr is the per-input JSON summary.
    let summary: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(summary["inputs"][0]["index"], 0);
    assert_eq!(summary["inputs"][0]["input_type"], "P2pkh");
    assert_eq!(summary["inputs"][0]["signature_added"], true);
    assert_eq!(
        summary["inputs"][0]["warnings"]
            .as_array()
            .expect("warnings array")
            .len(),
        0
    );
    // The key material never reaches either channel.
    assert!(!output.stdout.contains(COINBIN_WIF_COMPRESSED));
    assert!(!output.stderr.contains(COINBIN_WIF_COMPRESSED));
}

/// Regression: an uncompressed WIF signing an uncompressed-key P2PKH UTXO
/// finalizes to a scriptSig whose key hashes to the prevout's pubkey hash
/// (the OP_EQUALVERIFY property checked at broadcast) and the signature
/// verifies through anvil-core. A compressed map key here survives every
/// digest check and fails only at the prevout script.
#[test]
fn psbt_sign_uncompressed_wif_p2pkh_finalizes_and_verifies() {
    let (psbt_base64, spent) = p2pkh_scenario(false);
    let output = run(sign_args(&psbt_base64, COINBIN_WIF_UNCOMPRESSED, &[0])).expect("signs");
    assert_eq!(output.exit_code, EXIT_OK);
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    let (pubkey_bytes, sig_hex) = first_partial_sig(&signed);
    assert_eq!(
        pubkey_bytes.len(),
        65,
        "the map key is the uncompressed form"
    );

    // Finalize, then check BOTH layers of the broadcast property: the
    // scriptSig's pushed key hashes to the prevout's pubkey hash, and the
    // signature verifies through anvil-core on the final form.
    let outcome = anvil_psbt::finalize(&signed).expect("signed input finalizes");
    let final_tx = &outcome.transaction;
    let pushes: Vec<Vec<u8>> = final_tx.input[0]
        .script_sig
        .instructions()
        .map(|item| match item {
            Ok(bitcoin::blockdata::script::Instruction::PushBytes(data)) => {
                data.as_bytes().to_vec()
            }
            // The finalizer's P2PKH scriptSig is two pushes by
            // construction; anything else is a construction bug.
            Ok(bitcoin::blockdata::script::Instruction::Op(_)) | Err(_) => {
                panic!("the finalizer's scriptSig is push-only")
            }
        })
        .collect();
    assert_eq!(pushes.len(), 2);
    assert_eq!(
        pushes[1], pubkey_bytes,
        "the scriptSig pushes the map key's form"
    );
    let key = anvil_keys::pubkey::from_bytes(&pushes[1]).expect("the pushed key parses");
    let expected_hash =
        anvil_keys::pubkey::hash160(&anvil_keys::pubkey::from_secret(&coinbin_secret(), false));
    assert_eq!(anvil_keys::pubkey::hash160(&key), expected_hash);

    let validity = verify(
        final_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &sig_hex,
        &pubkey_bytes,
        &[Some(spent)],
    )
    .expect("digest computes");
    assert_eq!(validity, SignatureValidity::Valid);
    // The summary reports the same facts.
    let summary: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(summary["inputs"][0]["input_type"], "P2pkh");
    assert_eq!(summary["inputs"][0]["signature_added"], true);
}

#[test]
fn psbt_sign_p2sh_p2wpkh_signs_through_the_redeem_path() {
    let secret = coinbin_secret();
    let pubkey = secret.public_key(&Secp256k1::signing_only());
    let redeem = p2wpkh_program(&pubkey);
    // The BIP 174 vector re-pointed to P2SH-P2WPKH: witness UTXO pays the
    // P2SH script of the redeem program, the redeem script rides the map.
    let mut psbt = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    psbt.inputs[0].non_witness_utxo = None;
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(200_000_000),
        script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_raw_hash(Hash160::hash(
            redeem.as_bytes(),
        ))),
    });
    psbt.inputs[0].redeem_script = Some(redeem.clone());
    let psbt_base64 = anvil_psbt::to_base64(&psbt);

    let output = run(sign_args(&psbt_base64, COINBIN_WIF_COMPRESSED, &[0])).expect("signs");
    let summary: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(summary["inputs"][0]["input_type"], "P2shP2wpkh");

    // Finalize the signed PSBT, then verify the partial signature on the
    // final-form transaction: the redeem push in the scriptSig, signature
    // and key in the witness.
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    let outcome = anvil_psbt::finalize(&signed).expect("signed input finalizes");
    let final_tx = &outcome.transaction;
    assert_eq!(final_tx.input[0].witness.to_vec().len(), 2);
    let (pubkey_bytes, sig_hex) = first_partial_sig(&signed);
    let validity = verify(
        final_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &sig_hex,
        &pubkey_bytes,
        &[Some(TxOut {
            value: Amount::from_sat(200_000_000),
            script_pubkey: redeem,
        })],
    )
    .expect("digest computes");
    assert_eq!(validity, SignatureValidity::Valid);
}

#[test]
fn psbt_sign_is_idempotent_on_an_existing_signature() {
    let secret = coinbin_secret();
    let (first_unsigned, _) = p2wpkh_scenario(&secret);
    let first = run(sign_args(&first_unsigned, COINBIN_WIF_COMPRESSED, &[0])).expect("signs");
    let second = run(sign_args(first.stdout.trim(), COINBIN_WIF_COMPRESSED, &[0]))
        .expect("re-signing the signed PSBT succeeds");
    let summary: Value = serde_json::from_str(&second.stderr).expect("stderr is valid JSON");
    // The existing signature is kept, with the typed warning, and the
    // signature itself is byte-identical (deterministic nonces).
    assert_eq!(summary["inputs"][0]["signature_added"], false);
    let warnings = summary["inputs"][0]["warnings"]
        .as_array()
        .expect("warnings array");
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0], "existing_signature_kept");
    let first_signed = anvil_psbt::parse_base64(first.stdout.trim()).expect("base64 PSBT");
    let second_signed = anvil_psbt::parse_base64(second.stdout.trim()).expect("base64 PSBT");
    assert_eq!(second_signed.inputs[0].partial_sigs.len(), 1);
    assert_eq!(
        second_signed.inputs[0].partial_sigs,
        first_signed.inputs[0].partial_sigs
    );
}

/// A kept signature that no longer verifies (stale: made over a different
/// digest) is reported loudly and kept, never presented as added.
#[test]
fn psbt_sign_warns_when_a_kept_signature_does_not_verify() {
    let secret = coinbin_secret();
    let (first_unsigned, _) = p2wpkh_scenario(&secret);
    let first = run(sign_args(&first_unsigned, COINBIN_WIF_COMPRESSED, &[0])).expect("signs");
    // Corrupt the kept entry in place: a validly encoded signature over a
    // different digest, under the same key.
    let mut stale = anvil_psbt::parse_base64(first.stdout.trim()).expect("base64 PSBT");
    let (stale_pubkey, _) = first_partial_sig(&stale);
    let secp = Secp256k1::signing_only();
    let foreign = bitcoin::ecdsa::Signature::sighash_all(
        secp.sign_ecdsa(&Message::from_digest([0xAA; 32]), &secret),
    );
    let key = bitcoin::key::PublicKey::from_slice(&stale_pubkey).expect("map key parses");
    stale.inputs[0].partial_sigs.insert(key, foreign);
    let stale_base64 = anvil_psbt::to_base64(&stale);

    let second = run(sign_args(&stale_base64, COINBIN_WIF_COMPRESSED, &[0])).expect("re-signs");
    let summary: Value = serde_json::from_str(&second.stderr).expect("stderr is valid JSON");
    assert_eq!(summary["inputs"][0]["signature_added"], false);
    let warnings = summary["inputs"][0]["warnings"]
        .as_array()
        .expect("warnings array");
    assert_eq!(warnings.len(), 2, "keep fact + validity fact: {warnings:?}");
    assert_eq!(warnings[0], "existing_signature_kept");
    assert_eq!(warnings[1], "kept_signature_not_verifying");
    // The stale entry is kept byte-identical, never overwritten by the
    // fresh signature.
    let second_signed = anvil_psbt::parse_base64(second.stdout.trim()).expect("base64 PSBT");
    assert_eq!(
        second_signed.inputs[0].partial_sigs.get(&key),
        stale.inputs[0].partial_sigs.get(&key)
    );
}

#[test]
fn psbt_sign_two_requested_inputs_signs_both() {
    let secret = coinbin_secret();
    let pubkey = secret.public_key(&Secp256k1::signing_only());
    // A two-input PSBT, both inputs native P2WPKH to the same key.
    let txout = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: p2wpkh_program(&pubkey),
    };
    let unsigned = Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: (0..2)
            .map(|i| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        [0x22u8; 32],
                    )),
                    vout: i,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(19_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(unsigned).expect("unsigned tx is valid");
    psbt.inputs[0].witness_utxo = Some(txout.clone());
    psbt.inputs[1].witness_utxo = Some(txout);
    let psbt_base64 = anvil_psbt::to_base64(&psbt);

    let output = run(sign_args(&psbt_base64, COINBIN_WIF_COMPRESSED, &[0, 1])).expect("signs");
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
    assert_eq!(signed.inputs[1].partial_sigs.len(), 1);
    let summary: Value = serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    let rows = summary["inputs"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["index"], 0);
    assert_eq!(rows[1]["index"], 1);
    for row in rows {
        assert_eq!(row["input_type"], "P2wpkh");
        assert_eq!(row["signature_added"], true);
    }
}

#[test]
fn psbt_sign_wrong_network_wif_is_data_error() {
    let (psbt_base64, _) = p2pkh_scenario(true);
    let error = run(sign_args(&psbt_base64, COINBIN_WIF_TESTNET, &[0]))
        .expect_err("a testnet WIF must not sign on mainnet");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("version"), "{error}");
}

#[test]
fn psbt_sign_refuses_unsupported_input_shapes() {
    let secret = coinbin_secret();
    // Taproot witness UTXO: outside the signing surface.
    let (xonly, _) = bitcoin::secp256k1::XOnlyPublicKey::from_keypair(
        &bitcoin::secp256k1::Keypair::from_secret_key(&Secp256k1::signing_only(), &secret),
    );
    let mut taproot = anvil_psbt::parse_base64(BIP174_UTXO_STAGE_BASE64).expect("fixture parses");
    taproot.inputs[0].non_witness_utxo = None;
    taproot.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(200_000_000),
        // new_p2tr tweaks the key, so it needs a full verification context.
        script_pubkey: ScriptBuf::new_p2tr(&Secp256k1::new(), xonly, None),
    });
    let taproot_error = run(sign_args(
        &anvil_psbt::to_base64(&taproot),
        COINBIN_WIF_COMPRESSED,
        &[0],
    ))
    .expect_err("taproot is refused");
    assert!(
        taproot_error
            .to_string()
            .contains("unsupported script class"),
        "{taproot_error}"
    );

    // The BIP 174 multisig vector (P2SH-P2WSH): refused with the typed
    // unsupported-class error, like the finalizer refuses it.
    let multisig_error = run(sign_args(BIP174_MULTISIG_HEX, COINBIN_WIF_COMPRESSED, &[0]))
        .expect_err("multisig is refused");
    assert!(
        multisig_error
            .to_string()
            .contains("unsupported script class"),
        "{multisig_error}"
    );

    // An input with no UTXO at all (the BIP 174 unknown-field vector): the
    // type is unknown, the refusal names it.
    let unknown_error = run(sign_args(
        BIP174_UNKNOWN_FIELD_HEX,
        COINBIN_WIF_COMPRESSED,
        &[0],
    ))
    .expect_err("an input without UTXO data is refused");
    assert!(matches!(unknown_error, CliError::Data(_)), "exit code 3");
    assert!(
        unknown_error.to_string().contains("no UTXO"),
        "{unknown_error}"
    );
}

#[test]
fn psbt_sign_out_of_range_index_is_data_error() {
    let (psbt_base64, _) = p2pkh_scenario(true);
    let error = run(sign_args(&psbt_base64, COINBIN_WIF_COMPRESSED, &[7]))
        .expect_err("index 7 does not exist on a 1-input PSBT");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("out of range"), "{error}");
}

#[test]
fn psbt_sign_wif_with_path_is_data_error() {
    let (psbt_base64, _) = p2pkh_scenario(true);
    let mut args = sign_args(&psbt_base64, COINBIN_WIF_COMPRESSED, &[0]);
    args.path = Some("m/0'/1".to_owned());
    let error = run(args).expect_err("a WIF carries no derivation path");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("--path"), "{error}");
}

#[test]
fn psbt_sign_xprv_with_path_signs_the_derived_key() {
    // BIP 32 vector 1 master xprv (mainnet), derived to m/0'/1/2' before
    // signing; the P2WPKH scenario is built for the DERIVED key.
    let master = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    let path = bitcoin::bip32::DerivationPath::from_str("m/0'/1/2'").expect("published path");
    let derived = anvil_sign::derive_xprv(master, &path).expect("vector derivation");
    let (psbt_base64, txout) = p2wpkh_scenario(&derived.private_key);
    let mut args = sign_args(&psbt_base64, master, &[0]);
    args.path = Some("m/0'/1/2'".to_owned());
    let output = run(args).expect("signs with the derived key");
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    let (pubkey_bytes, sig_hex) = first_partial_sig(&signed);
    let validity = verify(
        &signed.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &sig_hex,
        &pubkey_bytes,
        &[Some(txout)],
    )
    .expect("digest computes");
    assert_eq!(validity, SignatureValidity::Valid);
}

#[test]
fn psbt_sign_honors_the_pinned_sighash_type() {
    let secret = coinbin_secret();
    let (psbt_base64, txout) = p2wpkh_scenario(&secret);
    let mut pinned = anvil_psbt::parse_base64(&psbt_base64).expect("scenario parses");
    pinned.inputs[0].sighash_type = Some(PsbtSighashType::from_u32(0x02));
    let pinned_base64 = anvil_psbt::to_base64(&pinned);
    let output = run(sign_args(&pinned_base64, COINBIN_WIF_COMPRESSED, &[0])).expect("signs");
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    let (pubkey_bytes, sig_hex) = first_partial_sig(&signed);
    // The signature commits under SIGHASH NONE, the input's pinned type.
    let validity = verify(
        &signed.unsigned_tx,
        0,
        SighashMode::None.to_consensus_u32(),
        &sig_hex,
        &pubkey_bytes,
        &[Some(txout)],
    )
    .expect("digest computes");
    assert_eq!(validity, SignatureValidity::Valid);
}

#[test]
fn psbt_sign_key_slot_accepts_only_dash() {
    // A key-looking value in the slot is a usage error (exit 2): there is
    // no argv form for key material at all.
    let error = Cli::try_parse_from([
        "anvil",
        "psbt",
        "sign",
        "cHNidP8",
        "--profile",
        "mainnet",
        "--input",
        "0",
        COINBIN_WIF_COMPRESSED,
    ])
    .expect_err("a key on argv must not parse");
    assert_eq!(error.exit_code(), 2);
    assert!(error.to_string().contains("no argv form for key material"));

    // The slot is required: omitting it is a usage error too.
    let error = Cli::try_parse_from([
        "anvil",
        "psbt",
        "sign",
        "cHNidP8",
        "--profile",
        "mainnet",
        "--input",
        "0",
    ])
    .expect_err("the stdin key slot is required");
    assert_eq!(error.exit_code(), 2);

    // `--input` is required: at least one index must be named.
    let error = Cli::try_parse_from([
        "anvil",
        "psbt",
        "sign",
        "cHNidP8",
        "--profile",
        "mainnet",
        "-",
    ])
    .expect_err("signing without a named input is a usage error");
    assert_eq!(error.exit_code(), 2);
}

/// The key slot carries `-` through the clap boundary, and the sign
/// command's help documents why there is no argv form.
#[test]
fn psbt_sign_key_slot_documents_the_stdin_only_design() {
    let parsed = Cli::try_parse_from([
        "anvil",
        "psbt",
        "sign",
        "cHNidP8",
        "--profile",
        "mainnet",
        "--input",
        "0",
        "-",
    ])
    .expect("the stdin form parses");
    let Cli {
        command:
            crate::cli::Command::Psbt(crate::cli::PsbtCommand {
                subcommand: crate::cli::PsbtSubcommand::Sign(args),
            }),
    } = parsed
    else {
        panic!("wrong command shape");
    };
    assert_eq!(args.key, "-");

    // render_help needs a mutable command handle, hence the _mut lookups.
    let help = Cli::command()
        .find_subcommand_mut("psbt")
        .and_then(|psbt| psbt.find_subcommand_mut("sign"))
        .expect("the sign subcommand exists")
        .render_help()
        .to_string();
    assert!(help.contains("no argv form for key material"), "{help}");
}

#[test]
fn psbt_sign_stdin_key_path_works_end_to_end() {
    // What `printf '\n<WIF>\n' | anvil psbt sign ... -` hands the resolver:
    // the same key material signs identically however it entered the
    // function (the clap boundary refuses every argv form but `-`).
    let from_stdin = read_trimmed(&mut format!("\n{COINBIN_WIF_COMPRESSED}\n").as_bytes())
        .expect("stdin read succeeds");
    let (psbt_base64, _) = p2pkh_scenario(true);
    let via_stdin = run(sign_args(&psbt_base64, &from_stdin, &[0])).expect("stdin form signs");
    let direct = run(sign_args(&psbt_base64, COINBIN_WIF_COMPRESSED, &[0])).expect("signs");
    assert_eq!(via_stdin.stdout, direct.stdout);
    assert_eq!(via_stdin.exit_code, direct.exit_code);
}

#[test]
fn psbt_sign_psbt_and_key_cannot_both_read_stdin() {
    // Both the PSBT operand and the key slot ask for `-`: one stream, read
    // once per process, so the combination is refused before any read.
    let error =
        run(sign_args("-", "-", &[0])).expect_err("both operands asking for stdin is impossible");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("only one operand"), "{error}");
}

/// Randomized round trip: a random key's P2WPKH input, signed through the
/// command (key as WIF), verifies through anvil-core's sighash path.
#[rstest]
#[trace]
fn randomized_p2wpkh_sign_via_cli_verifies(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let (psbt_base64, txout) = p2wpkh_scenario(&secret);
    let wif = anvil_keys::wif::encode(&secret, true, ChainProfile::Mainnet);
    let output = run(sign_args(&psbt_base64, &wif, &[0])).expect("signs");
    let signed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is base64 PSBT");
    let (pubkey_bytes, sig_hex) = first_partial_sig(&signed);
    let validity = verify(
        &signed.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &sig_hex,
        &pubkey_bytes,
        &[Some(txout)],
    )
    .expect("digest computes");
    assert_eq!(validity, SignatureValidity::Valid);
    // The WIF never reaches either output channel.
    assert!(!output.stdout.contains(&wif));
    assert!(!output.stderr.contains(&wif));
}
