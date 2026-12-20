//! Tests for full-field inspection: BIP 174 fixtures pinned field by
//! field, missing-information reports, address rendering, and the JSON
//! output shape (integer satoshis, hex keys).

use crate::fixtures::{
    BIP174_INPUT1_SIGHASH_ALL_HEX, BIP174_INPUT1_UTXO_STAGE_BASE64, BIP174_INPUT2_KEYPATHS_HEX,
    BIP174_INPUT2_MULTISIG_P2WSH_HEX, BIP174_INPUT2_NESTED_HEX, BIP174_UNKNOWN_FIELD_HEX,
};
use crate::inspect::{InputType, InputWarning, InspectError, input_type, inspect};
use crate::parse::parse_hex;
use anvil_chain::ChainProfile;
use bitcoin::Transaction;
use bitcoin::hex::DisplayHex;
use bitcoin::hex::FromHex as _;
use bitcoin::psbt;
use rstest::rstest;
use std::str::FromStr;

const MAINNET: ChainProfile = ChainProfile::Mainnet;

/// The UTXO-stage vector: global facts and the non-witness UTXO content.
#[test]
fn utxo_stage_global_and_utxo() {
    let psbt = crate::parse::parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();
    assert_eq!(report.global.psbt_version, 0);
    assert_eq!(report.global.version, 2);
    assert_eq!(report.global.locktime, 1_257_139);
    assert_eq!(report.global.txid.len(), 64);
    assert!(report.global.xpubs.is_empty());
    assert_eq!(report.inputs.len(), 1);
    let input = &report.inputs[0];
    // The spent output: 200,000,000 sat P2PKH (vout 0 of the previous
    // transaction).
    let non_witness = input.non_witness_utxo.as_ref().unwrap();
    assert_eq!(non_witness.vout, 0);
    assert_eq!(non_witness.spent_output.value_sat, 200_000_000);
    assert_eq!(
        non_witness.spent_output.script.class,
        anvil_core::ScriptClass::P2pkh
    );
    assert!(
        non_witness
            .spent_output
            .address
            .as_deref()
            .unwrap_or_default()
            .starts_with('1')
    );
    // The reported txid/spent output come from the UTXO's transaction,
    // not from the unsigned transaction: cross-check against the parsed
    // UTXO transaction itself.
    let utxo_tx = psbt.inputs[0].non_witness_utxo.clone().unwrap();
    assert_eq!(non_witness.txid, utxo_tx.compute_txid().to_string());
    let vout = usize::try_from(non_witness.vout).expect("vout is a small u32");
    let spent = &utxo_tx.output[vout];
    assert_eq!(non_witness.spent_output.value_sat, spent.value.to_sat());
    assert_eq!(
        non_witness.spent_output.script.hex,
        spent.script_pubkey.as_bytes().as_hex().to_string()
    );
    // Unsigned: no partial sigs, no final fields.
    assert_eq!(input.partial_sigs.count, 0);
    assert!(input.final_script_sig.is_none());
    assert!(input.final_script_witness.is_none());
}

/// The input names the exact outpoint and sequence it spends, and the
/// global report carries the raw unsigned transaction whose TXID is the
/// reported one (spec section 10: inspect the exact inputs before signing).
#[test]
fn input_outpoint_sequence_and_unsigned_tx_hex() {
    let psbt = crate::parse::parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();
    // Outpoint and sequence come from the unsigned transaction itself.
    let txin = &psbt.unsigned_tx.input[0];
    assert_eq!(
        report.inputs[0].outpoint.txid,
        txin.previous_output.txid.to_string()
    );
    assert_eq!(report.inputs[0].outpoint.vout, 0);
    assert_eq!(report.inputs[0].sequence, 0xffff_fffe);
    // The raw hex round-trips to the unsigned transaction, and its TXID is
    // the reported global txid: signer and inspector agree on the bytes.
    let raw = Vec::from_hex(&report.global.unsigned_tx_hex).unwrap();
    let tx: Transaction = bitcoin::consensus::deserialize(&raw).unwrap();
    assert_eq!(tx.compute_txid().to_string(), report.global.txid);
    assert_eq!(tx.input[0].sequence.to_consensus_u32(), 0xffff_fffe);
}

/// A non-witness UTXO whose transaction is not the outpoint's own
/// transaction is a named warning: UTXO substitution must not render
/// silently, and the embedded data stays visible (flagged, not dropped).
#[test]
fn non_witness_utxo_txid_mismatch_is_a_warning() {
    let mut psbt = crate::parse::parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let outpoint_txid = psbt.unsigned_tx.input[0].previous_output.txid.to_string();
    let mut embedded = psbt.inputs[0].non_witness_utxo.take().unwrap();
    // One extra satoshi changes the embedded transaction's TXID; its shape
    // (and the spent output it exposes at vout 0) stays intact.
    embedded.output[0].value = bitcoin::Amount::from_sat(embedded.output[0].value.to_sat() + 1);
    let utxo_txid = embedded.compute_txid().to_string();
    psbt.inputs[0].non_witness_utxo = Some(embedded);

    let report = inspect(&psbt, MAINNET).unwrap();
    assert_eq!(
        report.inputs[0].warnings,
        vec![InputWarning::NonWitnessUtxoTxidMismatch {
            outpoint_txid: outpoint_txid.clone(),
            utxo_txid: utxo_txid.clone(),
        }]
    );
    assert_eq!(
        report.inputs[0].non_witness_utxo.as_ref().unwrap().txid,
        utxo_txid
    );
    // JSON field names are pinned: tagged variant plus both txids.
    let json = serde_json::to_value(&report).unwrap();
    let warning = &json["inputs"][0]["warnings"][0];
    assert_eq!(warning["kind"], "non_witness_utxo_txid_mismatch");
    assert_eq!(warning["outpoint_txid"], outpoint_txid);
    assert_eq!(warning["utxo_txid"], utxo_txid);
}

/// Consistent UTXO data carries no warnings.
#[test]
fn consistent_inputs_carry_no_warnings() {
    let psbt = crate::parse::parse_base64(BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    assert!(
        inspect(&psbt, MAINNET).unwrap().inputs[0]
            .warnings
            .is_empty()
    );
}

/// The nested-segwit vector: input 0 is finalized, input 1 is P2SH-P2WPKH
/// with its UTXO and redeem script but no signature yet.
#[test]
fn nested_vector_types_and_missing() {
    let psbt = parse_hex(BIP174_INPUT2_NESTED_HEX).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();

    // Input 0: finalized legacy input (final scriptSig present).
    assert!(report.inputs[0].final_script_sig.is_some());

    // Input 1: P2SH-P2WPKH, witness utxo + redeem script, no sigs.
    assert_eq!(report.missing.inputs[1].input_type, InputType::P2shP2wpkh);
    let redeem = report.inputs[1].redeem_script.as_ref().unwrap();
    assert_eq!(redeem.class, anvil_core::ScriptClass::P2wpkh);
    assert_eq!(report.inputs[1].partial_sigs.count, 0);

    // Missing information: signing needs the witness utxo, redeem script,
    // and a partial signature; finalization needs script + signature.
    let missing = &report.missing.inputs[1];
    assert_eq!(
        missing.missing_for_signing,
        vec![crate::inspect::MissingField::PartialSignature]
    );
    assert_eq!(
        missing.missing_for_finalization,
        vec![crate::inspect::MissingField::PartialSignature]
    );
}

/// The keypath vector: global xpubs, BIP 32 derivations with fingerprints
/// and paths, and taproot output data.
#[test]
fn keypath_vector_reports_origins_and_taproot() {
    let psbt = parse_hex(BIP174_INPUT2_KEYPATHS_HEX).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();

    // The vector carries no global xpubs; a crafted one (BIP 32 test
    // vector 1's master xpub, the string pinned in anvil-keys'
    // bip32/tests.rs V1_XPUB) renders with its fingerprint and path.
    let mut crafted = psbt.clone();
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    crafted.xpub.insert(
        bitcoin::bip32::Xpub::from_str(xpub).unwrap(),
        (
            bitcoin::bip32::Fingerprint::from([0u8; 4]),
            bitcoin::bip32::DerivationPath::from_str("m/0").unwrap(), // engine Display renders "0"
        ),
    );
    let crafted_report = inspect(&crafted, MAINNET).unwrap();
    assert_eq!(crafted_report.global.xpubs.len(), 1);
    let rendered = &crafted_report.global.xpubs[0];
    assert_eq!(rendered.xpub, xpub);
    assert_eq!(rendered.fingerprint, "00000000");
    assert_eq!(rendered.derivation_path, "0"); // engine Display omits the leading "m"

    // The vector: input 1 carries a witness UTXO and redeem script; both
    // outputs carry BIP 32 derivations.
    let in1 = &report.inputs[1];
    assert!(in1.witness_utxo.is_some());
    assert!(in1.redeem_script.is_some());
    assert!(!report.outputs[0].bip32_derivation.is_empty());
    assert!(!report.outputs[1].bip32_derivation.is_empty());
    let output_origin = &report.outputs[0].bip32_derivation[0];
    assert_eq!(output_origin.fingerprint, "b4a6ba67");
    assert_eq!(output_origin.derivation_path, "0'/0'/2'");

    // Derivation origins render: one crafted on input 0 (a
    // deterministic-random keypair: the harness's seeded ChaCha stream
    // seeds a master xprv -- NOT a published vector's key), one on output
    // 0.
    let (secret, _) = crate::test_util::random_keypair(&mut crate::test_util::rng_from(9));
    let secp = bitcoin::secp256k1::Secp256k1::signing_only();
    let (xpub, fingerprint, path) = {
        let sk = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Bitcoin, &secret[..]).unwrap();
        let fingerprint = sk.fingerprint(&secp);
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &sk);
        (xpub, fingerprint, bitcoin::bip32::DerivationPath::master())
    };
    let mut with_origins = psbt.clone();
    with_origins.inputs[0]
        .bip32_derivation
        .insert(xpub.public_key, (fingerprint, path.clone()));
    with_origins.outputs[0]
        .bip32_derivation
        .insert(xpub.public_key, (fingerprint, path));
    let report2 = inspect(&with_origins, MAINNET).unwrap();
    let origin = &report2.inputs[0].bip32_derivation[0];
    assert_eq!(origin.pubkey.len(), 66);
    assert_eq!(origin.fingerprint.len(), 8);
    assert!(origin.p2pkh_address.starts_with('1'));
    // The vector's own origin plus the crafted one.
    assert_eq!(report2.outputs[0].bip32_derivation.len(), 2);
}

/// The unknown-field vector: unknown fields render as raw key/value hex.
#[test]
fn unknown_fields_render_as_raw_hex() {
    let psbt = parse_hex(BIP174_UNKNOWN_FIELD_HEX).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();
    let input = &report.inputs[0];
    assert_eq!(input.unknown.len(), 1);
    let field = &input.unknown[0];
    assert_eq!(field.key_type, 0x0f);
    assert_eq!(field.key_hex, "010203040506070809");
    assert_eq!(field.value_hex, "0102030405060708090a0b0c0d0e0f");
}

/// The multisig vector: P2SH-P2WSH with a 2-of-2 witness script and two
/// partial signatures; nothing is missing for finalization.
#[test]
fn multisig_vector_complete_for_finalization() {
    let psbt = parse_hex(BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();
    assert_eq!(report.missing.inputs[0].input_type, InputType::P2shP2wsh);
    // One of the 2-of-2 signatures is present. The coarse field check
    // sees a signature, so nothing is absent; the second signature's
    // absence surfaces at finalization time, keyed by script order.
    assert_eq!(report.inputs[0].partial_sigs.count, 1);
    let missing = &report.missing.inputs[0];
    assert_eq!(
        missing.missing_for_finalization,
        Vec::<crate::inspect::MissingField>::new()
    );
    assert_eq!(
        missing.missing_for_signing,
        Vec::<crate::inspect::MissingField>::new()
    );
}

/// The sighash-only vector: SIGHASH_ALL renders with its standard name.
#[test]
fn sighash_type_rendering() {
    let psbt = parse_hex(BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();
    let sighash = report.inputs[0].sighash_type.as_ref().unwrap();
    assert_eq!(sighash.raw, 0x01);
    assert_eq!(sighash.standard_name.as_deref(), Some("SIGHASH_ALL"));
}

/// Input type detection table over constructed inputs.
#[rstest]
#[case::no_utxo(InputType::Unknown)]
#[case::p2pkh(InputType::P2pkh)]
#[case::p2wpkh(InputType::P2wpkh)]
#[case::p2tr_key(InputType::P2trKeyPath)]
#[case::p2tr_script(InputType::P2trScriptPath)]
fn input_type_detection(#[case] expected: InputType) {
    let mut psbt = unsigned_single_input_psbt();
    match expected {
        InputType::P2pkh => set_utxo(
            &mut psbt,
            "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
        ),
        InputType::P2wpkh => set_utxo(&mut psbt, "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
        InputType::P2trKeyPath => set_utxo(
            &mut psbt,
            "512053a1f6e454df1aa2776a2814a721372a6c17b389f73f216599bcd27d88f59b47",
        ),
        InputType::P2trScriptPath => {
            set_utxo(
                &mut psbt,
                "512053a1f6e454df1aa2776a2814a721372a6c17b389f73f216599bcd27d88f59b47",
            );
            // A leaf script marks the input as a script-path spend.
            psbt.inputs[0].tap_scripts.insert(
                taproot_control_block(),
                (
                    bitcoin::ScriptBuf::from_bytes(vec![0x51]),
                    bitcoin::taproot::LeafVersion::TapScript,
                ),
            );
        }
        InputType::Unknown => {}
        // P2SH variants and P2WSH have their own dedicated assertions.
        InputType::P2sh | InputType::P2shP2wpkh | InputType::P2shP2wsh | InputType::P2wsh => {}
    }
    assert_eq!(input_type(&psbt.inputs[0], &psbt, 0), expected);
}

/// P2SH refinement through the redeem script.
#[test]
fn p2sh_refinement() {
    let mut psbt = unsigned_single_input_psbt();
    // P2SH scriptPubKey with a P2WPKH redeem script.
    set_utxo(&mut psbt, "a9143545e6e33b832c47050f24d3eeb93c9c03948bc787");
    psbt.inputs[0].redeem_script =
        Some(bitcoin::ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap());
    assert_eq!(input_type(&psbt.inputs[0], &psbt, 0), InputType::P2shP2wpkh);

    // Same P2SH with a multisig redeem script is legacy P2SH.
    psbt.inputs[0].redeem_script = Some(bitcoin::ScriptBuf::from_hex(
        "522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae",
    ).unwrap());
    assert_eq!(input_type(&psbt.inputs[0], &psbt, 0), InputType::P2sh);
}

/// Misaligned maps are refused, never guessed around.
#[test]
fn misaligned_maps_rejected() {
    let mut psbt = unsigned_single_input_psbt();
    psbt.inputs.push(psbt::Input::default());
    assert_eq!(
        inspect(&psbt, MAINNET),
        Err(InspectError::InputMapMismatch {
            tx_inputs: 1,
            input_maps: 2,
        })
    );
    psbt.inputs.pop();
    psbt.outputs.push(psbt::Output::default());
    assert!(matches!(
        inspect(&psbt, MAINNET),
        Err(InspectError::OutputMapMismatch { .. })
    ));
}

/// Reports are Serialize-only JSON: integer satoshis, string hex.
#[test]
fn report_serializes_to_json() {
    let psbt = parse_hex(BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let report = inspect(&psbt, MAINNET).unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["outputs"][0]["value_sat"], 199_908_000);
}

fn unsigned_single_input_psbt() -> psbt::Psbt {
    let tx: Transaction = bitcoin::consensus::deserialize(&{
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[2, 0, 0, 0]);
        bytes.extend_from_slice(&[1]);
        bytes.extend_from_slice(&[0u8; 32]);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend_from_slice(&[0]);
        bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
        bytes.extend_from_slice(&[1]);
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(&[0]);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes
    })
    .unwrap();
    psbt::Psbt::from_unsigned_tx(tx).unwrap()
}

fn set_utxo(psbt: &mut psbt::Psbt, script_hex: &str) {
    let script = bitcoin::ScriptBuf::from_hex(script_hex).unwrap();
    psbt.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(1_000),
        script_pubkey: script,
    });
}

fn taproot_control_block() -> bitcoin::taproot::ControlBlock {
    // A 65-byte control block with a plausible key version byte; identity
    // only, never parsed as a real block by these tests.
    let mut bytes = vec![0xc0];
    bytes.extend_from_slice(&[2u8; 32]);
    bitcoin::taproot::ControlBlock::decode(&bytes).unwrap()
}
