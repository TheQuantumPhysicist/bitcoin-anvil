//! Tests for layered validity: Coinbin vectors, structural failures, and
//! signature-material classification.

use super::{
    ParseErrorClass, ParseStatus, SignatureEvidence, SignatureLayer, SignatureStatus,
    SignatureUnknownReason, StructuralIssue, StructuralStatus, validity, validity_hex,
};
use crate::fixtures::{
    BIP143_P2WPKH_UNSIGNED_HEX, COINBIN_MAINNET_SIGNED_HEX, COINBIN_MAINNET_UNSIGNED_HEX,
    COINBIN_TESTNET_SIGNED_HEX,
};
use bitcoin::consensus::serialize;
use bitcoin::hex::FromHex;
use rstest::rstest;

/// Coinbin signed transactions: parse ok, structure ok, signature material
/// present in the scriptSig of each input. Signed here means material
/// present, never verified.
#[rstest]
#[case(COINBIN_MAINNET_SIGNED_HEX)]
#[case(COINBIN_TESTNET_SIGNED_HEX)]
fn signed_coinbin_vectors(#[case] hex_str: &str) {
    let report = validity_hex(hex_str);
    assert_eq!(report.parse, ParseStatus::Ok);
    assert_eq!(report.structure, StructuralStatus::Ok);
    let SignatureLayer::PerInput(signatures) = report.signatures else {
        panic!("parsed transaction must carry per-input statuses");
    };
    assert_eq!(
        signatures,
        vec![SignatureStatus::Signed {
            evidence: SignatureEvidence::ScriptSig
        }]
    );
}

/// The Coinbin unsigned vector's scriptSig restates the prevout's scriptPubKey
/// (a P2PKH program: it contains a push AND non-push opcodes). Shape alone
/// cannot clear such material, so the layer reports Unknown - the honest
/// verdict without prevout context.
#[test]
fn unsigned_coinbin_vector() {
    let report = validity_hex(COINBIN_MAINNET_UNSIGNED_HEX);
    assert_eq!(report.parse, ParseStatus::Ok);
    assert_eq!(report.structure, StructuralStatus::Ok);
    let SignatureLayer::PerInput(signatures) = report.signatures else {
        panic!("parsed transaction must carry per-input statuses");
    };
    assert_eq!(
        signatures,
        vec![SignatureStatus::Unknown {
            reason: SignatureUnknownReason::ScriptSigNotPushOnly
        }]
    );
}

/// An input with no pushed data anywhere (bare-opcode scriptSig, no
/// witness) carries no signature material: Unsigned.
#[test]
fn bare_opcode_scriptsig_is_unsigned() {
    let mut tx = crate::test_util::segwit_small_tx();
    tx.input[0].witness = bitcoin::Witness::default();
    tx.input[0].script_sig = bitcoin::ScriptBuf::from_hex("93").unwrap(); // OP_ADD
    let report = validity(&serialize(&tx));
    let SignatureLayer::PerInput(signatures) = report.signatures else {
        panic!("parsed transaction must carry per-input statuses");
    };
    assert_eq!(signatures, vec![SignatureStatus::Unsigned]);
}

/// The BIP 143 unsigned vector: empty scriptSigs, no witness material.
#[test]
fn bip143_unsigned_vector() {
    let report = validity_hex(BIP143_P2WPKH_UNSIGNED_HEX);
    assert_eq!(report.parse, ParseStatus::Ok);
    assert_eq!(report.structure, StructuralStatus::Ok);
    let SignatureLayer::PerInput(signatures) = report.signatures else {
        panic!("parsed transaction must carry per-input statuses");
    };
    assert_eq!(
        signatures,
        vec![SignatureStatus::Unsigned, SignatureStatus::Unsigned]
    );
}

/// A witnessed input reports signature material in the witness.
#[test]
fn witness_material_is_reported() {
    let tx = crate::test_util::segwit_small_tx();
    let raw = serialize(&tx);
    let report = validity(&raw);
    assert_eq!(report.parse, ParseStatus::Ok);
    assert_eq!(report.structure, StructuralStatus::Ok);
    let SignatureLayer::PerInput(signatures) = report.signatures else {
        panic!("parsed transaction must carry per-input statuses");
    };
    assert_eq!(
        signatures,
        vec![SignatureStatus::Signed {
            evidence: SignatureEvidence::Witness
        }]
    );
}

/// A scriptSig mixing pushed data with real opcodes is Unknown: material is
/// present but signature pushes cannot be located by shape.
#[test]
fn non_push_scriptsig_is_unknown() {
    let mut tx = crate::test_util::segwit_small_tx();
    tx.input[0].witness = bitcoin::Witness::default();
    // OP_ADD, then a 1-byte push of 0xff.
    tx.input[0].script_sig = bitcoin::ScriptBuf::from_hex("9301ff").unwrap();
    let report = validity(&serialize(&tx));
    let SignatureLayer::PerInput(signatures) = report.signatures else {
        panic!("parsed transaction must carry per-input statuses");
    };
    assert_eq!(
        signatures,
        vec![SignatureStatus::Unknown {
            reason: SignatureUnknownReason::ScriptSigNotPushOnly
        }]
    );
}

/// Parse failures leave later layers explicitly NotReached.
#[rstest]
#[case("", ParseErrorClass::Truncated)]
#[case("abc", ParseErrorClass::Hex)]
#[case(
    "0100000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00ffffffff",
    ParseErrorClass::Truncated
)]
fn parse_failure_reaches_nowhere(#[case] hex_str: &str, #[case] class: ParseErrorClass) {
    let report = validity_hex(hex_str);
    assert_eq!(report.parse, ParseStatus::Error(class));
    assert_eq!(report.structure, StructuralStatus::NotReached);
    assert_eq!(report.signatures, SignatureLayer::NotReached);
}

/// Structural failures: a transaction that parses but has an empty output
/// list (consensus cannot accept it) reports the structural error while
/// parse stays Ok.
#[test]
fn empty_outputs_is_structural_error() {
    // One input, zero outputs, built byte-exactly.
    let mut raw = Vec::from_hex("0100000001").unwrap();
    raw.extend_from_slice(&[0xaa; 32]); // prevout txid
    raw.extend_from_slice(&[0x00; 4]); // vout
    raw.push(0x00); // empty scriptSig
    raw.extend_from_slice(&[0xff; 4]); // sequence
    raw.push(0x00); // zero outputs
    raw.extend_from_slice(&[0x00; 4]); // locktime
    let report = validity(&raw);
    assert_eq!(report.parse, ParseStatus::Ok);
    assert_eq!(
        report.structure,
        StructuralStatus::Error {
            reason: StructuralIssue::EmptyOutputs
        }
    );
}

/// The Coinbin unsigned vector's scriptSig restates the prevout script;
/// a noncanonical varint is rejected by the PARSE layer instead.
#[test]
fn noncanonical_varint_is_parse_error() {
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    raw.splice(4..5, [0xfd, 0x01, 0x00]);
    let report = validity(&raw);
    assert_eq!(
        report.parse,
        ParseStatus::Error(ParseErrorClass::NonMinimalVarInt)
    );
    assert_eq!(report.structure, StructuralStatus::NotReached);
}
