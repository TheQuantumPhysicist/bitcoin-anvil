//! Bridge-level tests for the script laboratory.

use super::{AsmModeFrb, ItemPayloadFrb, script_assemble, script_disassemble};
use crate::api::BridgeError;

#[test]
fn assemble_of_the_canonical_p2pkh_form_matches_the_engine_bytes() {
    // The P2PKH script is Coinbin test 18's output scriptPubKey; vector
    // provenance: anvil-core/src/fixtures.rs (COINBIN_MAINNET_UNSIGNED_HEX).
    let hex = script_assemble(
        "OP_DUP OP_HASH160 097072524438d003d23a2f23edb65aae1bb3e469 OP_EQUALVERIFY OP_CHECKSIG"
            .to_owned(),
        AsmModeFrb::Minimal,
    )
    .unwrap();
    assert_eq!(hex, "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac");
}

#[test]
fn assemble_in_nonminimal_mode_produces_the_requested_encoding() {
    // 0x4c (OP_PUSHDATA1) followed by the length byte: intentionally
    // nonminimal for the same 1-byte payload.
    let minimal = script_assemble("0x0102030405".to_owned(), AsmModeFrb::Minimal).unwrap();
    let nonminimal = script_assemble(
        "OP_PUSHDATA1 0x0102030405".to_owned(),
        AsmModeFrb::NonMinimal,
    )
    .unwrap();
    assert_eq!(minimal, "050102030405");
    assert_eq!(nonminimal, "4c050102030405");
}

#[test]
fn assemble_rejects_unknown_tokens_with_the_engine_reason() {
    let error = script_assemble("OP_NOT_AN_OPCODE".to_owned(), AsmModeFrb::Minimal).unwrap_err();
    match error {
        BridgeError::Rejected { detail } => {
            assert!(detail.contains("unknown"), "detail: {detail}");
        }
    }
}

#[test]
fn disassembly_of_the_p2pkh_script_walks_every_item() {
    let report =
        script_disassemble("76a914097072524438d003d23a2f23edb65aae1bb3e46988ac".to_owned())
            .unwrap();
    assert_eq!(
        report.asm,
        "OP_DUP OP_HASH160 097072524438d003d23a2f23edb65aae1bb3e469 OP_EQUALVERIFY OP_CHECKSIG"
    );
    assert_eq!(report.items.len(), 5);
    // First item: OP_DUP, one byte, named.
    assert_eq!(report.items[0].offset, 0);
    assert_eq!(report.items[0].byte_len, 1);
    assert!(matches!(
        report.items[0].payload,
        ItemPayloadFrb::Opcode {
            byte: 0x76,
            name: Some(_)
        }
    ));
    // Second item: OP_HASH160, one byte.
    assert!(matches!(
        report.items[1].payload,
        ItemPayloadFrb::Opcode {
            byte: 0xa9,
            name: Some(_)
        }
    ));
    // Third item: the 20-byte push, form byte 0x14, data carries the
    // hash.
    match &report.items[2].payload {
        ItemPayloadFrb::Push {
            form_byte,
            data_hex,
        } => {
            assert_eq!(*form_byte, 0x14);
            assert_eq!(data_hex, "097072524438d003d23a2f23edb65aae1bb3e469");
        }
        other => panic!("expected a push item, got {other:?}"),
    }
    assert_eq!(report.items[2].offset, 2);
    assert_eq!(report.items[2].byte_len, 21);
}

#[test]
fn disassembly_marks_a_truncated_push_instead_of_skipping_it() {
    // OP_PUSHDATA1 form byte with a length prefix of 4 but no data.
    let report = script_disassemble("4c04aabb".to_owned()).unwrap();
    assert_eq!(report.items.len(), 1);
    assert!(matches!(
        report.items[0].payload,
        ItemPayloadFrb::Truncated { form_byte: 0x4c }
    ));
    assert_eq!(report.items[0].byte_len, 4);
}

#[test]
fn disassembly_and_assembly_round_trip_the_coinbin_script() {
    let script_hex = "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac".to_owned();
    let report = script_disassemble(script_hex.clone()).unwrap();
    let reassembled = script_assemble(report.asm.clone(), AsmModeFrb::Minimal).unwrap();
    assert_eq!(reassembled, script_hex);
}
