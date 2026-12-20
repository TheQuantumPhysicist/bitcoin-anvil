//! Tests for `anvil script ...` via direct calls on parsed argument structs.

use super::*;
use crate::cli::{
    AsmModeArg, Format, ScriptAssembleArgs, ScriptDisassembleArgs, ScriptInspectArgs,
};
use crate::error::CliError;
use serde_json::Value;

/// P2PKH scriptPubKey of the BIP 143 fixture's first output.
const P2PKH_HEX: &str = "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac";

fn assemble_args(tokens: &str, mode: AsmModeArg, format: Format) -> ScriptAssembleArgs {
    ScriptAssembleArgs {
        tokens: tokens.to_owned(),
        mode,
        format,
    }
}

#[test]
fn assemble_minimal_builds_p2pkh() {
    let output = assemble(assemble_args(
        "OP_DUP OP_HASH160 0x8280b37df378db99f66f85c95a783a76ac7a6d59 OP_EQUALVERIFY OP_CHECKSIG",
        AsmModeArg::Minimal,
        Format::Json,
    ))
    .expect("tokens assemble");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["hex"], P2PKH_HEX);
    assert_eq!(parsed["size"], 25);
    // The asm round trip matches the disassembler's rendering.
    assert_eq!(
        parsed["asm"],
        "OP_DUP OP_HASH160 8280b37df378db99f66f85c95a783a76ac7a6d59 OP_EQUALVERIFY OP_CHECKSIG"
    );
}

#[test]
fn assemble_minimal_uses_op_1_and_nonminimal_uses_data_push() {
    let minimal =
        assemble(assemble_args("1", AsmModeArg::Minimal, Format::Json)).expect("token assembles");
    let parsed: Value = serde_json::from_str(&minimal.stdout).expect("valid JSON");
    assert_eq!(parsed["hex"], "51");
    let nonminimal = assemble(assemble_args("1", AsmModeArg::NonMinimal, Format::Json))
        .expect("token assembles");
    let parsed: Value = serde_json::from_str(&nonminimal.stdout).expect("valid JSON");
    // Deliberately nonminimal: the value 1 as a script-number data push.
    assert_eq!(parsed["hex"], "0101");
}

#[rstest::rstest]
#[case::unknown_opcode("OP_NOTANOPCODE")]
#[case::bad_number("1.5x")]
#[case::odd_hex("0xabc")]
fn assemble_errors_are_data_errors(#[case] bad_tokens: &str) {
    let error = assemble(assemble_args(bad_tokens, AsmModeArg::Minimal, Format::Json))
        .expect_err("malformed tokens must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn disassemble_renders_core_asm() {
    let output = disassemble(ScriptDisassembleArgs {
        script_hex: P2PKH_HEX.to_owned(),
        format: Format::Human,
    })
    .expect("script disassembles");
    assert!(output.stdout.contains(
        "asm: OP_DUP OP_HASH160 8280b37df378db99f66f85c95a783a76ac7a6d59 OP_EQUALVERIFY OP_CHECKSIG"
    ));
    assert!(output.stdout.contains("size: 25 bytes"));
}

#[test]
fn inspect_reports_offsets_and_minimal_flags() {
    let output = inspect(ScriptInspectArgs {
        script_hex: P2PKH_HEX.to_owned(),
        format: Format::Json,
    })
    .expect("script inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["size"], 25);
    let items = parsed["items"].as_array().expect("items array");
    assert_eq!(items.len(), 5);
    assert_eq!(items[0]["offset"], 0);
    assert_eq!(items[0]["name"], "OP_DUP");
    // The 20-byte push: direct push byte has no name row, data is hex, and
    // the encoding is minimal.
    assert_eq!(items[2]["opcode"], "0x14");
    assert!(items[2]["name"].is_null());
    assert_eq!(
        items[2]["data_hex"],
        "8280b37df378db99f66f85c95a783a76ac7a6d59"
    );
    assert_eq!(items[2]["minimal"], true);
    assert_eq!(items[4]["name"], "OP_CHECKSIG");
    assert!(items.iter().all(|item| item["truncated"] == false));
}

#[test]
fn inspect_human_shows_push_details() {
    let output = inspect(ScriptInspectArgs {
        script_hex: P2PKH_HEX.to_owned(),
        format: Format::Human,
    })
    .expect("script inspects");
    assert!(
        output
            .stdout
            .contains("item 2: offset 2 opcode 0x14 push 20 bytes")
    );
    assert!(output.stdout.contains("minimal yes"));
}

#[test]
fn inspect_surfaces_truncated_push() {
    // OP_PUSHBYTES_10 followed by only 2 data bytes: the push runs past the
    // end and must be flagged, never skipped (spec section 20).
    let output = inspect(ScriptInspectArgs {
        script_hex: "0a0102".to_owned(),
        format: Format::Json,
    })
    .expect("truncated script inspects");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    let items = parsed["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["opcode"], "0x0a");
    assert_eq!(items[0]["truncated"], true);
    assert!(items[0]["data_hex"].is_null());
}

#[test]
fn disassemble_malformed_hex_is_data_error() {
    let error = disassemble(ScriptDisassembleArgs {
        script_hex: "zz".to_owned(),
        format: Format::Human,
    })
    .expect_err("malformed hex must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn assemble_disassemble_round_trip() {
    // 5-byte push: long enough that Core's asm renders it as hex (pushes of
    // 4 bytes or fewer render as script numbers).
    let assembled = assemble(assemble_args(
        "OP_RETURN 0xdeadbeef00",
        AsmModeArg::Minimal,
        Format::Json,
    ))
    .expect("assemble");
    let parsed: Value = serde_json::from_str(&assembled.stdout).expect("valid JSON");
    assert_eq!(parsed["hex"], "6a05deadbeef00");
    let disassembled = disassemble(ScriptDisassembleArgs {
        script_hex: parsed["hex"].as_str().expect("hex string").to_owned(),
        format: Format::Json,
    })
    .expect("disassemble");
    let reparsed: Value = serde_json::from_str(&disassembled.stdout).expect("valid JSON");
    assert_eq!(reparsed["asm"], "OP_RETURN deadbeef00");
}
