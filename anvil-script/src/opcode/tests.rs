//! Tests for the Core opcode-name table and push-form helpers.

use rstest::rstest;

use super::{NAMES, display_name, parse_name, push_pushdata, pushdata_form};
use crate::opcode::{DIRECT_PUSH_MAX, PUSHDATA1_MAX, PUSHDATA2_MAX};

/// Canonical rows must parse back to their byte; aliases parse too, and
/// the display always shows the canonical (first-row) name. The 0x4f and
/// 0x51..=0x60 rows are excluded from the display check because Core
/// spells those as "1negate" and bare numbers (spellings test below).
#[test]
fn table_round_trips() {
    for (byte, name) in NAMES {
        assert_eq!(parse_name(name), Some(*byte), "parse {name}");
        // Push-form rows are displayed through the data-push path, and
        // 0x4f / 0x51..=0x60 have Core's bare-number spellings (below).
        if *byte <= 0x4e || *byte == 0x4f || (0x51..=0x60).contains(byte) {
            continue;
        }
        let canonical = NAMES.iter().find(|(b, _)| b == byte).unwrap().1;
        assert_eq!(
            display_name(*byte).map(|n| n.into_owned()),
            Some(canonical.to_string()),
            "display {name}"
        );
    }
}

/// Core's asm display uses the bare-number and "1negate" spellings.
#[rstest]
#[case(0x4f, "1negate")]
#[case(0x55, "5")]
#[case(0x60, "16")]
#[case(0x76, "OP_DUP")]
#[case(0xb1, "OP_CHECKLOCKTIMEVERIFY")]
#[case(0xb2, "OP_CHECKSEQUENCEVERIFY")]
#[case(0xff, "OP_INVALIDOPCODE")]
fn display_uses_core_spellings(#[case] byte: u8, #[case] expected: &str) {
    assert_eq!(
        display_name(byte).map(|n| n.into_owned()),
        Some(expected.to_string())
    );
}

/// Push bytes and undefined bytes have no display name; the disassembler
/// renders those through the push path or as "[error]".
#[rstest]
#[case(0x00)]
#[case(0x14)]
#[case(0x4e)]
#[case(0xbb)]
#[case(0xfe)]
fn display_has_no_name_for_pushes_and_undefined(#[case] byte: u8) {
    assert_eq!(display_name(byte), None);
}

/// Push-bytes opcode names do not assemble; data pushes come from hex
/// tokens where the mode picks the encoding.
#[test]
fn parse_rejects_pushbytes_names() {
    assert_eq!(parse_name("OP_PUSHBYTES_20"), None);
    assert_eq!(parse_name("OP_PUSHBYTES_75"), None);
}

/// The nonminimal form selector always lands on the smallest OP_PUSHDATA
/// that carries the length, direct push or not.
#[rstest]
#[case(0, 0x4c)]
#[case(1, 0x4c)]
#[case(75, 0x4c)]
#[case(76, 0x4c)]
#[case(255, 0x4c)]
#[case(256, 0x4d)]
#[case(65_535, 0x4d)]
#[case(65_536, 0x4e)]
fn pushdata_form_boundaries(#[case] len: usize, #[case] expected: u8) {
    assert_eq!(pushdata_form(len), expected);
    // The constants used elsewhere must agree with the boundaries.
    assert_eq!(DIRECT_PUSH_MAX, 75);
    assert_eq!(PUSHDATA1_MAX, 255);
    assert_eq!(PUSHDATA2_MAX, 65_535);
}

/// OP_PUSHDATA1 emission: opcode byte, one length byte, then data.
#[test]
fn push_pushdata_emits_exact_bytes() {
    let mut out = Vec::new();
    push_pushdata(&mut out, &[0xaa, 0xbb], 0x4c).unwrap();
    assert_eq!(out, vec![0x4c, 0x02, 0xaa, 0xbb]);
}
