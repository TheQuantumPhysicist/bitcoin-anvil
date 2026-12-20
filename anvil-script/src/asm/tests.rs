//! Tests for script assembly.

use crate::asm::MAX_SCRIPT_BYTES;
use crate::opcode::PushFormError;
use crate::test_util::{random_asm_script, random_range, random_seed, rng_from};
use crate::{AsmError, AsmMode, assemble, disassemble, reassemble, to_asm_string};
use bitcoin::hex::DisplayHex;
use rstest::rstest;

/// Push-boundary vectors (spec section 20): data of 0, 1, 75, 76, 80, 81,
/// 255, 256 bytes, with the exact minimal prefix pinned per case.
#[rstest]
#[case(0, "00")]
#[case(1, "01")]
#[case(75, "4b")]
#[case(76, "4c4c")]
#[case(80, "4c50")]
#[case(81, "4c51")]
#[case(255, "4cff")]
#[case(256, "4d0001")]
fn push_boundaries_minimal(#[case] len: usize, #[case] prefix: &str) {
    let data = boundary_data(len);
    let token = format!("0x{}", data.as_hex());
    let script = assemble(&token, AsmMode::Minimal).unwrap();
    assert_eq!(
        script.as_bytes().as_hex().to_string(),
        format!("{prefix}{}", data.as_hex())
    );

    // The disassembler sees one push with the same data, and reassembly is
    // byte-exact.
    let items = disassemble(script.as_script());
    assert_eq!(items.len(), 1, "one push for len {len}");
    assert_eq!(items[0].data(), Some(data.as_slice()));
    assert_eq!(reassemble(&items).unwrap().as_bytes(), script.as_bytes());
}

/// Nonminimal mode always uses OP_PUSHDATA, even where a direct push fits.
#[rstest]
#[case(0, "4c00")]
#[case(1, "4c01")]
#[case(75, "4c4b")]
#[case(76, "4c4c")]
#[case(80, "4c50")]
#[case(81, "4c51")]
#[case(255, "4cff")]
#[case(256, "4d0001")]
fn push_boundaries_nonminimal(#[case] len: usize, #[case] prefix: &str) {
    let data = boundary_data(len);
    let token = format!("0x{}", data.as_hex());
    let script = assemble(&token, AsmMode::NonMinimal).unwrap();
    assert_eq!(
        script.as_bytes().as_hex().to_string(),
        format!("{prefix}{}", data.as_hex())
    );
    let items = disassemble(script.as_script());
    // Minimal per CheckMinimalPush: a PUSHDATA form only becomes minimal
    // past the direct-push capacity (or past PUSHDATA1's for OP_PUSHDATA2).
    assert_eq!(items[0].is_minimal(), Some(len > 75));
    assert_eq!(reassemble(&items).unwrap().as_bytes(), script.as_bytes());
}

/// Explicit OP_PUSHDATA tokens assemble verbatim regardless of mode.
#[rstest]
#[case(AsmMode::Minimal)]
#[case(AsmMode::NonMinimal)]
fn explicit_pushdata_is_verbatim(#[case] mode: AsmMode) {
    let data = boundary_data(76);
    let script = assemble(&format!("OP_PUSHDATA1 0x{}", data.as_hex()), mode).unwrap();
    assert_eq!(
        script.as_bytes().as_hex().to_string(),
        format!("4c4c{}", data.as_hex())
    );

    let big = boundary_data(300);
    let script = assemble(&format!("OP_PUSHDATA2 0x{}", big.as_hex()), mode).unwrap();
    assert_eq!(
        script.as_bytes().as_hex().to_string(),
        format!("4d2c01{}", big.as_hex())
    );
}

/// Opcode names, decimals, and their minimal small-integer encodings.
#[rstest]
#[case("OP_DUP", "76")]
#[case("OP_CHECKSIG", "ac")]
#[case("0", "00")]
#[case("1", "51")]
#[case("16", "60")]
#[case("-1", "4f")]
#[case("17", "0111")]
#[case("-2", "0182")]
#[case("-1000", "02e883")]
#[case("128", "028000")]
fn minimal_encoding_tokens(#[case] tokens: &str, #[case] hex: &str) {
    assert_eq!(
        assemble(tokens, AsmMode::Minimal)
            .unwrap()
            .as_bytes()
            .as_hex()
            .to_string(),
        hex
    );
}

/// Nonminimal mode bypasses the small-integer opcodes but keeps the
/// minimal script-number bytes (Core's push_int_non_minimal).
#[rstest]
#[case("0", "00")]
#[case("1", "0101")]
#[case("16", "0110")]
#[case("-1", "0181")]
#[case("17", "0111")]
fn nonminimal_integer_tokens(#[case] tokens: &str, #[case] hex: &str) {
    assert_eq!(
        assemble(tokens, AsmMode::NonMinimal)
            .unwrap()
            .as_bytes()
            .as_hex()
            .to_string(),
        hex
    );
}

/// The empty token string assembles to the empty script.
#[rstest]
#[case(AsmMode::Minimal)]
#[case(AsmMode::NonMinimal)]
fn empty_input_is_empty_script(#[case] mode: AsmMode) {
    let script = assemble("", mode).unwrap();
    assert!(script.is_empty());
    assert_eq!(disassemble(script.as_script()), Vec::new());
    assert_eq!(to_asm_string(script.as_script()), "");
}

/// Every malformed-shape token class produces its structured error.
#[rstest]
#[case("OP_NOPE", AsmError::UnknownOpcode { name: "OP_NOPE".into() })]
#[case("0xabc", AsmError::BadHex { token: "0xabc".into() })]
#[case("0xzz", AsmError::BadHex { token: "0xzz".into() })]
#[case("5x", AsmError::UnknownToken { token: "5x".into() })]
#[case("-99999999999999999999999", AsmError::BadNumber { token: "-99999999999999999999999".into() })]
#[case("99999999999999999999999", AsmError::BadHex { token: "99999999999999999999999".into() })]
#[case("OP_PUSHDATA1", AsmError::PushDataMissing { opcode: "OP_PUSHDATA1".into() })]
#[case("OP_PUSHDATA1 5", AsmError::PushDataMissing { opcode: "OP_PUSHDATA1".into() })]
#[case("OP_PUSHDATA4 OP_DUP", AsmError::PushDataMissing { opcode: "OP_PUSHDATA4".into() })]
fn malformed_tokens_error(#[case] tokens: &str, #[case] expected: AsmError) {
    assert_eq!(assemble(tokens, AsmMode::Minimal).unwrap_err(), expected);
}

/// Empty data assembles to OP_0 minimally and PUSHDATA1 nonminimally.
#[test]
fn empty_data_push() {
    assert_eq!(
        assemble("0x", AsmMode::Minimal)
            .unwrap()
            .as_bytes()
            .as_hex()
            .to_string(),
        "00"
    );
    assert_eq!(
        assemble("0x", AsmMode::NonMinimal)
            .unwrap()
            .as_bytes()
            .as_hex()
            .to_string(),
        "4c00"
    );
    assert_eq!(
        reassemble(&disassemble(
            assemble("0x", AsmMode::Minimal).unwrap().as_script()
        ))
        .unwrap()
        .as_bytes(),
        &[0x00]
    );
}

/// Bare hex tokens (Core asm's spelling, 5+ bytes) assemble as data pushes.
#[test]
fn bare_hex_tokens() {
    assert_eq!(
        assemble("deadbeef00", AsmMode::Minimal)
            .unwrap()
            .as_bytes()
            .as_hex()
            .to_string(),
        "05deadbeef00"
    );
    // Shorter digit runs stay numbers.
    assert_eq!(
        assemble("1234", AsmMode::Minimal)
            .unwrap()
            .as_bytes()
            .as_hex()
            .to_string(),
        "02d204"
    );
}

/// i64::MIN is unrepresentable as a script number in either mode.
#[rstest]
#[case(AsmMode::Minimal)]
#[case(AsmMode::NonMinimal)]
fn i64_min_is_unrepresentable(#[case] mode: AsmMode) {
    let err = assemble("-9223372036854775808", mode).unwrap_err();
    assert!(matches!(err, AsmError::ScriptNum(_)));
}

/// Explicit push forms reject data beyond their length-prefix capacity.
#[rstest]
#[case("OP_PUSHDATA1", 256, 255)]
#[case("OP_PUSHDATA2", 65_536, 65_535)]
fn explicit_push_capacity(#[case] opcode: &str, #[case] len: usize, #[case] max: usize) {
    let token = format!("{opcode} 0x{}", "ab".repeat(len));
    let AsmError::PushForm(PushFormError::DataTooLong {
        len: got_len,
        max: got_max,
        form: _,
    }) = assemble(&token, AsmMode::Minimal).unwrap_err()
    else {
        panic!("expected PushForm::DataTooLong for {opcode}");
    };
    assert_eq!(got_len, len);
    assert_eq!(got_max, max);
}

/// Assembled scripts are bounded; a giant hex token cannot allocate.
#[test]
fn script_size_bound() {
    let token = format!("0x{}", "ab".repeat(MAX_SCRIPT_BYTES + 1));
    assert!(matches!(
        assemble(&token, AsmMode::Minimal),
        Err(AsmError::ScriptTooLong { .. })
    ));
}

/// The full minimal-assembly text round trip: disassemble to Core asm text,
/// reassemble, and the bytes must be identical.
#[rstest]
#[trace]
fn text_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let script = random_asm_script(&mut rng);
        let asm = to_asm_string(script.as_script());
        let rebuilt = assemble(&asm, AsmMode::Minimal).unwrap();
        assert_eq!(rebuilt.as_bytes(), script.as_bytes(), "asm was: {asm}");
    }
}

/// Random named-opcode sequences assemble to the pinned bytes.
#[rstest]
#[trace]
fn random_opcode_sequences(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let mut expected: Vec<u8> = Vec::new();
        let mut tokens: Vec<String> = Vec::new();
        for _ in 0..random_range(&mut rng, 0..=30usize) {
            let byte = match random_range(&mut rng, 0..2) {
                0 => random_range(&mut rng, 0x4fu8..=0xba),
                _ => 0xff,
            };
            expected.push(byte);
            tokens.push(crate::display_name(byte).unwrap().into_owned());
        }
        let joined = tokens.join(" ");
        let script = assemble(&joined, AsmMode::Minimal).unwrap();
        assert_eq!(script.as_bytes(), expected, "tokens were: {joined}");
    }
}

/// Boundary test data with a fixed deterministic pattern.
fn boundary_data(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + 3) % 256).unwrap())
        .collect()
}
