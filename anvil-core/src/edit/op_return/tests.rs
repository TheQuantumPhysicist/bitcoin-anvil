//! Tests for OP_RETURN construction and the replay mark: pinned script
//! bytes, warning table, push-limit boundary, purity, and randomized sizes.

use super::{
    EditError, EditWarning, OP_RETURN_PUSH_MAX, OP_RETURN_STANDARD_PAYLOAD_MAX,
    REPLAY_MARK_DEFAULT_PAYLOAD, add_op_return_with_value, op_return_output, replay_mark,
};
use crate::fixtures::COINBIN_MAINNET_UNSIGNED_HEX;
use crate::test_util::{random_bytes, random_range, random_seed, rng_from};
use crate::{InvalidatedInput, InvalidationReason};
use bitcoin::Amount;
use bitcoin::Transaction;
use bitcoin::consensus::Decodable as _;
use bitcoin::hex::{DisplayHex, FromHex};
use rstest::rstest;
use std::io::Cursor;

fn base_tx() -> Transaction {
    let hex = COINBIN_MAINNET_UNSIGNED_HEX;
    bitcoin::consensus::deserialize::<Transaction>(&Vec::from_hex(hex).unwrap()).unwrap()
}

/// Script bytes of `OP_RETURN <direct push of data>`.
fn expected_script(data: &[u8]) -> String {
    // Direct push: one length byte below 76.
    let mut expected = String::from("6a");
    expected.push_str(&format!("{:02x}", data.len()));
    expected.push_str(&data.to_lower_hex_string());
    expected
}

#[test]
fn op_return_script_bytes_are_pinned() {
    let (output, warnings) = op_return_output(&[0xde, 0xad, 0xbe, 0xef], Amount::ZERO).unwrap();
    assert_eq!(
        output.script_pubkey.as_bytes().as_hex().to_string(),
        "6a04deadbeef"
    );
    assert_eq!(output.value, Amount::ZERO);
    assert!(warnings.is_empty(), "zero value, payload within 80");
}

/// The spec section 24 acceptance case: 81 data bytes make an 84-byte
/// minimally pushed script (OP_RETURN + OP_PUSHDATA1 + length + data).
#[test]
fn op_return_81_bytes_become_an_84_byte_script() {
    let data = vec![0xaa_u8; 81];
    let (output, warnings) = op_return_output(&data, Amount::ZERO).unwrap();
    assert_eq!(output.script_pubkey.len(), 84);
    let bytes = output.script_pubkey.as_bytes();
    assert_eq!(bytes[0], 0x6a, "OP_RETURN");
    assert_eq!(bytes[1], 0x4c, "OP_PUSHDATA1 for 81 bytes");
    assert_eq!(bytes[2], 81);
    assert_eq!(warnings, vec![EditWarning::NonstandardOpReturnPayload]);
}

#[test]
fn op_return_push_limit_boundary() {
    // 255 bytes is the largest single-push encoding; 256 is refused.
    let (output, warnings) = op_return_output(&vec![0xbb_u8; 255], Amount::ZERO).unwrap();
    assert_eq!(output.script_pubkey.len(), 255 + 3);
    assert_eq!(warnings, vec![EditWarning::NonstandardOpReturnPayload]);
    let error = op_return_output(&vec![0xbb_u8; 256], Amount::ZERO).unwrap_err();
    assert_eq!(
        error,
        EditError::OpReturnDataTooLong {
            len: 256,
            max: OP_RETURN_PUSH_MAX
        }
    );
}

#[test]
fn op_return_warnings_table() {
    let small_value = Amount::from_sat(1);
    // Zero value, small payload: no warnings.
    assert!(op_return_output(b"ok", Amount::ZERO).unwrap().1.is_empty());
    // Nonzero value alone: the unrecoverable-value warning.
    assert_eq!(
        op_return_output(b"ok", small_value).unwrap().1,
        vec![EditWarning::NonzeroOpReturnValue]
    );
    // Oversize payload alone: the standardness warning.
    assert_eq!(
        op_return_output(&[0_u8; OP_RETURN_STANDARD_PAYLOAD_MAX + 1], Amount::ZERO)
            .unwrap()
            .1,
        vec![EditWarning::NonstandardOpReturnPayload]
    );
    // Both at once, in the documented order.
    assert_eq!(
        op_return_output(&[0_u8; OP_RETURN_STANDARD_PAYLOAD_MAX + 1], small_value)
            .unwrap()
            .1,
        vec![
            EditWarning::NonzeroOpReturnValue,
            EditWarning::NonstandardOpReturnPayload
        ]
    );
}

#[test]
fn add_op_return_appends_and_reports_invalidation() {
    let tx = base_tx();
    let signed = [0_usize];
    let outcome = add_op_return_with_value(&tx, b"memo", Amount::ZERO, &signed).unwrap();
    assert_eq!(outcome.transaction.output.len(), tx.output.len() + 1);
    assert_eq!(
        outcome.report.invalidated_inputs,
        vec![InvalidatedInput {
            index: 0,
            reason: InvalidationReason::OutputSetChanged,
        }]
    );
    assert!(outcome.report.warnings.is_empty());
    // Existing outputs keep their order; the OP_RETURN is last.
    assert_eq!(
        &outcome.transaction.output[..tx.output.len()],
        &tx.output[..]
    );
}

#[test]
fn replay_mark_appends_the_zero_value_op_return() {
    let tx = base_tx();
    let outcome = replay_mark(&tx, b"my mark", &[]).unwrap();
    let appended = outcome.transaction.output.last().unwrap();
    assert_eq!(appended.value, Amount::ZERO);
    assert_eq!(
        appended.script_pubkey.as_bytes().as_hex().to_string(),
        expected_script(b"my mark")
    );
    assert!(outcome.report.warnings.is_empty());
}

#[test]
fn replay_mark_default_payload_is_the_documented_81_bytes() {
    assert_eq!(REPLAY_MARK_DEFAULT_PAYLOAD.len(), 81);
    assert!(
        REPLAY_MARK_DEFAULT_PAYLOAD.starts_with(b"bitcoin-anvil replay-mark v1"),
        "the ASCII domain tag prefixes the padding"
    );
    let tx = base_tx();
    let outcome = replay_mark(&tx, &REPLAY_MARK_DEFAULT_PAYLOAD, &[]).unwrap();
    let appended = outcome.transaction.output.last().unwrap();
    assert_eq!(appended.script_pubkey.len(), 84);
    // Above the 80-byte standardness limit: the warning fires.
    assert_eq!(
        outcome.report.warnings,
        vec![EditWarning::NonstandardOpReturnPayload]
    );
}

#[test]
fn edits_are_pure() {
    let tx = base_tx();
    let raw = bitcoin::consensus::serialize(&tx);
    let _ = add_op_return_with_value(&tx, b"data", Amount::ZERO, &[]).unwrap();
    let _ = replay_mark(&tx, &REPLAY_MARK_DEFAULT_PAYLOAD, &[]).unwrap();
    assert_eq!(bitcoin::consensus::serialize(&tx), raw);
}

/// Randomized payload sizes: the script is always OP_RETURN + the minimal
/// push (direct push up to 75 bytes, OP_PUSHDATA1 above), the warnings
/// follow the payload/value shape, and the edited transaction still
/// decodes (spec section 20: malformed never silently produced).
#[rstest]
#[trace]
fn randomized_payloads_follow_the_minimal_push_rule(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let tx = base_tx();
    for _ in 0..16 {
        let len = random_range(&mut rng, 0..=OP_RETURN_PUSH_MAX);
        let data = random_bytes(&mut rng, len);
        let value_sats: u64 = random_range(&mut rng, 0..=1);
        let value = Amount::from_sat(value_sats);
        let (output, warnings) = op_return_output(&data, value).unwrap();
        let expected_len = if len <= 75 { len + 2 } else { len + 3 };
        assert_eq!(output.script_pubkey.len(), expected_len, "payload of {len}");
        let expected_warnings: Vec<EditWarning> = [
            (value_sats > 0, EditWarning::NonzeroOpReturnValue),
            (
                len > OP_RETURN_STANDARD_PAYLOAD_MAX,
                EditWarning::NonstandardOpReturnPayload,
            ),
        ]
        .into_iter()
        .filter_map(|(fires, warning)| fires.then_some(warning))
        .collect();
        assert_eq!(warnings, expected_warnings);
        let outcome = replay_mark(&tx, &data, &[]).unwrap();
        Transaction::consensus_decode(&mut Cursor::new(bitcoin::consensus::serialize(
            &outcome.transaction,
        )))
        .expect("edited transaction still decodes");
    }
}
