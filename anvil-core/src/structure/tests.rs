//! Tests for the byte-level structural view: hand-checked offsets on the
//! Coinbin legacy vector, a segwit walk, noncanonical varint noting, and
//! disagreement detection.

use super::{CountKind, StructureError, structure};
use crate::fixtures::COINBIN_MAINNET_UNSIGNED_HEX;
use crate::test_util::{random_seed, random_transaction, rng_from, segwit_small_tx};
use bitcoin::consensus::{deserialize, serialize};
use rstest::rstest;

fn decode(hex_str: &str) -> bitcoin::Transaction {
    deserialize::<bitcoin::Transaction>(&Vec::from_hex(hex_str).unwrap()).unwrap()
}

use bitcoin::hex::FromHex;

/// Legacy Coinbin vector: every offset hand-checked against the hex string.
///
/// version 0..4 | count @4 | txid @5..37 | vout 37..41 | scriptLen @41 |
/// script 42..67 | seq 67..71 | count @71 | value 72..80 | scriptLen @80 |
/// script 81..106 | locktime 106..110.
#[test]
fn legacy_offsets_hand_checked() {
    let tx = decode(COINBIN_MAINNET_UNSIGNED_HEX);
    let raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    let report = structure(&tx, &raw).unwrap();
    assert_eq!(report.total_len, 110);
    assert!(report.marker_flag.is_none());
    assert!(report.witnesses.is_empty());
    assert_eq!(
        report.version,
        super::ByteField {
            offset: 0,
            byte_len: 4
        }
    );
    assert_eq!(report.input_count.offset, 4);
    assert_eq!(report.input_count.byte_len, 1);
    assert_eq!(report.input_count.value, 1);
    assert!(report.input_count.canonical);
    let input = report.inputs[0];
    assert_eq!(input.previous_txid.offset, 5);
    assert_eq!(input.previous_txid.byte_len, 32);
    assert_eq!(input.previous_vout.offset, 37);
    assert_eq!(input.script_sig_len.offset, 41);
    assert_eq!(input.script_sig_len.value, 25);
    assert_eq!(input.script_sig.offset, 42);
    assert_eq!(input.script_sig.byte_len, 25);
    assert_eq!(input.sequence.offset, 67);
    assert_eq!(report.output_count.offset, 71);
    assert_eq!(report.outputs[0].value.offset, 72);
    assert_eq!(report.outputs[0].script_pubkey_len.offset, 80);
    assert_eq!(report.outputs[0].script_pubkey_len.value, 25);
    assert_eq!(report.outputs[0].script_pubkey.offset, 81);
    assert_eq!(report.outputs[0].script_pubkey.byte_len, 25);
    assert_eq!(report.lock_time.offset, 106);
    assert_eq!(report.lock_time.byte_len, 4);
    // The recorded script boundary really is the script's bytes.
    assert_eq!(
        &raw[input.script_sig.offset..input.script_sig.offset + input.script_sig.byte_len],
        tx.input[0].script_sig.as_bytes()
    );
}

/// Segwit walk over the constructed small transaction: marker/flag offsets,
/// per-input witness stacks, and the shifted locktime are pinned.
#[test]
fn segwit_offsets_hand_checked() {
    let tx = segwit_small_tx();
    let raw = serialize(&tx);
    let report = structure(&tx, &raw).unwrap();
    let marker_flag = report.marker_flag.unwrap();
    assert_eq!(marker_flag.marker_offset, 4);
    assert_eq!(marker_flag.flag_offset, 5);
    assert_eq!(report.input_count.offset, 6);
    let input = report.inputs[0];
    assert_eq!(input.previous_txid.offset, 7);
    assert_eq!(input.previous_vout.offset, 39);
    assert_eq!(input.script_sig_len.offset, 43);
    assert_eq!(input.script_sig_len.value, 0);
    assert_eq!(input.script_sig.byte_len, 0);
    assert_eq!(input.sequence.offset, 44);
    assert_eq!(report.output_count.offset, 48);
    assert_eq!(report.outputs[0].value.offset, 49);
    assert_eq!(report.outputs[0].script_pubkey_len.value, 22);
    assert_eq!(report.outputs[0].script_pubkey.offset, 58);
    // Witness stack: item count @80, item0 len @81 data 82..152, item1 len @152 data 153..186.
    let stack = &report.witnesses[0];
    assert_eq!(stack.item_count.offset, 80);
    assert_eq!(stack.item_count.value, 2);
    assert_eq!(stack.items[0].len.offset, 81);
    assert_eq!(stack.items[0].len.value, 70);
    assert_eq!(stack.items[0].data.offset, 82);
    assert_eq!(stack.items[0].data.byte_len, 70);
    assert_eq!(stack.items[1].len.offset, 152);
    assert_eq!(stack.items[1].len.value, 33);
    assert_eq!(stack.items[1].data.offset, 153);
    assert_eq!(stack.items[1].data.byte_len, 33);
    assert_eq!(report.lock_time.offset, 186);
    assert_eq!(report.total_len, 190);
    // The recorded witness bytes match the parsed witness.
    assert_eq!(
        &raw[stack.items[0].data.offset..stack.items[0].data.offset + 70],
        &[0xa5; 70][..]
    );
}

/// A noncanonical count varint is noted as data: value and canonicality
/// reported, walk otherwise fine.
#[test]
fn noncanonical_varint_is_noted() {
    let tx = decode(COINBIN_MAINNET_UNSIGNED_HEX);
    // Replace the 1-byte input count with the 3-byte encoding of 1.
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    raw.splice(4..5, [0xfd, 0x01, 0x00]);
    let report = structure(&tx, &raw).unwrap();
    assert_eq!(report.input_count.value, 1);
    assert_eq!(report.input_count.byte_len, 3);
    assert!(!report.input_count.canonical);
    // Everything downstream shifted by 2 bytes.
    assert_eq!(report.inputs[0].previous_txid.offset, 7);
    assert_eq!(report.lock_time.offset, 108);
    assert_eq!(report.total_len, 112);
}

/// Count disagreements between bytes and parsed transaction are typed errors.
#[test]
fn count_mismatch_is_typed_error() {
    let tx = decode(COINBIN_MAINNET_UNSIGNED_HEX);
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    raw[4] = 2; // input count says 2, transaction has 1
    assert_eq!(
        structure(&tx, &raw),
        Err(StructureError::CountMismatch {
            reported: 2,
            actual: 1,
            what: CountKind::Inputs
        })
    );
}

/// Trailing bytes after the complete structure are a typed error naming the
/// offset.
#[test]
fn trailing_bytes_are_typed_error() {
    let tx = decode(COINBIN_MAINNET_UNSIGNED_HEX);
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    raw.push(0x00);
    assert_eq!(
        structure(&tx, &raw),
        Err(StructureError::TrailingBytes { offset: 110 })
    );
}

/// Truncated data is a typed error, never a panic, at every cut point.
#[rstest]
#[case(0)]
#[case(4)]
#[case(5)]
#[case(37)]
#[case(41)]
#[case(67)]
#[case(71)]
#[case(106)]
#[case(109)]
fn truncated_data_is_typed_error(#[case] cut: usize) {
    let tx = decode(COINBIN_MAINNET_UNSIGNED_HEX);
    let raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    assert!(matches!(
        structure(&tx, &raw[..cut]),
        Err(StructureError::TooShort { .. })
    ));
}

/// A varint length prefix claiming u64::MAX is a structured error: on 64-bit
/// the value fits `usize`, so the walk fails on missing data (TooShort);
/// on 32-bit it fails the `usize` conversion (VarIntTooLarge). Never a panic
/// (spec section 20: excessively large length prefixes).
#[test]
fn oversized_length_prefix_is_typed_error() {
    let tx = decode(COINBIN_MAINNET_UNSIGNED_HEX);
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    // scriptSig length varint claims u64::MAX.
    raw[41] = 0xff;
    for byte in &mut raw[42..50] {
        *byte = 0xff;
    }
    assert!(matches!(
        structure(&tx, &raw),
        Err(StructureError::TooShort { .. } | StructureError::VarIntTooLarge { .. })
    ));
}

/// Randomized property: walking a random transaction's serialization yields
/// offsets that reconstruct every script boundary and the locktime, and the
/// last field ends exactly at the data end.
#[rstest]
#[trace]
fn randomized_walk_reconstructs_boundaries(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let tx = random_transaction(&mut rng);
        let raw = serialize(&tx);
        let report = structure(&tx, &raw).unwrap();
        for (input_structure, txin) in report.inputs.iter().zip(&tx.input) {
            assert_eq!(
                &raw[input_structure.script_sig.offset
                    ..input_structure.script_sig.offset + input_structure.script_sig.byte_len],
                txin.script_sig.as_bytes()
            );
        }
        for (output_structure, txout) in report.outputs.iter().zip(&tx.output) {
            assert_eq!(
                &raw[output_structure.script_pubkey.offset
                    ..output_structure.script_pubkey.offset
                        + output_structure.script_pubkey.byte_len],
                txout.script_pubkey.as_bytes()
            );
        }
        assert_eq!(
            report.lock_time.offset + report.lock_time.byte_len,
            raw.len(),
            "locktime must end exactly at the data end"
        );
        assert_eq!(report.total_len, raw.len());
    }
}
