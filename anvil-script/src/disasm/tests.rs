//! Tests for structured disassembly and Core asm display.

use bitcoin::ScriptBuf;
use bitcoin::blockdata::script::ScriptHash;
use bitcoin::hashes::Hash;
use bitcoin::hashes::{hash160, sha256};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::opcodes::all::{
    OP_CHECKMULTISIG, OP_CHECKSIG, OP_CLTV, OP_DUP, OP_PUSHBYTES_5, OP_PUSHDATA1,
};
use bitcoin::script::PushBytes;
use bitcoin::{PubkeyHash, WPubkeyHash, WScriptHash};
use rstest::rstest;

use crate::disasm::{DisasmError, ItemPayload, ScriptItem, disassemble, reassemble, to_asm_string};
use crate::test_util::{random_script, random_seed, rng_from};
use crate::{AsmMode, assemble};

/// The well-known hash160 of the secp256k1 generator point (compressed).
const GENERATOR_HASH160: &str = "751e76e8199196d454941c45d1b3a323f1433bd6";

/// Classic P2PKH scriptPubKey: Core asm string and byte-exact round trips.
#[test]
fn p2pkh_round_trips_and_displays() {
    let script = ScriptBuf::new_p2pkh(&PubkeyHash::from(
        hash160::Hash::from_slice(&Vec::from_hex(GENERATOR_HASH160).unwrap()).unwrap(),
    ));
    assert_eq!(
        to_asm_string(script.as_script()),
        format!("OP_DUP OP_HASH160 {GENERATOR_HASH160} OP_EQUALVERIFY OP_CHECKSIG")
    );
    assert_eq!(
        reassemble(&disassemble(script.as_script())).unwrap(),
        script
    );
    // The asm text reassembles to the same bytes through minimal assembly.
    assert_eq!(
        assemble(&to_asm_string(script.as_script()), AsmMode::Minimal).unwrap(),
        script
    );
}

/// Classic P2SH scriptPubKey.
#[test]
fn p2sh_round_trips_and_displays() {
    let script = ScriptBuf::new_p2sh(&ScriptHash::from(
        hash160::Hash::from_slice(&Vec::from_hex(GENERATOR_HASH160).unwrap()).unwrap(),
    ));
    assert_eq!(
        to_asm_string(script.as_script()),
        format!("OP_HASH160 {GENERATOR_HASH160} OP_EQUAL")
    );
    assert_eq!(
        reassemble(&disassemble(script.as_script())).unwrap(),
        script
    );
}

/// P2WPKH and P2WSH: version 0 displays as "0", the program as hex.
#[test]
fn segwit_v0_scripts_display() {
    let wpkh = ScriptBuf::new_p2wpkh(&WPubkeyHash::from(
        hash160::Hash::from_slice(&Vec::from_hex(GENERATOR_HASH160).unwrap()).unwrap(),
    ));
    assert_eq!(
        to_asm_string(wpkh.as_script()),
        format!("0 {GENERATOR_HASH160}")
    );
    assert_eq!(reassemble(&disassemble(wpkh.as_script())).unwrap(), wpkh);

    // sha256("hello"), a fixed 32-byte witness-script hash.
    let wsh = sha256::Hash::from_slice(
        &Vec::from_hex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824").unwrap(),
    )
    .unwrap();
    let wsh_script = ScriptBuf::new_p2wsh(&WScriptHash::from(wsh));
    assert_eq!(
        to_asm_string(wsh_script.as_script()),
        "0 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(
        reassemble(&disassemble(wsh_script.as_script())).unwrap(),
        wsh_script
    );
}

/// A 1-of-2 multisig scriptPubKey shows Core's bare-number spellings.
#[test]
fn multisig_displays_with_bare_numbers() {
    let pk1 = Vec::from_hex("0279be667ef9dcbbac55a06295ce870b07029b3db9ae2a2f6e98ef0f3e0e0e0e01")
        .unwrap();
    let pk2 = Vec::from_hex("02fff97bd5755eeea420453a14355235dd38ee3b6f7d6f36f0f0f0f0f0f0f0f002")
        .unwrap();
    let pk1_push: &PushBytes = pk1.as_slice().try_into().unwrap();
    let pk2_push: &PushBytes = pk2.as_slice().try_into().unwrap();
    let script = ScriptBuf::builder()
        .push_int(1)
        .push_slice(pk1_push)
        .push_slice(pk2_push)
        .push_int(2)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    assert_eq!(
        to_asm_string(script.as_script()),
        format!("1 {} {} 2 OP_CHECKMULTISIG", pk1.as_hex(), pk2.as_hex())
    );
    assert_eq!(
        reassemble(&disassemble(script.as_script())).unwrap(),
        script
    );
    assert_eq!(
        assemble(&to_asm_string(script.as_script()), AsmMode::Minimal).unwrap(),
        script
    );
}

/// CLTV timelock: a 3-byte script number displays as a decimal integer and
/// OP_CLTV displays under its canonical Core name.
#[test]
fn cltv_displays_integer_and_canonical_name() {
    let script = ScriptBuf::builder()
        .push_int(500_000)
        .push_opcode(OP_CLTV)
        .push_opcode(OP_CHECKSIG)
        .into_script();
    assert_eq!(
        to_asm_string(script.as_script()),
        "500000 OP_CHECKLOCKTIMEVERIFY OP_CHECKSIG"
    );
    assert_eq!(
        reassemble(&disassemble(script.as_script())).unwrap(),
        script
    );
    // Assembling by alias name hits the same byte.
    assert_eq!(
        assemble("500000 OP_CLTV OP_CHECKSIG", AsmMode::Minimal).unwrap(),
        script
    );
}

/// OP_RETURN payload of 8 bytes displays as hex.
#[test]
fn op_return_displays_hex() {
    let script = ScriptBuf::new_op_return([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03]);
    assert_eq!(
        to_asm_string(script.as_script()),
        "OP_RETURN deadbeef00010203"
    );
    assert_eq!(
        reassemble(&disassemble(script.as_script())).unwrap(),
        script
    );
}

/// Core asm details: named opcodes, bare numbers, "1negate", undefined
/// bytes, and truncation.
#[rstest]
#[case(
    "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
    "OP_DUP OP_HASH160 751e76e8199196d454941c45d1b3a323f1433bd6 OP_EQUALVERIFY OP_CHECKSIG"
)]
#[case("4f", "1negate")]
#[case("5253", "2 3")]
#[case("0181", "-1")]
// Four-byte pushes display as script numbers (Core: vch.size() <= 4).
#[case("04ffffff00", "16777215")]
// Five-byte pushes and beyond display as hex.
#[case("050000008000", "0000008000")]
// Byte 0xbb has no Core name: "[error]" inline, parsing continues.
#[case("bb76", "[error] OP_DUP")]
// Truncated pushes end the display with "[error]".
#[case("4c", "[error]")]
#[case("4c0501", "[error]")]
#[case("514c05", "1 [error]")]
fn core_asm_display(#[case] hex: &str, #[case] expected: &str) {
    let script = ScriptBuf::from_hex(hex).unwrap();
    assert_eq!(to_asm_string(script.as_script()), expected);
}

/// Structured minimality verdicts per push form (Core CheckMinimalPush).
#[rstest]
#[case("00", 0, Some(true))] // OP_0: empty push, minimal
#[case("0151", 0, Some(true))] // direct push, not small-number shaped
#[case("0105", 0, Some(false))] // direct push of 5: should have been OP_5
#[case("0181", 0, Some(false))] // direct push of 0x81: should have been OP_1NEGATE
#[case("51", 0, None)] // OP_2: not a push, no encoding to judge
#[case("4c020102", 0, Some(false))] // PUSHDATA1 below its capacity: nonminimal
fn item_minimality(#[case] hex: &str, #[case] index: usize, #[case] minimal: Option<bool>) {
    let script = ScriptBuf::from_hex(hex).unwrap();
    let items = disassemble(script.as_script());
    assert_eq!(items[index].is_minimal(), minimal);
}

/// Items carry byte offsets that index the script's own bytes.
#[test]
fn item_offsets_index_script_bytes() {
    let script = ScriptBuf::from_hex("51017f4c0201ff76").unwrap();
    let items = disassemble(script.as_script());
    let offsets: Vec<usize> = items.iter().map(|item| item.offset).collect();
    assert_eq!(offsets, vec![0, 1, 3, 7]);
    assert_eq!(
        items[0].payload,
        ItemPayload::Opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
    );
    assert_eq!(items[1].data(), Some(&[0x7f][..]));
    assert_eq!(items[2].data(), Some(&[0x01, 0xff][..]));
    assert_eq!(items[3].payload, ItemPayload::Opcode(OP_DUP));
}

/// A truncated push ends the item list; reassembling it is an error.
#[test]
fn truncated_push_is_surfaced() {
    let script = ScriptBuf::from_hex("514c05").unwrap();
    let items = disassemble(script.as_script());
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[1].payload,
        ItemPayload::Truncated {
            opcode: OP_PUSHDATA1
        }
    );
    assert_eq!(reassemble(&items), Err(DisasmError::Truncated));
}

/// Byte-exact reassembly over fully random scripts, nonminimal encodings
/// and unnamed opcodes included.
#[rstest]
#[trace]
fn random_scripts_reassemble_exactly(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..256 {
        let script = random_script(&mut rng);
        let items = disassemble(script.as_script());
        assert_eq!(reassemble(&items).unwrap().as_bytes(), script.as_bytes());
        // Every item's offset indexes the script's own bytes.
        for item in &items {
            let _ = script.as_bytes()[item.offset];
        }
    }
}

/// Reassembly rejects fabricated items inconsistent with their push form.
#[test]
fn reassemble_rejects_inconsistent_items() {
    let items = vec![ScriptItem {
        offset: 0,
        payload: ItemPayload::Push {
            opcode: OP_PUSHBYTES_5,
            data: &[1, 2, 3],
        },
    }];
    assert_eq!(reassemble(&items), Err(DisasmError::InvalidItem));
}
