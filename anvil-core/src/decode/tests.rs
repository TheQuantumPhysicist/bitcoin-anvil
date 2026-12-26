//! Tests for structured decode: Coinbin vectors, BIP 143 vectors, size
//! arithmetic, round trips, classification, and the malformed corpus.

use super::{DecodeError, decode, decode_hex};
use crate::decode::ScriptClass;
use crate::fixtures::{
    BIP143_P2WPKH_UNSIGNED_HEX, COINBIN_MAINNET_PREVOUT_TXID, COINBIN_MAINNET_SIGNED_HEX,
    COINBIN_MAINNET_UNSIGNED_HEX, COINBIN_TESTNET_PREVOUT_TXID, COINBIN_TESTNET_SIGNED_HEX,
    COINBIN_TESTNET_SIGNED_TXID, COINBIN_TESTNET_UNSIGNED_HEX,
};
use crate::test_util::{random_seed, random_transaction, rng_from, segwit_small_tx};
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::serialize;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Amount, ScriptBuf, Txid};
use rstest::rstest;
use std::str::FromStr;

/// Coinbin test 18 unsigned: every report field pinned.
#[test]
fn coinbin_mainnet_unsigned() {
    let report = decode_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    assert_eq!(report.version, Version::ONE);
    assert_eq!(
        report.locktime,
        bitcoin::absolute::LockTime::from_consensus(0)
    );
    assert_eq!(report.inputs.len(), 1);
    assert_eq!(report.outputs.len(), 1);
    let input = &report.inputs[0];
    assert_eq!(
        input.previous_txid,
        Txid::from_str(COINBIN_MAINNET_PREVOUT_TXID).unwrap()
    );
    assert_eq!(input.previous_vout, 1);
    // Unsigned legacy input: scriptSig restates the prevout's scriptPubKey.
    assert_eq!(
        input.script_sig_hex,
        "76a914010966776006953d5567439e5e39f86a0d273bee88ac"
    );
    assert_eq!(
        input.script_sig_asm,
        "OP_DUP OP_HASH160 010966776006953d5567439e5e39f86a0d273bee OP_EQUALVERIFY OP_CHECKSIG"
    );
    assert_eq!(input.sequence, 0xffff_ffff);
    assert!(!input.rbf);
    assert!(input.witness_items.is_empty());
    let output = &report.outputs[0];
    assert_eq!(output.value, Amount::from_sat(99_900_000));
    assert_eq!(
        output.script_pubkey_asm,
        "OP_DUP OP_HASH160 097072524438d003d23a2f23edb65aae1bb3e469 OP_EQUALVERIFY OP_CHECKSIG"
    );
    assert_eq!(output.script_class, ScriptClass::P2pkh);
}

/// Coinbin test 18 signed: scriptSig carries signature and uncompressed
/// pubkey; sizes pinned by hand (110-byte unsigned grown by 113 scriptSig
/// bytes).
#[test]
fn coinbin_mainnet_signed() {
    let report = decode_hex(COINBIN_MAINNET_SIGNED_HEX).unwrap();
    let input = &report.inputs[0];
    assert!(input.witness_items.is_empty());
    // Core asm shows pushes over 4 bytes as bare hex: the signature, then
    // the pubkey.
    assert_eq!(
        input.script_sig_asm,
        "30440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01 \
         0450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6"
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert_eq!(report.total_size, 223);
    assert_eq!(report.stripped_size, 223);
    assert_eq!(report.vsize, 223);
    assert_eq!(report.weight, 892);
    // Legacy serialization: txid equals wtxid by construction.
    assert_eq!(report.txid.to_string(), report.wtxid.to_string());
}

/// Coinbin test 19 signed: the one externally pinned txid in the Coinbin
/// suite (the bitaps URL cited in test.html) grounds local txid computation.
#[test]
fn coinbin_testnet_signed_txid_matches_external_reference() {
    let report = decode_hex(COINBIN_TESTNET_SIGNED_HEX).unwrap();
    assert_eq!(report.txid.to_string(), COINBIN_TESTNET_SIGNED_TXID);
    assert_eq!(
        report.inputs[0].previous_txid,
        Txid::from_str(COINBIN_TESTNET_PREVOUT_TXID).unwrap()
    );
    assert_eq!(report.outputs[0].value, Amount::from_sat(998_000));
    assert_eq!(report.outputs[0].script_class, ScriptClass::P2pkh);
}

/// Hex and bytes paths decode identically.
#[test]
fn hex_and_bytes_paths_agree() {
    let raw = Vec::from_hex(COINBIN_TESTNET_UNSIGNED_HEX).unwrap();
    assert_eq!(
        decode_hex(COINBIN_TESTNET_UNSIGNED_HEX).unwrap(),
        decode(&raw).unwrap()
    );
}

/// BIP 143 native P2WPKH example (unsigned): counts, sequences, locktime,
/// and output values pinned from the BIP's transaction.
#[test]
fn bip143_p2wpkh_unsigned() {
    let report = decode_hex(BIP143_P2WPKH_UNSIGNED_HEX).unwrap();
    assert_eq!(report.version, Version::ONE);
    assert_eq!(
        report.locktime,
        bitcoin::absolute::LockTime::from_consensus(17)
    );
    assert_eq!(report.inputs.len(), 2);
    assert_eq!(report.outputs.len(), 2);
    assert_eq!(report.inputs[0].sequence, 0xffff_ffee);
    assert!(report.inputs[0].rbf);
    assert_eq!(report.inputs[1].sequence, 0xffff_ffff);
    assert!(!report.inputs[1].rbf);
    for input in &report.inputs {
        assert_eq!(input.script_sig_asm, "");
        assert!(input.witness_items.is_empty());
    }
    assert_eq!(report.outputs[0].value, Amount::from_sat(112_340_000));
    assert_eq!(report.outputs[1].value, Amount::from_sat(223_450_000));
    assert_eq!(report.outputs[0].script_class, ScriptClass::P2pkh);
}

/// Script classification table over fixed programs.
#[rstest]
#[case(
    "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
    ScriptClass::P2pkh
)]
#[case("a914010966776006953d5567439e5e39f86a0d273bee87", ScriptClass::P2sh)]
#[case("001479091972186c449eb1ded22b78e40d009bdf0089", ScriptClass::P2wpkh)]
#[case(
    "0020ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
    ScriptClass::P2wsh
)]
#[case(
    "5120ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
    ScriptClass::P2tr
)]
// The signed Coinbin fixture's own input pubkey, as a bare P2PK output.
#[case(
    "410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ac",
    ScriptClass::P2pk
)]
#[case("6a03935587", ScriptClass::OpReturn)]
// Data pushed bare, without OP_RETURN: a short push and a 4C-prefixed
// long-form push of the same bytes.
#[case("02616e", ScriptClass::BareData)]
#[case("4c05616e76696c", ScriptClass::BareData)]
#[case("", ScriptClass::NonStandard)]
#[case("93", ScriptClass::NonStandard)]
// A push and an opcode mixed: not bare data, not any known form.
#[case("016187", ScriptClass::NonStandard)]
// A truncated push (length prefix 02, one byte present).
#[case("0261", ScriptClass::NonStandard)]
// Witness version 16: a witness program shape the engine's forms do
// not name.
#[case(
    "6020ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
    ScriptClass::NonStandard
)]
fn classification_table(#[case] script_hex: &str, #[case] class: ScriptClass) {
    let script = ScriptBuf::from_hex(script_hex).unwrap();
    assert_eq!(super::classify(script.as_script()), class);
}

/// The canonical display names: the vocabulary every report renders.
#[test]
fn script_class_display_names() {
    assert_eq!(ScriptClass::P2pkh.to_string(), "P2PKH");
    assert_eq!(ScriptClass::P2sh.to_string(), "P2SH");
    assert_eq!(ScriptClass::P2wpkh.to_string(), "P2WPKH");
    assert_eq!(ScriptClass::P2wsh.to_string(), "P2WSH");
    assert_eq!(ScriptClass::P2tr.to_string(), "P2TR");
    assert_eq!(ScriptClass::P2pk.to_string(), "P2PK");
    assert_eq!(ScriptClass::OpReturn.to_string(), "OP_RETURN");
    assert_eq!(ScriptClass::BareData.to_string(), "Bare data");
    assert_eq!(ScriptClass::NonStandard.to_string(), "Nonstandard");
}

/// Bare multisig classification: 1-of-2 and 2-of-3 shapes with their
/// m and n named, with near-misses (m > n) left NonStandard.
#[test]
fn multisig_classification() {
    use bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1, OP_PUSHNUM_2, OP_PUSHNUM_3};
    let mut script_1_of_2 = ScriptBuf::new();
    script_1_of_2.push_opcode(OP_PUSHNUM_1);
    push_key(&mut script_1_of_2, 0xff);
    push_key(&mut script_1_of_2, 0xee);
    script_1_of_2.push_opcode(OP_PUSHNUM_2);
    script_1_of_2.push_opcode(OP_CHECKMULTISIG);
    assert_eq!(
        super::classify(script_1_of_2.as_script()),
        ScriptClass::Multisig { m: 1, n: 2 }
    );

    let mut script_2_of_3 = ScriptBuf::new();
    script_2_of_3.push_opcode(OP_PUSHNUM_2);
    push_key(&mut script_2_of_3, 0x11);
    push_key(&mut script_2_of_3, 0x22);
    push_key(&mut script_2_of_3, 0x33);
    script_2_of_3.push_opcode(OP_PUSHNUM_3);
    script_2_of_3.push_opcode(OP_CHECKMULTISIG);
    assert_eq!(
        super::classify(script_2_of_3.as_script()),
        ScriptClass::Multisig { m: 2, n: 3 }
    );

    // m > n: not a well-formed multisig, NonStandard.
    let mut script_m_gt_n = ScriptBuf::new();
    script_m_gt_n.push_opcode(OP_PUSHNUM_2);
    push_key(&mut script_m_gt_n, 0x11);
    script_m_gt_n.push_opcode(OP_PUSHNUM_1);
    script_m_gt_n.push_opcode(OP_CHECKMULTISIG);
    assert_eq!(
        super::classify(script_m_gt_n.as_script()),
        ScriptClass::NonStandard
    );

    // Display renders the threshold: the report's "Multisig 2-of-3" form.
    assert_eq!(
        ScriptClass::Multisig { m: 2, n: 3 }.to_string(),
        "Multisig 2-of-3"
    );
}

/// Push a 33-byte key placeholder onto a script.
fn push_key(script: &mut ScriptBuf, filler: u8) {
    let data = vec![filler; 33];
    let bytes: &bitcoin::script::PushBytes = data
        .as_slice()
        .try_into()
        .expect("33 bytes is a valid direct push");
    script.push_slice(bytes);
}

/// Size families on a segwit serialization, pinned by hand:
/// base 82 (4 + 1 + 41 + 1 + 31 + 4), witness block 106 (1 + 72 + 34),
/// total 190 = 82 + 2 + 106, weight 3 * 82 + 190 = 436, vsize 109.
#[test]
fn segwit_size_families() {
    let tx = segwit_small_tx();
    let raw = serialize(&tx);
    let report = decode(&raw).unwrap();
    assert_eq!(report.total_size, 190);
    assert_eq!(report.stripped_size, 82);
    assert_eq!(report.weight, 436);
    assert_eq!(report.vsize, 109);
    // Witnessed serialization: txid and wtxid differ.
    assert_ne!(report.txid.to_string(), report.wtxid.to_string());
}

/// Round-trip property: decode(serialize(random tx)) reproduces the original
/// transaction field for field.
#[rstest]
#[trace]
fn decode_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let tx = random_transaction(&mut rng);
        let raw = serialize(&tx);
        let report = decode(&raw).unwrap();
        assert_eq!(report.version, tx.version);
        assert_eq!(report.locktime, tx.lock_time);
        assert_eq!(report.txid, tx.compute_txid());
        assert_eq!(report.total_size, raw.len());
        assert_eq!(report.weight, tx.weight().to_wu());
        assert_eq!(report.inputs.len(), tx.input.len());
        for (input_report, txin) in report.inputs.iter().zip(&tx.input) {
            assert_eq!(input_report.previous_txid, txin.previous_output.txid);
            assert_eq!(input_report.previous_vout, txin.previous_output.vout);
            assert_eq!(
                input_report.script_sig_hex,
                txin.script_sig.as_bytes().as_hex().to_string()
            );
            assert_eq!(input_report.sequence, txin.sequence.to_consensus_u32());
            let witness_hex: Vec<String> = txin
                .witness
                .iter()
                .map(|item| item.as_hex().to_string())
                .collect();
            assert_eq!(input_report.witness_items, witness_hex);
        }
        for (output_report, txout) in report.outputs.iter().zip(&tx.output) {
            assert_eq!(output_report.value, txout.value);
            assert_eq!(
                output_report.script_pubkey_hex,
                txout.script_pubkey.as_bytes().as_hex().to_string()
            );
        }
    }
}

/// Hex-level failures: odd length and invalid digits, as typed errors.
#[rstest]
#[case("abc")]
#[case("0100000000g")]
#[case("01 00")]
fn hex_failures(#[case] hex_str: &str) {
    assert!(matches!(decode_hex(hex_str), Err(DecodeError::Hex(_))));
}

/// Empty data fails as truncated.
#[test]
fn empty_data_is_truncated() {
    assert!(matches!(decode(&[]), Err(DecodeError::Truncated)));
}

/// Every proper hex prefix of a valid transaction is a structured error:
/// even-length prefixes truncate, odd-length prefixes fail hex decoding.
#[test]
fn all_proper_prefixes_are_errors() {
    for cut in 1..COINBIN_MAINNET_UNSIGNED_HEX.len() {
        let prefix = &COINBIN_MAINNET_UNSIGNED_HEX[..cut];
        let error = decode_hex(prefix).unwrap_err();
        if cut % 2 == 0 {
            assert!(matches!(error, DecodeError::Truncated), "cut {cut}");
        } else {
            assert!(matches!(error, DecodeError::Hex(_)), "cut {cut}");
        }
    }
}

/// Unexpected trailing bytes are a typed error, never ignored.
#[test]
fn trailing_bytes_are_rejected() {
    let mut trailing = String::from(COINBIN_MAINNET_UNSIGNED_HEX);
    trailing.push_str("00");
    assert!(matches!(
        decode_hex(&trailing),
        Err(DecodeError::Malformed { .. })
    ));
}

/// Noncanonical varint encodings are rejected at parse (the engine's
/// NonMinimalVarInt), typed for the corpus (spec section 20).
#[test]
fn noncanonical_varint_is_typed_error() {
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    // Input count 1 encoded in the 3-byte form.
    raw.splice(4..5, [0xfd, 0x01, 0x00]);
    assert!(matches!(decode(&raw), Err(DecodeError::NonMinimalVarInt)));
}

/// Excessively large length prefixes fail without allocating or panicking.
#[test]
fn huge_counts_are_typed_errors() {
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    // Input count varint 0xff + u64::MAX: the engine reads items until EOF
    // (Truncated) or caps the allocation (ExcessiveCount); either way a
    // structured error, never an allocation or a panic.
    raw[4] = 0xff;
    for byte in &mut raw[5..13] {
        *byte = 0xff;
    }
    assert!(matches!(
        decode(&raw),
        Err(DecodeError::Truncated | DecodeError::ExcessiveCount)
    ));

    // Witness item count 0xff + u64::MAX after a valid segwit header.
    let mut raw = serialize(&segwit_small_tx());
    raw[80] = 0xff; // witness item count of input 0 (offset pinned in structure tests)
    for byte in &mut raw[81..89] {
        *byte = 0xff;
    }
    assert!(matches!(
        decode(&raw),
        Err(DecodeError::ExcessiveCount | DecodeError::Truncated)
    ));
}

/// An overlong varint (marker without full payload) truncates.
#[test]
fn overlong_varint_is_truncated() {
    let mut raw = Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap();
    raw[4] = 0xff; // u64-form marker...
    raw.truncate(8); // ...followed by only 3 of its 8 value bytes.
    assert!(matches!(decode(&raw), Err(DecodeError::Truncated)));
}

/// THE REAL-TRANSACTION DECODE PIN: every entry in the batteries is
/// a REAL mainnet transaction - the hand-picked four (three from
/// block 981582 plus the first Bitcoin payment ever) and 100 random
/// ones across the chain's history (2011 legacy P2PK through 2024
/// taproot, 153 to 43,980 bytes) - captured with the block
/// explorer's own fee and vsize. The decoder's size facts must equal
/// the explorer's report - no input from this crate's own doors, so
/// the crate's size math itself is what the pin holds.
#[test]
fn the_decoder_reproduces_the_explorers_sizes_of_every_real_transaction() {
    for fixture_path in [
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../demo/fixtures/tx-decode/mainnet-real.json"
        ),
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../demo/fixtures/tx-decode/mainnet-random-100.json"
        ),
    ] {
        let fixture = std::fs::read_to_string(fixture_path)
            .unwrap_or_else(|error| panic!("{fixture_path} is readable: {error}"));
        let battery: serde_json::Value =
            serde_json::from_str(&fixture).expect("the battery parses");
        for tx in battery["transactions"]
            .as_array()
            .expect("the battery lists transactions")
        {
            let label = tx["txid"].as_str().expect("each entry names its txid");
            let hex = tx["hex"].as_str().expect("each entry carries its hex");
            let report = decode_hex(hex)
                .unwrap_or_else(|error| panic!("{label}: the real transaction decodes: {error:?}"));
            let expected_vsize = tx["expected_vsize"].as_u64().expect("the pinned vsize");
            assert_eq!(
                u64::try_from(report.vsize).expect("the vsize fits"),
                expected_vsize,
                "{label}: the decoder's vsize against the explorer's"
            );
            // The fee's output side: the decoder's outputs' sum equals
            // the capture's (the prevout side lives outside the tx; the
            // load battery pins the fee whole).
            let outs: Vec<u64> = serde_json::from_value(tx["output_values_sats"].clone())
                .expect("the pinned output amounts parse");
            assert_eq!(
                report.outputs.iter().map(|o| o.value.to_sat()).sum::<u64>(),
                outs.iter().sum::<u64>(),
                "{label}: the outputs' sum"
            );
        }
    }
}
