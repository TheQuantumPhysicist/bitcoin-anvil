//! Tests for finalization: the BIP 174 multisig vector end to end, the
//! P2WPKH case from BIP 143 data, blockage reports, and extraction.

use crate::finalize::{BlockageReason, FinalizableStatus, finalizability, finalize};
use crate::inspect::{InputType, MissingField};
use crate::parse::parse_hex;
use crate::test_util::{random_partial_sig, random_psbt, random_seed, random_txid, rng_from};
use bitcoin::ScriptBuf;
use bitcoin::psbt;
use bitcoin::script::PushBytesBuf;
use rstest::rstest;

/// The BIP 174 P2SH-P2WSH 2-of-2 multisig vector carries one of the two
/// signatures; the second key's signature is crafted (finalization
/// serializes signatures, it never verifies them). The vector finalizes:
/// scriptSig is the pushed P2WSH redeem script, the witness carries the
/// CHECKMULTISIG dummy, both signatures in script key order, then the
/// witness script.
#[test]
fn bip174_multisig_finalizes() {
    let mut psbt = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let key2 = script_second_key(&psbt);
    let (_, crafted_sig) = random_partial_sig(&mut rng_from(3));
    psbt.inputs[0].partial_sigs.insert(key2, crafted_sig);

    let outcome = finalize(&psbt).unwrap();

    // scriptSig = push(redeem 0020...).
    let input = &outcome.transaction.input[0];
    let redeem = psbt.inputs[0].redeem_script.as_ref().unwrap();
    let expected_script_sig = bitcoin::ScriptBuf::builder()
        .push_slice(push_bytes(redeem.as_bytes()))
        .into_script();
    assert_eq!(input.script_sig, expected_script_sig);

    // Witness = [dummy, sig(key1), sig(key2), witness script], script key
    // order (key1 = 03b134..., key2 = 03de55...).
    let items: Vec<Vec<u8>> = input.witness.iter().map(|item| item.to_vec()).collect();
    assert_eq!(items.len(), 4);
    assert!(items[0].is_empty(), "CHECKMULTISIG dummy");
    for sig in &items[1..3] {
        // DER signatures end with the SIGHASH_ALL byte.
        assert_eq!(*sig.last().unwrap(), 0x01);
    }
    let witness_script = psbt.inputs[0].witness_script.as_ref().unwrap();
    assert_eq!(items[3], witness_script.as_bytes());

    // The extracted transaction matches a hand-built expectation from the
    // vector's own pieces.
    let mut expected = psbt.unsigned_tx.clone();
    expected.input[0].script_sig = expected_script_sig;
    expected.input[0].witness = outcome.transaction.input[0].witness.clone();
    assert_eq!(outcome.transaction, expected);
    assert_eq!(outcome.transaction.compute_txid(), expected.compute_txid());

    // The finalized PSBT carries the final fields.
    assert!(outcome.psbt.inputs[0].final_script_sig.is_some());
    assert!(outcome.psbt.inputs[0].final_script_witness.is_some());
}

/// The witness script's second pubkey push, parsed through the
/// anvil-keys seam.
fn script_second_key(psbt: &psbt::Psbt) -> bitcoin::key::PublicKey {
    let script = psbt.inputs[0].witness_script.as_ref().unwrap();
    let mut keys = anvil_script::disassemble(script)
        .into_iter()
        .filter_map(|item| match item.payload {
            anvil_script::ItemPayload::Push { opcode: _, data } => {
                anvil_keys::pubkey::from_bytes(data).ok()
            }
            anvil_script::ItemPayload::Opcode(_)
            | anvil_script::ItemPayload::Truncated { opcode: _ } => None,
        });
    keys.nth(1).expect("2-of-2 script has two pubkey pushes")
}

/// A P2WPKH input (BIP 143 example data) finalizes: witness is the
/// signature then the pubkey, and extraction succeeds.
#[test]
fn p2wpkh_finalizes_and_extracts() {
    let psbt = p2wpkh_psbt();
    let (key, sig) = psbt.inputs[1]
        .partial_sigs
        .iter()
        .next()
        .map(|(&k, &s)| (k, s))
        .unwrap();
    let outcome = finalize(&psbt).unwrap();

    let witness = &outcome.transaction.input[1].witness;
    assert_eq!(witness.len(), 2);
    assert_eq!(witness[0], sig.to_vec());
    assert_eq!(witness[1], key.to_bytes());
    assert!(outcome.transaction.input[1].script_sig.is_empty());

    // Extraction produced a decodable transaction whose txid is the txid
    // of the same finalized transaction built by hand.
    let mut expected = psbt.unsigned_tx.clone();
    expected.input[1].witness = outcome.transaction.input[1].witness.clone();
    assert_eq!(outcome.transaction.compute_txid(), expected.compute_txid());
}

/// A P2PKH input finalizes into scriptSig = push(sig) push(pubkey).
#[test]
fn p2pkh_finalizes_into_script_sig() {
    let mut psbt = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();
    let (key, sig) = random_partial_sig(&mut rng_from(13));
    psbt.inputs[0].partial_sigs.insert(key, sig);
    let outcome = finalize(&psbt).unwrap();

    let script_sig = outcome.transaction.input[0].script_sig.as_bytes();
    // sig + pubkey, both direct pushes after the OP_RETURN-free layout.
    let sig_len = u8::try_from(sig.to_vec().len()).expect("DER sig fits in a push byte");
    assert_eq!(script_sig[0], sig_len);
    // The signature rides a minimal push; DER sigs are ~71-73 bytes.
    assert_eq!(&script_sig[1..1 + sig.to_vec().len()], &sig.to_vec()[..]);
    assert_eq!(
        outcome.psbt.inputs[0]
            .final_script_witness
            .as_ref()
            .unwrap()
            .len(),
        0
    );
}

/// Inputs without signature material are reported blocked with the absent
/// field named; already-finalized inputs pass through; nothing is
/// finalized while any input is blocked.
#[test]
fn missing_signature_blocks_finalization() {
    // The nested vector: input 0 is already final (final scriptSig),
    // input 1 has UTXO + redeem script but no sigs.
    let psbt = parse_hex(crate::fixtures::BIP174_INPUT2_NESTED_HEX).unwrap();
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages.len(), 1);
            assert_eq!(blockages[0].index, 1);
            assert_eq!(blockages[0].input_type, InputType::P2shP2wpkh);
            assert_eq!(
                blockages[0].reason,
                BlockageReason::MissingField(MissingField::PartialSignature)
            );
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
    // finalizability reports per-input status: the final input is Ready.
    let report = finalizability(&psbt);
    assert_eq!(report.inputs[0].status, FinalizableStatus::Ready);
    assert!(matches!(
        report.inputs[1].status,
        FinalizableStatus::Blocked(_)
    ));
}

/// Taproot script-path inputs are reported not finalizable with the
/// unsupported-type reason; key-path inputs with a signature finalize.
#[test]
fn taproot_blockage_and_key_path() {
    // Script-path mark on a P2TR input.
    let mut psbt = p2wpkh_psbt();
    // Inputs already carry their ECDSA sigs; the P2TR input's blockage is
    // the type, not missing material.
    psbt.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(100_000_000),
        script_pubkey: ScriptBuf::from_hex(
            "512053a1f6e454df1aa2776a2814a721372a6c17b389f73f216599bcd27d88f59b47",
        )
        .unwrap(),
    });
    let mut bytes = vec![0xc0u8];
    bytes.extend_from_slice(&[2u8; 32]);
    psbt.inputs[0].tap_scripts.insert(
        bitcoin::taproot::ControlBlock::decode(&bytes).unwrap(),
        (
            ScriptBuf::from_bytes(vec![0x51]),
            bitcoin::taproot::LeafVersion::TapScript,
        ),
    );
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].input_type, InputType::P2trScriptPath);
            assert_eq!(blockages[0].reason, BlockageReason::UnsupportedType);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }

    // Key-path input with a signature finalizes to a one-item witness.
    let mut key_path = p2wpkh_psbt();
    key_path.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(100_000_000),
        script_pubkey: ScriptBuf::from_hex(
            "512053a1f6e454df1aa2776a2814a721372a6c17b389f73f216599bcd27d88f59b47",
        )
        .unwrap(),
    });
    let tap_sig = taproot_signature();
    key_path.inputs[0].tap_key_sig = Some(tap_sig);
    let outcome = finalize(&key_path).unwrap();
    assert_eq!(outcome.transaction.input[0].witness.len(), 1);
}

/// More than one partial signature on a single-signature input type is
/// the ambiguous-signature blockage.
#[test]
fn ambiguous_signature_blocked() {
    let mut psbt = p2wpkh_psbt();
    let (key1, sig1) = random_partial_sig(&mut rng_from(17));
    let (key2, sig2) = random_partial_sig(&mut rng_from(18));
    psbt.inputs[1].partial_sigs.insert(key1, sig1);
    psbt.inputs[1].partial_sigs.insert(key2, sig2);
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].reason, BlockageReason::AmbiguousSignature);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
}

/// PSBT v2 data is refused: v2 is a later milestone (spec section 10).
#[test]
fn version_two_refused() {
    let mut psbt = p2wpkh_psbt();
    psbt.version = 2;
    assert!(matches!(
        finalize(&psbt),
        Err(crate::finalize::FinalizeError::UnsupportedVersion { version: 2 })
    ));
}

/// A P2WSH multisig input missing its witness script reports the absent
/// field, not a guess.
#[test]
fn missing_witness_script_blocks() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let mut psbt = full.clone();
    psbt.inputs[0].witness_script = None;
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(
                blockages[0].reason,
                BlockageReason::MissingField(MissingField::WitnessScript)
            );
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
}

/// A 2-of-2 multisig with only one signature reports the missing second
/// signature (the script's second key has no sig).
#[test]
fn partial_multisig_reports_missing_signature() {
    let full = parse_hex(crate::fixtures::BIP174_INPUT2_MULTISIG_P2WSH_HEX).unwrap();
    let mut half = full.clone();
    let keep = half.inputs[0]
        .partial_sigs
        .iter()
        .next()
        .map(|(&k, &s)| (k, s))
        .unwrap();
    let mut sigs = std::collections::BTreeMap::new();
    sigs.insert(keep.0, keep.1);
    half.inputs[0].partial_sigs = sigs;
    let error = finalize(&half).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(
                blockages[0].reason,
                BlockageReason::MissingField(MissingField::PartialSignature)
            );
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
}

/// A P2SH input whose redeem script is a P2PKH-shaped script has no
/// finalization path: refused as an unsupported script shape, whether
/// or not signatures are present (finalizing it would emit a
/// consensus-invalid scriptSig of just the pushed script).
#[test]
fn p2sh_p2pkh_redeem_is_unsupported_shape() {
    let mut psbt = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();
    psbt.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(100_000_000),
        script_pubkey: ScriptBuf::from_hex("a9143545e6e33b832c47050f24d3eeb93c9c03948bc787")
            .unwrap(),
    });
    psbt.inputs[0].redeem_script =
        Some(ScriptBuf::from_hex("76a914768a40bbd740cbe81d988e71de2a4d5c71396b1d88ac").unwrap());

    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].input_type, InputType::P2sh);
            assert_eq!(blockages[0].reason, BlockageReason::UnsupportedScriptShape);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }

    // A signature changes nothing: the shape gate fires before signature
    // ordering (the script's embedded pubkey push is not a multisig key).
    let (key, sig) = random_partial_sig(&mut rng_from(23));
    psbt.inputs[0].partial_sigs.insert(key, sig);
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].reason, BlockageReason::UnsupportedScriptShape);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
}

/// A multisig-CLASSIFIED script whose middle push does not parse as a
/// public key is refused as an unsupported shape, never finalized: the
/// signature orderer would silently skip the non-key push and emit a
/// consensus-invalid spend (an m-of-n spend with fewer verifying
/// signatures than m).
#[test]
fn multisig_with_non_key_push_is_unsupported_shape() {
    let mut psbt = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();
    psbt.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(199_999_699),
        script_pubkey: ScriptBuf::from_hex("a9143545e6e33b832c47050f24d3eeb93c9c03948bc787")
            .unwrap(),
    });
    // 2-of-2 shape: one valid pubkey push, one 33-byte push that is not a
    // key (0x99 is no pubkey prefix), plus the signature for the valid
    // key -- exactly the material the silent path would finalize with.
    let (key, sig) = random_partial_sig(&mut rng_from(31));
    let garbage = [0x99u8; 33];
    psbt.inputs[0].redeem_script = Some(
        bitcoin::ScriptBuf::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_2)
            .push_slice(push_bytes(&key.to_bytes()))
            .push_slice(push_bytes(&garbage))
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_2)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
            .into_script(),
    );
    psbt.inputs[0].partial_sigs.insert(key, sig);

    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].input_type, InputType::P2sh);
            assert_eq!(blockages[0].reason, BlockageReason::UnsupportedScriptShape);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }

    // The preview reports the blockage too.
    let report = finalizability(&psbt);
    assert!(matches!(
        report.inputs[0].status,
        FinalizableStatus::Blocked(_)
    ));
}

/// A P2SH input whose redeem script IS bare multisig still demands
/// every script key's signature: zero signatures report the missing
/// field, never an empty (invalid) scriptSig.
#[test]
fn p2sh_multisig_zero_sigs_missing_field() {
    let mut psbt = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();
    psbt.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(100_000_000),
        script_pubkey: ScriptBuf::from_hex("a9143545e6e33b832c47050f24d3eeb93c9c03948bc787")
            .unwrap(),
    });
    // 1-of-1 multisig: OP_1 <compressed key> OP_1 OP_CHECKMULTISIG.
    psbt.inputs[0].redeem_script = Some(
        ScriptBuf::from_hex(
            "5121035cdc61fc7ba971c0b501a646a2a83b102cb43881217ca682dc86e2d73fa8829251ae",
        )
        .unwrap(),
    );
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].input_type, InputType::P2sh);
            assert_eq!(
                blockages[0].reason,
                BlockageReason::MissingField(MissingField::PartialSignature)
            );
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
}

/// An already-final-looking P2WPKH input carrying only a final scriptSig
/// (no witness) is refused: a witness program finalizes into a witness,
/// not into a legacy scriptSig, and extraction would produce a
/// witness-less transaction.
#[test]
fn segwit_final_script_sig_only_blocks() {
    let mut psbt = p2wpkh_psbt();
    let (_, sig) = random_partial_sig(&mut rng_from(29));
    psbt.inputs[1].final_script_sig = Some(
        bitcoin::ScriptBuf::builder()
            .push_slice(push_bytes(&sig.to_vec()))
            .into_script(),
    );
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].index, 1);
            assert_eq!(blockages[0].input_type, InputType::P2wpkh);
            assert_eq!(blockages[0].reason, BlockageReason::IncompleteFinalFields);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
    // The preview reports the input blocked too.
    let report = finalizability(&psbt);
    assert!(matches!(
        report.inputs[1].status,
        FinalizableStatus::Blocked(_)
    ));
}

/// A legacy input carrying only a final witness is refused: a legacy
/// spend finalizes into a scriptSig.
#[test]
fn legacy_final_witness_only_blocks() {
    let mut psbt = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();
    psbt.inputs[0].final_script_witness = Some(bitcoin::Witness::from_slice(&[vec![1u8]]));
    let error = finalize(&psbt).unwrap_err();
    match error {
        crate::finalize::FinalizeError::NotFinalizable { blockages } => {
            assert_eq!(blockages[0].input_type, InputType::P2pkh);
            assert_eq!(blockages[0].reason, BlockageReason::IncompleteFinalFields);
        }
        other => panic!("expected NotFinalizable, got {other:?}"),
    }
}

/// A random no-signature PSBT never finalizes but never panics.
#[rstest]
fn random_unsigned_never_finalizes_panic_free(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let psbt = random_psbt(&mut rng);
    let _ = finalize(&psbt);
    let _ = finalizability(&psbt);
}

/// A two-input PSBT with sane fee arithmetic: both inputs are P2WPKH
/// shaped and carry one crafted partial signature each, so blockages come
/// only from the input under test. Input 1's witness UTXO is the BIP 143
/// example's (value 600M sats, native P2WPKH program).
fn p2wpkh_psbt() -> psbt::Psbt {
    use bitcoin::{Amount, OutPoint, ScriptBuf, TxIn, TxOut};
    let bip143_utxo = bitcoin::TxOut {
        value: Amount::from_sat(crate::fixtures::BIP143_P2WPKH_UTXO_VALUE_SAT),
        script_pubkey: ScriptBuf::from_hex(crate::fixtures::BIP143_P2WPKH_UTXO_SCRIPT_HEX).unwrap(),
    };
    let filler_utxo = bitcoin::TxOut {
        value: Amount::from_sat(100_000_000),
        script_pubkey: ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap(),
    };
    // Outputs (700M total) exactly match the inputs, so the engine's
    // extraction fee check passes on finalized data.
    let tx = bitcoin::Transaction {
        version: bitcoin::blockdata::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint::new(random_txid(&mut rng_from(101)), 0),
                ..TxIn::default()
            },
            TxIn {
                previous_output: OutPoint::new(random_txid(&mut rng_from(102)), 1),
                ..TxIn::default()
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(650_000_000),
                script_pubkey: ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6")
                    .unwrap(),
            },
            TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: ScriptBuf::from_hex("00147ac369df1b20e033d6116623957b0ac49f3c52e8")
                    .unwrap(),
            },
        ],
    };
    let mut psbt = psbt::Psbt::from_unsigned_tx(tx).unwrap();
    let utxos = [filler_utxo, bip143_utxo];
    for (index, input) in psbt.inputs.iter_mut().enumerate() {
        let seed = u64::try_from(index).expect("two inputs");
        input.witness_utxo = Some(utxos[index].clone());
        let (key, sig) = random_partial_sig(&mut rng_from(11 + seed));
        input.partial_sigs.insert(key, sig);
    }
    psbt
}

/// A valid 64-byte taproot key signature for the throwaway fixture key:
/// a real schnorr signature over a fixed message.
fn taproot_signature() -> bitcoin::taproot::Signature {
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
    let mut rng = rng_from(random_seed());
    let (secret, _) = crate::test_util::random_keypair(&mut rng);
    let secp = Secp256k1::signing_only();
    let keypair = Keypair::from_secret_key(&secp, &secret);
    let message = Message::from_digest([7u8; 32]);
    let signature = secp.sign_schnorr_with_aux_rand(&message, &keypair, &[0u8; 32]);
    bitcoin::taproot::Signature {
        signature,
        sighash_type: bitcoin::sighash::TapSighashType::Default,
    }
}

/// Bytes for the test builder's push.
fn push_bytes(data: &[u8]) -> PushBytesBuf {
    let mut buffer = PushBytesBuf::with_capacity(data.len());
    buffer
        .extend_from_slice(data)
        .expect("test data far below the PushBytes limit");
    buffer
}
