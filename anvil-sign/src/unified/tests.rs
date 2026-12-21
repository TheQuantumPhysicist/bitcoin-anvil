//! Tests for the unified signature hash: the hash-type-bit edge table,
//! the BKIP-0001 section 7.6 legacy collision rule, the replay and
//! spent-output commitment properties transcribed from Knots' sighash
//! tests, typed refusals, and randomized layout properties. Keys are
//! throwaways (spec section 2).

use super::{UnifiedScriptContext, unified_opt_in, unified_sighash, verify_unified};
use crate::SignError;
use crate::fixtures::bip143_native_prevout;
use crate::test_util::{random_digest, random_range, random_secret, random_seed, rng_from};
use anvil_core::{InvalidReason, SignatureValidity, explain};
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, blockdata::transaction::Version,
};
use randomness::Rng;
use rstest::rstest;

/// A throwaway test key (never a real key; spec section 2).
fn test_secret() -> SecretKey {
    SecretKey::from_slice(&[0x01u8; 32]).expect("0x01 repeated 32 times is a valid key")
}

/// Transcribed from Knots' `BuildUnifiedTestTx`: a two-input, two-output
/// transaction (version 2, locktime 17, sequence 0xfffffffe, OP_TRUE
/// outputs) plus the outputs it spends; `script0`/`script1` are the spent
/// output scripts.
fn build_unified_test_tx(script0: &ScriptBuf, script1: &ScriptBuf) -> (Transaction, Vec<TxOut>) {
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(17),
        input: Vec::new(),
        output: Vec::new(),
    };
    for i in 0u8..2 {
        let mut txid_bytes = [0u8; 32];
        txid_bytes[0] = i + 1;
        tx.input.push(TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(sha256d::Hash::from_byte_array(txid_bytes)),
                vout: u32::from(i),
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(0xfffffffe),
            witness: Witness::new(),
        });
        tx.output.push(TxOut {
            value: Amount::from_sat(1000 * (u64::from(i) + 1)),
            script_pubkey: ScriptBuf::from_hex("51").expect("OP_TRUE is one byte"),
        });
    }
    let spent = vec![
        TxOut {
            value: Amount::from_sat(5000),
            script_pubkey: script0.clone(),
        },
        TxOut {
            value: Amount::from_sat(7000),
            script_pubkey: script1.clone(),
        },
    ];
    (tx, spent)
}

/// `CScript() << OP_n << OP_CHECKSIG` for n in 1..=3: the Knots runner's
/// spent scripts, in hex.
fn op_checksig_script(n: u8) -> ScriptBuf {
    let hex = match n {
        1 => "51ac",
        2 => "52ac",
        3 => "53ac",
        _ => unreachable!("the callers only use 1..=3"),
    };
    ScriptBuf::from_hex(hex).expect("two-byte script")
}

/// The unified digest as bytes, for set-equality assertions.
fn digest(
    tx: &Transaction,
    index: usize,
    hash_type: u8,
    script: UnifiedScriptContext<'_>,
    spent: &[TxOut],
) -> [u8; 32] {
    unified_sighash(tx, index, hash_type, script, spent).expect("computable hash type")
}

/// The legacy or BIP 143 digest of one input for SIGHASH_ALL, from
/// anvil-core's explain path (the seam the CLI explains with), for
/// comparisons against the unified message.
fn legacy_all_digest(tx: &Transaction, index: usize, spent: &[TxOut]) -> [u8; 32] {
    let prevouts: Vec<Option<TxOut>> = spent.iter().cloned().map(Some).collect();
    let explanation = explain(tx, index, 0x01, &prevouts).expect("legacy ALL digest");
    let bytes =
        Vec::from_hex(&explanation.digest_hex).expect("anvil-core explain emits digest hex");
    bytes.try_into().expect("anvil-core digests are 32 bytes")
}

/// The hash-type-bit edge table (BKIP-0001 section 7.1): the 0x20 bit is
/// the opt-in, alone (0x20 = ALL + UNIFIED) or with the flag bits.
#[rstest]
#[case(0x20, true)]
#[case(0x21, true)]
#[case(0x22, true)]
#[case(0x23, true)]
#[case(0x3f, true)]
#[case(0xa1, true)]
#[case(0xff, true)]
#[case(0x00, false)]
#[case(0x01, false)]
#[case(0x02, false)]
#[case(0x03, false)]
#[case(0x40, false)]
#[case(0x80, false)]
#[case(0x81, false)]
#[case(0xc0, false)]
fn the_0x20_bit_is_the_opt_in(#[case] hash_type: u8, #[case] opts_in: bool) {
    assert_eq!(unified_opt_in(hash_type), opts_in);
}

/// SIGHASH_DEFAULT has no byte to carry the bit (BKIP-0001 section 7.1):
/// a 64-byte taproot signature cannot opt in, and the unified seam
/// refuses it instead of guessing a byte.
#[test]
fn default_carries_no_hash_type_byte() {
    assert!(!unified_opt_in(0x00));
    let (tx, spent) = build_unified_test_tx(&op_checksig_script(1), &op_checksig_script(2));
    let error = verify_unified(
        &tx,
        0,
        &[0x42u8; 64],
        &[0x11u8; 32],
        UnifiedScriptContext::Taproot { annex: None },
        &spent,
    )
    .unwrap_err();
    assert_eq!(error, SignError::UnifiedSignatureHasNoHashType);
}

/// Taproot strictness (BKIP-0001 section 7.1): bytes outside {ALL, NONE,
/// SINGLE} x ANYONECANPAY x UNIFIED are rejected -- the reserved 0x40
/// bit, the SIGHASH_DEFAULT low value, and every undefined low value.
#[rstest]
#[case(0x20)]
#[case(0x3f)]
#[case(0x60)]
#[case(0xe0)]
#[case(0xff)]
fn taproot_readings_reject_undefined_hash_types(#[case] hash_type: u8) {
    let (tx, spent) = build_unified_test_tx(&op_checksig_script(1), &op_checksig_script(2));
    for context in [
        UnifiedScriptContext::Taproot { annex: None },
        UnifiedScriptContext::TapScript {
            annex: None,
            tapleaf_hash: [0; 32],
            codeseparator_pos: 0xffff_ffff,
        },
    ] {
        let error = unified_sighash(&tx, 0, hash_type, context, &spent).unwrap_err();
        assert_eq!(
            error,
            SignError::UnifiedTaprootHashtype { hash_type },
            "hash type {hash_type:#04x}"
        );
    }
}

/// The defined taproot unified bytes, {ALL, NONE, SINGLE} x ACP x
/// UNIFIED, compute without refusal.
#[rstest]
#[case(0x21)]
#[case(0x22)]
#[case(0x23)]
#[case(0xa1)]
#[case(0xa2)]
#[case(0xa3)]
fn taproot_readings_accept_the_defined_hash_types(#[case] hash_type: u8) {
    let (tx, spent) = build_unified_test_tx(&op_checksig_script(1), &op_checksig_script(2));
    for context in [
        UnifiedScriptContext::Taproot { annex: None },
        UnifiedScriptContext::TapScript {
            annex: None,
            tapleaf_hash: [0; 32],
            codeseparator_pos: 0xffff_ffff,
        },
    ] {
        unified_sighash(&tx, 0, hash_type, context, &spent)
            .expect("defined taproot unified hash type");
    }
}

/// The legacy reading keeps the loose rules (BKIP-0001 section 7.1):
/// reserved bits are not refused for bare and segwit v0, and the low
/// bits still select -- 0x20 alone reads as ALL.
#[rstest]
#[case(0x20)]
#[case(0x21)]
#[case(0x22)]
#[case(0x23)]
#[case(0x3f)]
#[case(0x60)]
#[case(0xe0)]
#[case(0xff)]
fn legacy_readings_accept_the_byte(#[case] hash_type: u8) {
    let (tx, spent) = build_unified_test_tx(&op_checksig_script(1), &op_checksig_script(2));
    let context = UnifiedScriptContext::Bare {
        script_code: &op_checksig_script(1),
    };
    unified_sighash(&tx, 0, hash_type, context, &spent).expect("legacy reading accepts the byte");
}

/// The transaction-level fields are committed: version, locktime (as
/// five bytes), and the hash-type byte itself.
#[test]
fn transaction_level_fields_are_committed() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &op_checksig_script(2));
    let context = UnifiedScriptContext::Bare {
        script_code: &script0,
    };

    let base = digest(&tx, 0, 0x21, context, &spent);

    let mut version = tx.clone();
    version.version = Version::ONE;
    assert_ne!(base, digest(&version, 0, 0x21, context, &spent));

    let mut locktime = tx.clone();
    locktime.lock_time = LockTime::from_consensus(18);
    assert_ne!(base, digest(&locktime, 0, 0x21, context, &spent));

    // Two bytes with the same output reading (both read as ALL) still
    // differ: the byte is serialized verbatim into the message.
    assert_ne!(base, digest(&tx, 0, 0x61, context, &spent));
}

/// BKIP-0001 section 7.6, the collision rule: a legacy signature whose
/// hash-type byte already sets 0x20 stops being legacy. The byte's low
/// bits read as ALL pre-fork, but the unified seam checks the 0x21
/// signature against the unified message -- which differs from the
/// legacy ALL message -- and refuses the 0x01 byte outright (no unified
/// message exists for it). The pre-fork digest of 0x21 itself is not
/// computable through anvil-core: its mode layer refuses non-consensus
/// values by design, so the fork point is pinned at the seam instead.
#[test]
fn a_legacy_opt_in_byte_stops_being_legacy() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &op_checksig_script(2));
    let context = UnifiedScriptContext::Bare {
        script_code: &script0,
    };

    // Post-fork: the byte means the signature opted in, so it is checked
    // against the unified message. A checker that wrongly fell back to
    // the legacy ALL hash would make these equal.
    let unified_0x21 = digest(&tx, 0, 0x21, context, &spent);
    assert_ne!(unified_0x21, legacy_all_digest(&tx, 0, &spent));

    // The bit, not the low bits, decides which message applies: without
    // it the byte is not a unified signature at all.
    let error = unified_sighash(&tx, 0, 0x01, context, &spent).unwrap_err();
    assert_eq!(error, SignError::UnifiedNotOptedIn { hash_type: 0x01 });
}

/// Transcribed from Knots' `unified_sighash_replay_protection`: for the
/// bare and segwit v0 script types the unified message differs from the
/// legacy message (a signature made under one rule set is a signature
/// over a different message under the other, which is what protects
/// against replay), and the script types are separated from each other.
#[test]
fn unified_replay_protection() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &op_checksig_script(2));

    // Bare: unified != the pre-segwit legacy message.
    let unified_bare = digest(
        &tx,
        0,
        0x21,
        UnifiedScriptContext::Bare {
            script_code: &script0,
        },
        &spent,
    );
    assert_ne!(unified_bare, legacy_all_digest(&tx, 0, &spent));

    // Segwit v0: unified != the BIP 143 message. The BIP 143 example
    // prevout is a real P2WPKH output, so anvil-core's explain computes
    // the BIP 143 digest for the input; the unified context passes the
    // same script code the BIP 143 path derives for P2WPKH.
    let prevout = bip143_native_prevout();
    let script_code = prevout
        .script_pubkey
        .p2wpkh_script_code()
        .expect("a P2WPKH program has a script code");
    let mut txid_bytes = [0u8; 32];
    txid_bytes[0] = 0xab;
    let witness_tx = Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(sha256d::Hash::from_byte_array(txid_bytes)),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(0xffff_fffe),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::from_hex("51").expect("OP_TRUE is one byte"),
        }],
    };
    let witness_spent = vec![prevout];
    let unified_witness = digest(
        &witness_tx,
        0,
        0x21,
        UnifiedScriptContext::WitnessV0 {
            script_code: &script_code,
        },
        &witness_spent,
    );
    assert_ne!(
        unified_witness,
        legacy_all_digest(&witness_tx, 0, &witness_spent)
    );

    // The two script types are also separated from each other: the
    // script-type byte domain-separates (BKIP-0001 section 7.3).
    assert_ne!(unified_bare, unified_witness);
}

/// Transcribed from Knots' `unified_sighash_commits_to_all_spent_outputs`:
/// the message commits to every input's spent amount and scriptPubKey,
/// so a lie about another input's value (CVE-2020-14199) or script
/// changes the digest and the signature does not carry over.
#[test]
fn commits_to_all_spent_outputs() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &op_checksig_script(2));

    let mut lying_value = spent.clone();
    lying_value[1].value = Amount::from_sat(7000 + 100_000);
    let mut lying_script = spent.clone();
    lying_script[1].script_pubkey = op_checksig_script(3);

    for context in [
        UnifiedScriptContext::Bare {
            script_code: &script0,
        },
        UnifiedScriptContext::WitnessV0 {
            script_code: &script0,
        },
    ] {
        let honest = digest(&tx, 0, 0x21, context, &spent);
        assert_ne!(
            honest,
            digest(&tx, 0, 0x21, context, &lying_value),
            "a lie about another input's amount must change the message"
        );
        assert_ne!(
            honest,
            digest(&tx, 0, 0x21, context, &lying_script),
            "a lie about another input's scriptPubKey must change the message"
        );
    }
}

/// Transcribed from Knots' `unified_sighash_single_out_of_range_fails`:
/// SIGHASH_SINGLE with no output at the input's index fails (the legacy
/// sentinel-1 behavior is not carried over); in range it computes.
#[test]
fn single_out_of_range_fails() {
    let script0 = op_checksig_script(1);
    let (mut tx, spent) = build_unified_test_tx(&script0, &script0);
    tx.output.truncate(1);
    let context = UnifiedScriptContext::Bare {
        script_code: &script0,
    };

    let error = unified_sighash(&tx, 1, 0x23, context, &spent).unwrap_err();
    assert_eq!(
        error,
        SignError::UnifiedSingleOutputMissing {
            index: 1,
            outputs: 1
        }
    );
    unified_sighash(&tx, 0, 0x23, context, &spent).expect("in range it still works");
}

/// Transcribed from Knots' `unified_sighash_needs_spent_outputs`: the
/// message commits to every spent output, so a list that does not cover
/// every input fails rather than falling back to a message a legacy
/// signature would match.
#[test]
fn needs_one_spent_output_per_input() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &script0);
    let context = UnifiedScriptContext::Bare {
        script_code: &script0,
    };

    let error = unified_sighash(&tx, 0, 0x21, context, &spent[0..1]).unwrap_err();
    assert_eq!(
        error,
        SignError::UnifiedSpentOutputsMismatch {
            inputs: 2,
            supplied: 1
        }
    );
}

/// An out-of-range input index is a typed refusal, never a guessed
/// digest or a panic.
#[test]
fn out_of_range_input_index_is_refused() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &script0);
    let context = UnifiedScriptContext::Bare {
        script_code: &script0,
    };

    let error = unified_sighash(&tx, 2, 0x21, context, &spent).unwrap_err();
    assert_eq!(
        error,
        SignError::InputIndex {
            index: 2,
            inputs: 2
        }
    );
}

/// Sign one input's unified message and verify the signature through the
/// seam: ECDSA families (bare, segwit v0) and Schnorr families (taproot,
/// tapscript) both round-trip, and a tampered sequence invalidates.
#[rstest]
#[case(0)]
#[case(1)]
#[case(2)]
#[case(3)]
fn sign_then_verify_round_trips_per_family(#[case] script_type: u8) {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &op_checksig_script(2));
    let hash_type = 0x21u8;
    let tapleaf0 = TapLeafHash::from_script(&script0, LeafVersion::TapScript).to_byte_array();
    let context = match script_type {
        0 => UnifiedScriptContext::Bare {
            script_code: &script0,
        },
        1 => UnifiedScriptContext::WitnessV0 {
            script_code: &script0,
        },
        2 => UnifiedScriptContext::Taproot { annex: None },
        // Tapscript rows derive the tapleaf hash from the script code and
        // use the no-separator position, as the vectors prescribe.
        3 => UnifiedScriptContext::TapScript {
            annex: None,
            tapleaf_hash: tapleaf0,
            codeseparator_pos: 0xffff_ffff,
        },
        _ => unreachable!("the cases above cover the four script types"),
    };
    let message_digest = unified_sighash(&tx, 0, hash_type, context, &spent).unwrap();

    // Throwaway key (spec section 2); the signature is made with the
    // engine's deterministic nonce (RFC 6979 / BIP 340 no-aux-rand).
    let secp = Secp256k1::signing_only();
    let message = Message::from_digest(message_digest);
    let (item, pubkey, expected_reason) = match script_type {
        0 | 1 => {
            let mut signature = secp.sign_ecdsa(&message, &test_secret());
            signature.normalize_s();
            let mut item = signature.serialize_der().to_vec();
            item.push(hash_type);
            let pubkey = PublicKey::from_secret_key(&secp, &test_secret())
                .serialize()
                .to_vec();
            (item, pubkey, InvalidReason::EcdsaMismatch)
        }
        _ => {
            let keypair = Keypair::from_secret_key(&secp, &test_secret());
            let mut item = secp
                .sign_schnorr_no_aux_rand(&message, &keypair)
                .serialize()
                .to_vec();
            item.push(hash_type);
            let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
            (
                item,
                xonly.serialize().to_vec(),
                InvalidReason::SchnorrMismatch,
            )
        }
    };

    let validity = verify_unified(&tx, 0, &item, &pubkey, context, &spent).expect("computable");
    assert_eq!(validity, SignatureValidity::Valid);

    // The message commits to the signed input's sequence whatever the
    // flag (directly under ACP, through the aggregate otherwise), so a
    // tampered sequence must invalidate the signature.
    let mut tampered = tx.clone();
    let sequence = tampered.input[0].sequence.to_consensus_u32();
    tampered.input[0].sequence = Sequence::from_consensus(sequence ^ 1);
    let validity =
        verify_unified(&tampered, 0, &item, &pubkey, context, &spent).expect("computable");
    assert_eq!(
        validity,
        SignatureValidity::Invalid {
            reason: expected_reason
        }
    );
}

/// A truncated signature item, or a malformed key, is not verifiable
/// rather than invalid -- no verdict is guessed.
#[test]
fn uninterpretable_material_is_not_verifiable() {
    let script0 = op_checksig_script(1);
    let (tx, spent) = build_unified_test_tx(&script0, &op_checksig_script(2));
    let context = UnifiedScriptContext::Bare {
        script_code: &script0,
    };
    let secp = Secp256k1::signing_only();

    let empty = verify_unified(&tx, 0, &[], &[0x02; 33], context, &spent).unwrap();
    assert_eq!(
        empty,
        SignatureValidity::NotVerifiable {
            why: anvil_core::NotVerifiableReason::SignatureEncoding
        }
    );
    let truncated = verify_unified(&tx, 0, &[0x30; 5], &[0x02; 33], context, &spent).unwrap();
    assert_eq!(
        truncated,
        SignatureValidity::NotVerifiable {
            why: anvil_core::NotVerifiableReason::SignatureEncoding
        }
    );
    // A well-formed signature with a malformed key (a 32-byte key is not
    // an ECDSA public key encoding): the key, not the signature, is what
    // cannot be interpreted.
    let mut valid_signature = secp.sign_ecdsa(
        &Message::from_digest(unified_sighash(&tx, 0, 0x21, context, &spent).unwrap()),
        &test_secret(),
    );
    valid_signature.normalize_s();
    let mut item = valid_signature.serialize_der().to_vec();
    item.push(0x21);
    let bad_key = verify_unified(&tx, 0, &item, &[0x02; 32], context, &spent).unwrap();
    assert_eq!(
        bad_key,
        SignatureValidity::NotVerifiable {
            why: anvil_core::NotVerifiableReason::PubkeyEncoding
        }
    );
}

/// Randomized layout determinism: recomputing a message for the same
/// transaction is stable, and a different hash-type byte with the same
/// output reading still changes the message.
#[rstest]
#[trace]
fn randomized_message_layout_is_deterministic(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let (tx, spent, family) = random_unified_spend(&mut rng);
    let context = family.context(&spent[0]);

    let first = unified_sighash(&tx, 0, 0x21, context, &spent).unwrap();
    let second = unified_sighash(&tx, 0, 0x21, context, &spent).unwrap();
    assert_eq!(first, second, "recomputation must be stable");
    // A different byte makes a different message: the byte is serialized
    // verbatim. The bare reading keeps 0x61 at the same ALL output
    // selection; the taproot reading has no spare byte, so 0x22 (a
    // different defined byte) stands in.
    let other_byte = match family {
        ScriptFamily::Bare => 0x61u8,
        ScriptFamily::TapScript => 0x22u8,
    };
    let other = unified_sighash(&tx, 0, other_byte, context, &spent).unwrap();
    assert_ne!(first, other);
}

/// Randomized ACP vs indexed paths (BKIP-0001 sections 7.2 and 7.3):
/// under ANYONECANPAY the input's position is deliberately not
/// committed, so moving the signed input to another position (its spent
/// output following) leaves the digest unchanged -- except under
/// SINGLE, which commits the output at the input's index. The indexed
/// types commit the position, so the same move changes every digest.
#[rstest]
#[trace]
fn randomized_acp_input_is_position_free(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let (tx, spent, family) = random_unified_spend(&mut rng);
    let contexts = [family.context(&spent[0]), family.context(&spent[1])];
    let last = tx.input.len() - 1;

    // Permute inputs: the last input moves to the front, its spent
    // output follows.
    let mut moved_tx = tx.clone();
    let mut moved_spent = spent.clone();
    moved_tx.input.rotate_right(1);
    moved_spent.rotate_right(1);

    for hash_type in [0xa1u8, 0xa2] {
        let before = unified_sighash(&tx, last, hash_type, contexts[last], &spent).unwrap();
        let after = unified_sighash(&moved_tx, 0, hash_type, contexts[last], &moved_spent).unwrap();
        assert_eq!(before, after, "ACP commits the input, not its position");
    }
    // ACP + SINGLE names the output at the input's index, so the
    // position matters again through the output index.
    let before = unified_sighash(&tx, last, 0xa3, contexts[last], &spent).unwrap();
    let after = unified_sighash(&moved_tx, 0, 0xa3, contexts[last], &moved_spent).unwrap();
    assert_ne!(before, after, "ACP + SINGLE commits the output index");

    for hash_type in [0x21u8, 0x22, 0x23] {
        let before = unified_sighash(&tx, last, hash_type, contexts[last], &spent).unwrap();
        let after = unified_sighash(&moved_tx, 0, hash_type, contexts[last], &moved_spent).unwrap();
        assert_ne!(before, after, "the indexed types commit the position");
    }
}

/// Randomized round trip: a random spend signed under a random valid
/// hash type verifies through the seam; the same signature against
/// another input's message does not.
#[rstest]
#[trace]
fn randomized_sign_verify_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let (tx, spent, family) = random_unified_spend(&mut rng);
    let index = random_range(&mut rng, 0..tx.input.len());
    let contexts = [family.context(&spent[0]), family.context(&spent[1])];
    let context = contexts[index];
    // Both readings accept the six defined unified bytes.
    let hash_type = [0x21u8, 0x22, 0x23, 0xa1, 0xa2, 0xa3][random_range(&mut rng, 0..6)];
    let secret = random_secret(&mut rng);
    let secp = Secp256k1::signing_only();
    let message =
        Message::from_digest(unified_sighash(&tx, index, hash_type, context, &spent).unwrap());
    let (item, pubkey, mismatch) = match context {
        UnifiedScriptContext::Bare { script_code: _ }
        | UnifiedScriptContext::WitnessV0 { script_code: _ } => {
            let mut signature = secp.sign_ecdsa(&message, &secret);
            signature.normalize_s();
            let mut item = signature.serialize_der().to_vec();
            item.push(hash_type);
            let pubkey = PublicKey::from_secret_key(&secp, &secret)
                .serialize()
                .to_vec();
            (item, pubkey, InvalidReason::EcdsaMismatch)
        }
        UnifiedScriptContext::Taproot { annex: _ }
        | UnifiedScriptContext::TapScript {
            annex: _,
            tapleaf_hash: _,
            codeseparator_pos: _,
        } => {
            let keypair = Keypair::from_secret_key(&secp, &secret);
            let mut item = secp
                .sign_schnorr_no_aux_rand(&message, &keypair)
                .serialize()
                .to_vec();
            item.push(hash_type);
            let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
            (
                item,
                xonly.serialize().to_vec(),
                InvalidReason::SchnorrMismatch,
            )
        }
    };

    let validity = verify_unified(&tx, index, &item, &pubkey, context, &spent).unwrap();
    assert_eq!(validity, SignatureValidity::Valid);

    // The same signature against ANOTHER input's message does not verify:
    // the per-input fields (index or prevout) differ.
    let other = (index + 1) % tx.input.len();
    let validity = verify_unified(&tx, other, &item, &pubkey, contexts[other], &spent).unwrap();
    assert_eq!(validity, SignatureValidity::Invalid { reason: mismatch });
}

/// A random two-input unified spend: version 2, random values, random
/// sequences, one output each, and one random script FAMILY for both
/// inputs -- the spent scripts are the bare contexts' script codes, so a
/// same-family second input exists for the cross-input assertion.
fn random_unified_spend(rng: &mut impl Rng) -> (Transaction, Vec<TxOut>, ScriptFamily) {
    let family = match random_range(rng, 0..2u8) {
        0 => ScriptFamily::Bare,
        _ => ScriptFamily::TapScript,
    };
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(random_range(rng, 0..=500_000u32)),
        input: Vec::new(),
        output: Vec::new(),
    };
    for _ in 0..2 {
        tx.input.push(TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(sha256d::Hash::from_byte_array(random_digest(rng))),
                vout: random_range(rng, 0..4u32),
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(random_range(rng, 0..=0xffff_fffeu32)),
            witness: Witness::new(),
        });
        tx.output.push(TxOut {
            value: Amount::from_sat(random_range(rng, 1..=100_000u64)),
            script_pubkey: random_script(rng),
        });
    }
    let spent = vec![
        TxOut {
            value: Amount::from_sat(random_range(rng, 1..=100_000u64)),
            script_pubkey: random_script(rng),
        },
        TxOut {
            value: Amount::from_sat(random_range(rng, 1..=100_000u64)),
            script_pubkey: random_script(rng),
        },
    ];
    (tx, spent, family)
}

/// The two script families the randomized tests alternate between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptFamily {
    Bare,
    TapScript,
}

impl ScriptFamily {
    /// The unified context for one input of this family: the spent
    /// script is the bare script code; the tapscript context carries the
    /// leaf hash of the spent script and the no-separator position.
    fn context(self, spent_output: &TxOut) -> UnifiedScriptContext<'_> {
        match self {
            ScriptFamily::Bare => UnifiedScriptContext::Bare {
                script_code: &spent_output.script_pubkey,
            },
            ScriptFamily::TapScript => UnifiedScriptContext::TapScript {
                annex: None,
                tapleaf_hash: TapLeafHash::from_script(
                    &spent_output.script_pubkey,
                    LeafVersion::TapScript,
                )
                .to_byte_array(),
                codeseparator_pos: 0xffff_ffff,
            },
        }
    }
}

/// A random plausible script: one to three OP_TRUE pushes.
fn random_script(rng: &mut impl Rng) -> ScriptBuf {
    let mut script = ScriptBuf::new();
    for _ in 0..random_range(rng, 1..=3usize) {
        script.push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1);
    }
    script
}
