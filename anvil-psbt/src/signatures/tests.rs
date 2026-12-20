//! Tests for verified partial-signature recording: insert, keep, refuse,
//! and warn behaviors over P2WPKH and P2SH-P2WPKH scenarios, with the
//! digest cross-checked through anvil-core's independent verify path.

use super::{PartialSignatureError, PartialSignatureWarning, set_partial_signature};
use crate::test_util::{random_partial_sig, random_seed, rng_from};
use crate::{parse_base64, to_base64, to_hex};
use anvil_core::{SighashMode, SignatureValidity, explain, verify};
use bitcoin::hashes::Hash;
use bitcoin::hashes::hash160::Hash as Hash160;
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, ScriptHash, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
    Witness, absolute::LockTime, blockdata::transaction::Version,
};
use rstest::rstest;

/// Throwaway test keys (never real keys; spec section 2).
fn test_secret(tag: u8) -> SecretKey {
    SecretKey::from_slice(&[tag; 32]).expect("repeated byte is a valid key")
}

/// The fixture: one unsigned input spending txid 0x22..22, one output.
fn unsigned_tx() -> Transaction {
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                    [0x22u8; 32],
                )),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

/// The P2WPKH witness program for a public key.
fn p2wpkh_program(pubkey: &bitcoin::secp256k1::PublicKey) -> ScriptBuf {
    let pubkey_hash = WPubkeyHash::from_raw_hash(Hash160::hash(&pubkey.serialize()));
    ScriptBuf::new_p2wpkh(&pubkey_hash)
}

/// A one-input P2WPKH PSBT over `secret`'s compressed key: witness UTXO
/// set, no signatures yet.
fn p2wpkh_psbt(secret: &SecretKey) -> bitcoin::psbt::Psbt {
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp);
    let mut psbt =
        bitcoin::psbt::Psbt::from_unsigned_tx(unsigned_tx()).expect("unsigned tx is valid");
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: p2wpkh_program(&pubkey),
    });
    psbt
}

/// A fresh ECDSA signature over the input's real digest (recomputed
/// through anvil-core's explain path, the same seam the recorder verifies
/// against), under `secret`'s compressed key.
fn fresh_sig_over_the_real_digest(
    psbt: &bitcoin::psbt::Psbt,
    secret: &SecretKey,
) -> (bitcoin::key::PublicKey, bitcoin::ecdsa::Signature) {
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp);
    let explanation = explain(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &[Some(
            psbt.inputs[0]
                .witness_utxo
                .clone()
                .expect("scenario sets it"),
        )],
    )
    .expect("digest computes");
    let digest: [u8; 32] = Vec::from_hex(&explanation.digest_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    (
        bitcoin::key::PublicKey::new(pubkey),
        bitcoin::ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest(digest), secret),
        ),
    )
}

/// A fresh verifying signature is inserted under its key; the recorded
/// PSBT still verifies through anvil-core and the input PSBT is untouched.
#[test]
fn fresh_verifying_signature_is_inserted() {
    let secret = test_secret(0x01);
    let psbt = p2wpkh_psbt(&secret);
    let before = hex_fingerprint(&psbt);
    let (pubkey, signature) = fresh_sig_over_the_real_digest(&psbt, &secret);

    let outcome = set_partial_signature(&psbt, 0, pubkey, signature).unwrap();
    assert!(outcome.signature_added);
    assert!(outcome.warnings.is_empty());
    assert_eq!(outcome.psbt.inputs[0].partial_sigs.len(), 1);
    assert_eq!(
        outcome.psbt.inputs[0].partial_sigs.get(&pubkey),
        Some(&signature)
    );
    // Purity: the input PSBT keeps its empty map.
    assert_eq!(before, hex_fingerprint(&psbt));

    // The inserted signature verifies through anvil-core's verify path.
    let utxo = outcome.psbt.inputs[0].witness_utxo.clone().unwrap();
    let recorded = outcome.psbt.inputs[0].partial_sigs.iter().next().unwrap();
    let validity = verify(
        &outcome.psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &recorded.1.to_vec().as_hex().to_string(),
        &recorded.0.to_bytes(),
        &[Some(utxo)],
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// A fresh signature that does not verify is refused and nothing is
/// recorded.
#[test]
fn fresh_non_verifying_signature_is_refused() {
    let secret = test_secret(0x01);
    let psbt = p2wpkh_psbt(&secret);
    // A validly encoded signature over an arbitrary digest: it does not
    // commit to this input's digest.
    let (pubkey, signature) = random_partial_sig(&mut rng_from(7));

    let error = set_partial_signature(&psbt, 0, pubkey, signature)
        .expect_err("a foreign digest's signature must not record");
    match error {
        PartialSignatureError::FreshSignatureNotVerifying { index, verdict } => {
            assert_eq!(index, 0);
            assert_eq!(
                verdict,
                SignatureValidity::Invalid {
                    reason: anvil_core::InvalidReason::EcdsaMismatch,
                }
            );
        }
        other => panic!("wrong error: {other:?}"),
    }
    assert_eq!(psbt.inputs[0].partial_sigs.len(), 0, "nothing recorded");
}

/// Re-recording the same signature keeps the entry byte-identical, with
/// no warning (a deterministic signer reproduces its own work).
#[test]
fn kept_verifying_entry_is_kept_byte_identical() {
    let secret = test_secret(0x01);
    let psbt = p2wpkh_psbt(&secret);
    let (pubkey, signature) = fresh_sig_over_the_real_digest(&psbt, &secret);
    let first = set_partial_signature(&psbt, 0, pubkey, signature).unwrap();
    let second = set_partial_signature(&first.psbt, 0, pubkey, signature).unwrap();
    assert!(!second.signature_added);
    assert!(second.warnings.is_empty());
    assert_eq!(
        hex_fingerprint(&first.psbt),
        hex_fingerprint(&second.psbt),
        "the kept entry is byte-identical"
    );
}

/// A kept entry that does not verify against the recomputed digest stays
/// unchanged and raises the loud typed warning.
#[test]
fn kept_non_verifying_entry_warns_and_is_kept() {
    let secret = test_secret(0x01);
    let psbt = p2wpkh_psbt(&secret);
    let (pubkey, fresh) = fresh_sig_over_the_real_digest(&psbt, &secret);
    // A stale entry under the same key: validly encoded, wrong digest.
    let (_, stale) = random_partial_sig(&mut rng_from(11));
    let mut seeded = psbt.clone();
    seeded.inputs[0].partial_sigs.insert(pubkey, stale);

    let outcome = set_partial_signature(&seeded, 0, pubkey, fresh).unwrap();
    assert!(!outcome.signature_added);
    assert_eq!(
        outcome.warnings,
        vec![PartialSignatureWarning::KeptSignatureNotVerifying]
    );
    // The stale entry is kept byte-identical, never overwritten.
    assert_eq!(
        outcome.psbt.inputs[0].partial_sigs.get(&pubkey),
        Some(&stale)
    );
}

/// A P2SH-P2WPKH input's digest is recomputed through the redeem push (the
/// digest-visible form), so a fresh signature records and verifies.
#[test]
fn p2sh_p2wpkh_fresh_signature_records_through_the_redeem_push() {
    let secret = test_secret(0x02);
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp);
    let redeem = p2wpkh_program(&pubkey);
    let mut psbt =
        bitcoin::psbt::Psbt::from_unsigned_tx(unsigned_tx()).expect("unsigned tx is valid");
    let wrapped = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_raw_hash(Hash160::hash(
            redeem.as_bytes(),
        ))),
    };
    psbt.inputs[0].witness_utxo = Some(wrapped.clone());
    psbt.inputs[0].redeem_script = Some(redeem.clone());
    // The digest the signer signed: anvil-core's explain over the visible
    // form (redeem pushed into the scriptSig), independently built here.
    let mut visible = psbt.unsigned_tx.clone();
    let mut push = bitcoin::blockdata::script::PushBytesBuf::new();
    push.extend_from_slice(redeem.as_bytes())
        .expect("fits a push");
    visible.input[0].script_sig = ScriptBuf::builder().push_slice(&push).into_script();
    let explanation = explain(
        &visible,
        0,
        SighashMode::All.to_consensus_u32(),
        &[Some(wrapped)],
    )
    .expect("digest computes");
    let digest: [u8; 32] = Vec::from_hex(&explanation.digest_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    let signature = bitcoin::ecdsa::Signature::sighash_all(
        secp.sign_ecdsa(&Message::from_digest(digest), &secret),
    );

    let outcome = set_partial_signature(&psbt, 0, bitcoin::key::PublicKey::new(pubkey), signature)
        .expect("the redeem push makes the digest visible");
    assert!(outcome.signature_added);
    assert!(outcome.warnings.is_empty());
}

/// A P2SH input without a redeem script has an unknowable digest: a typed
/// error, nothing recorded.
#[test]
fn p2sh_without_redeem_script_is_a_typed_error() {
    let mut psbt =
        bitcoin::psbt::Psbt::from_unsigned_tx(unsigned_tx()).expect("unsigned tx is valid");
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_raw_hash(Hash160::hash(&[0x51u8]))),
    });
    let (pubkey, signature) = random_partial_sig(&mut rng_from(13));
    let error = set_partial_signature(&psbt, 0, pubkey, signature).unwrap_err();
    assert!(matches!(
        error,
        PartialSignatureError::RedeemScriptMissing { index: 0 }
    ));
}

/// An input with no UTXO has no digest to verify against: a typed error.
#[test]
fn missing_utxo_is_a_typed_error() {
    let psbt = bitcoin::psbt::Psbt::from_unsigned_tx(unsigned_tx()).expect("unsigned tx is valid");
    let (pubkey, signature) = random_partial_sig(&mut rng_from(17));
    let error = set_partial_signature(&psbt, 0, pubkey, signature).unwrap_err();
    assert!(matches!(
        error,
        PartialSignatureError::MissingUtxo { index: 0 }
    ));
}

/// Bounds and shape guards: out-of-range index and misaligned maps are
/// typed errors.
#[test]
fn bounds_and_shape_guards_are_typed_errors() {
    let secret = test_secret(0x01);
    let mut psbt = p2wpkh_psbt(&secret);
    let (pubkey, signature) = random_partial_sig(&mut rng_from(19));
    let error = set_partial_signature(&psbt, 7, pubkey, signature).unwrap_err();
    assert!(matches!(
        error,
        PartialSignatureError::InputIndex {
            index: 7,
            input_count: 1
        }
    ));
    psbt.inputs.pop();
    let error = set_partial_signature(&psbt, 0, pubkey, signature).unwrap_err();
    assert!(matches!(error, PartialSignatureError::MisalignedMaps));
}

/// Randomized: signatures over arbitrary digests are always refused on a
/// fresh input and never mutate the map.
#[rstest]
#[trace]
fn randomized_foreign_digest_signatures_never_record(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let psbt = p2wpkh_psbt(&test_secret(0x03));
    for _ in 0..8 {
        let (pubkey, signature) = random_partial_sig(&mut rng);
        let error = set_partial_signature(&psbt, 0, pubkey, signature).unwrap_err();
        assert!(matches!(
            error,
            PartialSignatureError::FreshSignatureNotVerifying { index: 0, .. }
        ));
        assert_eq!(psbt.inputs[0].partial_sigs.len(), 0);
    }
}

/// The end-to-end shape: a recorded signature rides the real workbench
/// surface (record -> serialize -> parse back byte-identical).
#[test]
fn recorded_psbt_round_trips_through_the_crate_parse() {
    let secret = test_secret(0x04);
    let psbt = p2wpkh_psbt(&secret);
    let (pubkey, signature) = fresh_sig_over_the_real_digest(&psbt, &secret);
    let outcome = set_partial_signature(&psbt, 0, pubkey, signature).unwrap();
    let base64 = to_base64(&outcome.psbt);
    let reparsed = parse_base64(&base64).expect("records round trip");
    assert_eq!(hex_fingerprint(&reparsed), hex_fingerprint(&outcome.psbt));
}

/// The parseable-bytes fingerprint used for purity and identity checks.
fn hex_fingerprint(psbt: &bitcoin::psbt::Psbt) -> String {
    to_hex(psbt)
}
