//! Tests for PSBT input signing: P2WPKH, P2SH-P2WPKH, and P2PKH round
//! trips whose digests cross-check against anvil-core's explain path, the
//! typed refusal edges, and a randomized round trip. Keys are throwaways
//! (spec section 2).

use super::sign_psbt_input;
use crate::SignError;
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_core::{SighashMode, SignatureValidity, explain, verify};
use bitcoin::bip32::DerivationPath;
use bitcoin::hashes::Hash;
use bitcoin::hashes::hash160::Hash as Hash160;
use bitcoin::hex::DisplayHex;
use bitcoin::psbt::{Psbt, PsbtSighashType};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
    absolute::LockTime, blockdata::transaction::Version,
};
use rstest::rstest;
use std::str::FromStr;

// BIP 32 official test vector 1, master key; the fixed test key is its
// m/0'/1/2' child (a published intermediate chain of the same vector).
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

/// The fixed test key: BIP 32 vector 1 at m/0'/1/2'.
fn vector1_leaf_secret() -> SecretKey {
    crate::derive_xprv(V1_XPRV, &DerivationPath::from_str("m/0'/1/2'").unwrap())
        .unwrap()
        .private_key
}

/// A one-input unsigned transaction spending txid 0x22..22, one P2WPKH
/// output, empty scriptSig and witness (the to-be-signed form).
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
            script_pubkey: ScriptBuf::from_hex("0014ffffffffffffffffffffffffffffffffffffffff")
                .expect("fixed valid P2WPKH program"),
        }],
    }
}

/// The P2WPKH witness program for a compressed public key.
fn p2wpkh_program(pubkey: &bitcoin::secp256k1::PublicKey) -> ScriptBuf {
    let pubkey_hash = WPubkeyHash::from_raw_hash(Hash160::hash(&pubkey.serialize()));
    ScriptBuf::new_p2wpkh(&pubkey_hash)
}

const PREVOUT_VALUE: Amount = Amount::from_sat(10_000);

/// A P2WPKH PSBT over `secret`'s compressed key: witness UTXO set, redeem
/// script unset. Returns the PSBT and the prevout slice for verification.
fn p2wpkh_psbt(secret: &SecretKey) -> (Psbt, Vec<Option<TxOut>>) {
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp);
    let prevout = TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: p2wpkh_program(&pubkey),
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    psbt.inputs[0].witness_utxo = Some(prevout.clone());
    (psbt, vec![Some(prevout)])
}

/// P2WPKH: the partial signature's digest equals anvil-core's explain
/// digest of the unsigned transaction, and anvil-core's verify path accepts
/// the signature against the recomputed digest.
#[test]
fn p2wpkh_partial_signature_cross_checks_and_verifies() {
    let secret = vector1_leaf_secret();
    let (psbt, prevouts) = p2wpkh_psbt(&secret);
    let signed = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap();

    // Cross-path digest check: the direct engine SighashCache call inside
    // sign_psbt_input against anvil-core's explain path over the same
    // unsigned transaction.
    let explanation = explain(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &prevouts,
    )
    .unwrap();
    assert_eq!(signed.sighash_hex, explanation.digest_hex);

    let validity = verify(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.signature.to_vec().as_hex().to_string(),
        &signed.pubkey.inner.serialize(),
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
    assert!(signed.pubkey.compressed);
}

/// P2SH-P2WPKH: the redeem program drives the digest (identical to the
/// native P2WPKH digest), and the signature verifies through anvil-core
/// against the final-form transaction (redeem push in the scriptSig,
/// signature and key in the witness).
#[test]
fn p2sh_p2wpkh_partial_signature_verifies_on_the_final_form() {
    let secret = vector1_leaf_secret();
    let (mut psbt, prevouts) = p2wpkh_psbt(&secret);
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp);
    let redeem = p2wpkh_program(&pubkey);
    psbt.inputs[0].redeem_script = Some(redeem.clone());
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_raw_hash(Hash160::hash(
            redeem.as_bytes(),
        ))),
    });
    let signed = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap();

    // The final form anvil-core's classifier can see: the redeem script is
    // pushed in the scriptSig, the witness carries signature and key.
    let mut final_tx = psbt.unsigned_tx.clone();
    let mut redeem_push = bitcoin::blockdata::script::PushBytesBuf::new();
    redeem_push
        .extend_from_slice(redeem.as_bytes())
        .expect("22-byte witness program fits a push");
    final_tx.input[0].script_sig = ScriptBuf::builder().push_slice(&redeem_push).into_script();
    final_tx.input[0].witness =
        Witness::from_slice(&[signed.signature.to_vec(), pubkey.serialize().to_vec()]);
    let explanation =
        explain(&final_tx, 0, SighashMode::All.to_consensus_u32(), &prevouts).unwrap();
    assert_eq!(signed.sighash_hex, explanation.digest_hex);
    let validity = verify(
        &final_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.signature.to_vec().as_hex().to_string(),
        &signed.pubkey.inner.serialize(),
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// Regression: an uncompressed-key P2PKH UTXO signed through the
/// uncompressed WIF path must key the partial signature with the 65-byte
/// form. A compressed map key survives every digest check (the signature
/// is valid under either form of the same curve point) and fails only at
/// broadcast, where the finalized scriptSig's key must hash to the
/// prevout's pubkey hash or OP_EQUALVERIFY rejects it.
#[test]
fn uncompressed_key_p2pkh_partial_signature_carries_the_uncompressed_form() {
    let secret = vector1_leaf_secret();
    // The prevout pays the UNCOMPRESSED key's P2PKH (the shape a WIF with
    // the compression flag unset controls).
    let uncompressed = anvil_keys::pubkey::from_secret(&secret, false);
    let pubkey_hash = anvil_keys::pubkey::hash160(&uncompressed);
    let prevout = TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: ScriptBuf::new_p2pkh(&pubkey_hash),
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    let mut funding = unsigned_tx();
    funding.output = vec![prevout.clone()];
    psbt.inputs[0].non_witness_utxo = Some(funding);

    let signed = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, false).unwrap();
    assert!(!signed.pubkey.compressed, "map key follows the WIF flag");
    assert_eq!(signed.pubkey.to_bytes().len(), 65);
    // The OP_EQUALVERIFY property: the map key's hash160 is the prevout
    // script's hash, so the finalized scriptSig satisfies the prevout.
    assert_eq!(anvil_keys::pubkey::hash160(&signed.pubkey), pubkey_hash);

    // The final form (the finalizer's P2PKH construction: signature push,
    // key push) verifies through anvil-core's verify seam.
    let mut final_tx = psbt.unsigned_tx.clone();
    let mut sig_push = bitcoin::blockdata::script::PushBytesBuf::new();
    sig_push
        .extend_from_slice(&signed.signature.to_vec())
        .expect("a DER signature fits a push");
    let mut key_push = bitcoin::blockdata::script::PushBytesBuf::new();
    key_push
        .extend_from_slice(&signed.pubkey.to_bytes())
        .expect("a public key fits a push");
    final_tx.input[0].script_sig = ScriptBuf::builder()
        .push_slice(&sig_push)
        .push_slice(&key_push)
        .into_script();
    let validity = verify(
        &final_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.signature.to_vec().as_hex().to_string(),
        &signed.pubkey.to_bytes(),
        &[Some(prevout)],
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// Randomized: a P2PKH partial signature's map key form follows the flag,
/// hashes to the prevout's pubkey hash, and verifies through anvil-core.
#[rstest]
#[case(true)]
#[case(false)]
#[trace]
fn randomized_p2pkh_map_key_form_follows_the_flag(random_seed: u64, #[case] compressed: bool) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let key = anvil_keys::pubkey::from_secret(&secret, compressed);
    let pubkey_hash = anvil_keys::pubkey::hash160(&key);
    let prevout = TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: ScriptBuf::new_p2pkh(&pubkey_hash),
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    let mut funding = unsigned_tx();
    funding.output = vec![prevout.clone()];
    psbt.inputs[0].non_witness_utxo = Some(funding);

    let signed = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, compressed).unwrap();
    assert_eq!(signed.pubkey.compressed, compressed);
    assert_eq!(anvil_keys::pubkey::hash160(&signed.pubkey), pubkey_hash);
    let validity = verify(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.signature.to_vec().as_hex().to_string(),
        &signed.pubkey.to_bytes(),
        &[Some(prevout)],
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// P2PKH via the non-witness UTXO source: legacy digest, verified through
/// anvil-core.
#[test]
fn p2pkh_partial_signature_from_non_witness_utxo_verifies() {
    let secret = vector1_leaf_secret();
    let secp = Secp256k1::signing_only();
    let pubkey = secret.public_key(&secp);
    let pubkey_hash = bitcoin::PubkeyHash::from_raw_hash(Hash160::hash(&pubkey.serialize()));
    let prevout = TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: ScriptBuf::new_p2pkh(&pubkey_hash),
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    let mut funding = unsigned_tx();
    funding.output = vec![prevout.clone()];
    psbt.inputs[0].non_witness_utxo = Some(funding);

    let signed = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap();
    let explanation = explain(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &[Some(prevout)],
    )
    .unwrap();
    assert_eq!(signed.sighash_hex, explanation.digest_hex);
    let validity = verify(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.signature.to_vec().as_hex().to_string(),
        &signed.pubkey.inner.serialize(),
        &[Some(TxOut {
            value: PREVOUT_VALUE,
            script_pubkey: ScriptBuf::new_p2pkh(&pubkey_hash),
        })],
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

#[test]
fn index_beyond_the_psbt_is_a_typed_error() {
    let secret = vector1_leaf_secret();
    let (psbt, _) = p2wpkh_psbt(&secret);
    let error = sign_psbt_input(&psbt, 7, SighashMode::All, &secret, true).unwrap_err();
    assert!(matches!(
        error,
        SignError::InputIndex {
            index: 7,
            inputs: 1
        }
    ));
}

#[test]
fn missing_utxo_is_a_typed_error() {
    let secret = vector1_leaf_secret();
    let psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    let error = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap_err();
    assert!(matches!(error, SignError::PsbtMissingUtxo { input: 0 }));
}

#[test]
fn p2sh_without_redeem_script_is_a_typed_error() {
    let secret = vector1_leaf_secret();
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: ScriptBuf::new_p2sh(&bitcoin::ScriptHash::from_raw_hash(Hash160::hash(&[
            0x51u8,
        ]))),
    });
    let error = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap_err();
    assert!(matches!(
        error,
        SignError::PsbtRedeemScriptMissing { input: 0 }
    ));
}

#[test]
fn unsupported_script_classes_are_typed_errors() {
    let secret = vector1_leaf_secret();
    // P2WSH prevout (34-byte witness program): witness-script signing is
    // outside this pass.
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx()).unwrap();
    let mut program_push = bitcoin::blockdata::script::PushBytesBuf::new();
    program_push
        .extend_from_slice(&[0xabu8; 32])
        .expect("32 bytes fit a push");
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: PREVOUT_VALUE,
        script_pubkey: ScriptBuf::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHBYTES_0)
            .push_slice(&program_push)
            .into_script(),
    });
    let error = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap_err();
    assert!(matches!(
        error,
        SignError::PsbtUnsupportedScriptClass { input: 0, .. }
    ));
}

#[test]
fn stored_sighash_type_mismatch_is_a_typed_error() {
    let secret = vector1_leaf_secret();
    let (mut psbt, _) = p2wpkh_psbt(&secret);
    psbt.inputs[0].sighash_type = Some(PsbtSighashType::from_u32(0x02));
    let error = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap_err();
    assert!(matches!(
        error,
        SignError::PsbtSighashTypeMismatch {
            input: 0,
            stored: 0x02,
            requested: 0x01
        }
    ));
}

/// Randomized round trip: a random key's P2WPKH PSBT signature verifies
/// through anvil-core's sighash path.
#[rstest]
#[trace]
fn randomized_p2wpkh_sign_verify_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let (psbt, prevouts) = p2wpkh_psbt(&secret);
    let signed = sign_psbt_input(&psbt, 0, SighashMode::All, &secret, true).unwrap();
    let validity = verify(
        &psbt.unsigned_tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.signature.to_vec().as_hex().to_string(),
        &signed.pubkey.inner.serialize(),
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}
