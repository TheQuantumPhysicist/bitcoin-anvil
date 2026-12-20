//! Tests for taproot key-path signing: BIP 341 digest signed through the
//! explain path and verified back through anvil-core under SIGHASH_DEFAULT
//! and SIGHASH_ALL, tamper invalidation, typed cross-algorithm refusal, and
//! a randomized round trip. Keys are throwaways (spec section 2).

use super::sign_schnorr_input;
use crate::SignError;
use crate::fixtures::{BIP143_P2WPKH_UNSIGNED_HEX, bip143_native_prevout, taproot_spend_tx};
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_core::{SighashMode, SignatureValidity, verify};
use bitcoin::consensus::deserialize;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Transaction, TxOut};
use rstest::rstest;

/// A throwaway test key (never a real key; spec section 2).
fn test_secret() -> SecretKey {
    SecretKey::from_slice(&[0x01u8; 32]).expect("0x01 repeated 32 times is a valid key")
}

fn bip143_tx() -> Transaction {
    deserialize::<Transaction>(&Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).unwrap()).unwrap()
}

fn bip143_prevouts() -> Vec<Option<TxOut>> {
    vec![None, Some(bip143_native_prevout())]
}

/// SIGHASH_DEFAULT: the 64-byte BIP 340 signature verifies through
/// anvil-core's taproot path.
#[test]
fn default_mode_signs_and_verifies() {
    let (tx, prevouts) = taproot_spend_tx(&test_secret());
    let signed = sign_schnorr_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &test_secret(),
        None,
    )
    .unwrap();
    assert_eq!(signed.signature.len(), 64);
    assert_eq!(signed.encoded, signed.signature);
    assert_eq!(signed.pubkey_xonly.len(), 32);
    let validity = verify(
        &tx,
        0,
        SighashMode::Default.to_consensus_u32(),
        &signed.signature.as_hex().to_string(),
        &signed.pubkey_xonly,
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
    // The returned key is the prevout's tweaked output key (the signature's
    // verification key under BIP 341), not the internal key.
    let prevout_spk = prevouts[0].as_ref().unwrap().script_pubkey.clone();
    assert_eq!(signed.pubkey_xonly, prevout_spk.as_bytes()[2..34].to_vec());
}

/// SIGHASH_ALL: the 65-byte form (signature plus 0x01 suffix) verifies
/// through anvil-core's taproot path.
#[test]
fn all_mode_signs_the_65_byte_form_and_verifies() {
    let (tx, prevouts) = taproot_spend_tx(&test_secret());
    let signed =
        sign_schnorr_input(&tx, 0, SighashMode::All, &prevouts, &test_secret(), None).unwrap();
    assert_eq!(signed.signature.len(), 64);
    assert_eq!(
        signed.encoded,
        [signed.signature.as_slice(), &[0x01]].concat()
    );
    let validity = verify(
        &tx,
        0,
        SighashMode::All.to_consensus_u32(),
        &signed.encoded.as_hex().to_string(),
        &signed.pubkey_xonly,
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// A committed output change invalidates the signature.
#[test]
fn tampered_output_is_invalid() {
    let (tx, prevouts) = taproot_spend_tx(&test_secret());
    let signed = sign_schnorr_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &test_secret(),
        None,
    )
    .unwrap();
    let mut tampered = tx.clone();
    tampered.output[0].value = bitcoin::Amount::from_sat(5_001);
    let validity = verify(
        &tampered,
        0,
        SighashMode::Default.to_consensus_u32(),
        &signed.signature.as_hex().to_string(),
        &signed.pubkey_xonly,
        &prevouts,
    )
    .unwrap();
    assert!(matches!(validity, SignatureValidity::Invalid { .. }));
}

/// A segwit-v0 digest is refused by the BIP 340 signer, never forced.
#[test]
fn segwit_digest_is_not_schnorr_signed() {
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let error =
        sign_schnorr_input(&tx, 1, SighashMode::All, &prevouts, &test_secret(), None).unwrap_err();
    assert!(matches!(error, SignError::NotTaprootDigest { .. }));
}

/// Randomized round trip: a random key's deterministic key-path spend
/// verifies through anvil-core.
#[rstest]
#[trace]
fn randomized_sign_verify_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let (tx, prevouts) = taproot_spend_tx(&secret);
    let signed =
        sign_schnorr_input(&tx, 0, SighashMode::Default, &prevouts, &secret, None).unwrap();
    let validity = verify(
        &tx,
        0,
        SighashMode::Default.to_consensus_u32(),
        &signed.signature.as_hex().to_string(),
        &signed.pubkey_xonly,
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}
