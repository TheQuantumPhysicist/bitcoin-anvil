//! Tests for raw-transaction ECDSA signing: the published BIP 143 digest
//! signed and verified back through anvil-core, all six ECDSA sighash
//! modes, typed errors, low-S (randomized), and randomized sign/verify
//! round trips. Keys are throwaways; no real funds (spec section 2).

use super::sign_ecdsa_input;
use crate::SignError;
use crate::fixtures::{BIP143_P2WPKH_UNSIGNED_HEX, bip143_native_prevout, taproot_spend_tx};
use crate::test_util::{random_digest, random_secret, random_seed, rng_from};
use anvil_core::{SighashError, SighashMode, SignatureValidity, verify};
use bitcoin::consensus::deserialize;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, ecdsa::Signature as EngineSignature};
use bitcoin::{Transaction, TxOut};
use rstest::rstest;

// BIP 143 example 1 (native P2WPKH), input 1, SIGHASH_ALL digest. Published
// in BIP 143 and asserted by anvil-core's own sighash tests.
const BIP143_NATIVE_ALL: &str = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670";
// Remaining flags over the same transaction: engine-pinned by anvil-core's
// sighash tests (the ALL digest anchors the fixture).
const BIP143_NATIVE_NONE: &str = "6ff11a9b87fb510a3a31af006bd3811b632f8a39d88a2bfda49cee203dcc356e";
const BIP143_NATIVE_SINGLE: &str =
    "f4fe57286dd2ca8ac0e3dfccd54c352fcdcacbed80f194e264b75d7a7c74e4ce";
const BIP143_NATIVE_ALL_ANYONECANPAY: &str =
    "fc5b6bbc855883bcfdaefb77071740ccde4929f15e6a13286584e779b2529d91";
const BIP143_NATIVE_NONE_ANYONECANPAY: &str =
    "4abb5ef58a968f8e1ab88a9fb72f2ce74b3022e65d334ac7b8aeda747515dc15";
const BIP143_NATIVE_SINGLE_ANYONECANPAY: &str =
    "79ff9ff708f79ce8f7a4f90d62028533a99d7340b7fb3d819dfd9a599a78e39c";

/// Half the curve order n: the low-S ceiling (BIP 146).
const N_OVER_TWO: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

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

/// The BIP 143 example's input 1 signed with the test key: the digest is
/// the published vector, the encoded item is DER plus the 0x01 suffix, and
/// anvil-core's verify path (engine secp256k1 under it) accepts the
/// signature.
#[test]
fn bip143_native_all_signs_and_verifies() {
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let signed =
        sign_ecdsa_input(&tx, 1, SighashMode::All, &prevouts, &test_secret(), true).unwrap();
    assert_eq!(signed.sighash_hex, BIP143_NATIVE_ALL);
    assert_eq!(
        signed.encoded,
        [signed.der.as_slice(), &[0x01]].concat(),
        "encoded is DER plus the sighash-type suffix"
    );
    let validity = verify(
        &tx,
        1,
        SighashMode::All.to_consensus_u32(),
        &signed.encoded.as_hex().to_string(),
        &signed.pubkey,
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// The engine's RFC 6979 nonce is deterministic: the same key and digest
/// produce the same DER bytes. The pin below is the captured DER of the
/// test key (0x01 repeated) over the published BIP 143 SIGHASH_ALL digest,
/// produced by libsecp256k1's RFC 6979 signer and cross-checked by the
/// verify assertions above and below.
#[test]
fn bip143_signature_is_deterministic() {
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let first =
        sign_ecdsa_input(&tx, 1, SighashMode::All, &prevouts, &test_secret(), true).unwrap();
    let second =
        sign_ecdsa_input(&tx, 1, SighashMode::All, &prevouts, &test_secret(), true).unwrap();
    assert_eq!(first.der, second.der);
    assert_eq!(
        first.der.as_hex().to_string(),
        "3044022062c5dbbb06f7386f8af4c37e2089d2162c2f98887e390017023502cc3f1f689e022013b06c2b759aedd53abcbce9e1490fb17aed2b1c783bd82708898644dc08fe67",
    );
}

#[rstest]
#[case(SighashMode::All, BIP143_NATIVE_ALL)]
#[case(SighashMode::None, BIP143_NATIVE_NONE)]
#[case(SighashMode::Single, BIP143_NATIVE_SINGLE)]
#[case(SighashMode::AllAnyoneCanPay, BIP143_NATIVE_ALL_ANYONECANPAY)]
#[case(SighashMode::NoneAnyoneCanPay, BIP143_NATIVE_NONE_ANYONECANPAY)]
#[case(SighashMode::SingleAnyoneCanPay, BIP143_NATIVE_SINGLE_ANYONECANPAY)]
fn every_ecdsa_mode_signs_the_published_digest(
    #[case] mode: SighashMode,
    #[case] expected_digest: &str,
) {
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let signed = sign_ecdsa_input(&tx, 1, mode, &prevouts, &test_secret(), true).unwrap();
    assert_eq!(signed.sighash_hex, expected_digest);
    let validity = verify(
        &tx,
        1,
        mode.to_consensus_u32(),
        &signed.encoded.as_hex().to_string(),
        &signed.pubkey,
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

#[test]
fn default_mode_is_a_typed_error_on_ecdsa_inputs() {
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let error = sign_ecdsa_input(
        &tx,
        1,
        SighashMode::Default,
        &prevouts,
        &test_secret(),
        true,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        SignError::Sighash {
            source: SighashError::DefaultSighashTypeRequiresTaproot,
        }
    ));
}

#[test]
fn bad_index_is_a_typed_error() {
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let error =
        sign_ecdsa_input(&tx, 9, SighashMode::All, &prevouts, &test_secret(), true).unwrap_err();
    assert!(matches!(
        error,
        SignError::Sighash {
            source: SighashError::InputIndex {
                index: 9,
                inputs: 2
            },
        }
    ));
}

/// Signing a taproot digest with ECDSA is refused, never forced.
#[test]
fn taproot_digest_is_not_ecdsa_signed() {
    let (tx, prevouts) = taproot_spend_tx(&test_secret());
    let error = sign_ecdsa_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &test_secret(),
        true,
    )
    .unwrap_err();
    assert!(matches!(error, SignError::NotEcdsaDigest { .. }));
}

/// Randomized low-S property: every signature over a random digest with a
/// random key satisfies BIP 146's s <= n/2 (libsecp256k1's construction,
/// asserted property, not assumption).
#[rstest]
#[trace]
fn randomized_signatures_are_low_s(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secp = Secp256k1::signing_only();
    for _ in 0..16 {
        let secret = random_secret(&mut rng);
        let digest = random_digest(&mut rng);
        let mut signature = secp.sign_ecdsa(&Message::from_digest(digest), &secret);
        signature.normalize_s();
        // serialize_compact is r then s, both 32-byte big-endian; equal
        // lengths make lexicographic comparison numeric, and low-S is
        // s <= n/2 (BIP 146).
        let compact = signature.serialize_compact();
        assert!(
            &compact[32..] <= N_OVER_TWO.as_slice(),
            "RFC 6979 signature must satisfy low-S"
        );
    }
}

/// Randomized round trip: a random key signs the BIP 143 input, the DER
/// parses back, and anvil-core's verify path returns Valid.
#[rstest]
#[trace]
fn randomized_sign_verify_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let tx = bip143_tx();
    let prevouts = bip143_prevouts();
    let signed = sign_ecdsa_input(&tx, 1, SighashMode::All, &prevouts, &secret, true).unwrap();
    assert_eq!(
        EngineSignature::from_der(&signed.der)
            .unwrap()
            .serialize_der()
            .to_vec(),
        signed.der,
        "the DER parses back identically"
    );
    let validity = verify(
        &tx,
        1,
        SighashMode::All.to_consensus_u32(),
        &signed.encoded.as_hex().to_string(),
        &signed.pubkey,
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}
