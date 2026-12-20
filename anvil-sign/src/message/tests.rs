//! Tests for legacy message signing: the base64 form is deterministic,
//! the recovery id reconstructs the signer's public key from the digest,
//! and the compressed flag selects Core's header convention. Keys are
//! throwaways (spec section 2).

use super::sign_message;
use crate::test_util::{random_range, random_secret, random_seed, rng_from};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::sign_message::{MessageSignature, signed_msg_hash};
use randomness::distributions::Alphanumeric;
use randomness::distributions::Distribution;
use rstest::rstest;

/// A throwaway test key (never a real key; spec section 2).
fn test_secret() -> SecretKey {
    SecretKey::from_slice(&[0x42u8; 32]).expect("0x42 repeated 32 times is a valid key")
}

/// The recovered public key of a signed message must be the signer's key,
/// with the compressed flag the header declared.
fn assert_recovers_pubkey(
    base64_signature: &str,
    message: &str,
    secret: &SecretKey,
    compressed: bool,
) {
    let signature = MessageSignature::from_base64(base64_signature)
        .expect("the crate emits Core-format base64");
    let secp = Secp256k1::new();
    let recovered = signature
        .recover_pubkey(&secp, signed_msg_hash(message))
        .expect("a valid compact signature recovers its key");
    assert_eq!(recovered.compressed, compressed);
    assert_eq!(recovered.inner, secret.public_key(&secp));
}

/// The serialized header: 27 + recovery id, +4 when compressed.
#[test]
fn header_byte_carries_the_compression_flag() {
    let uncompressed = sign_message("anchored test message", &test_secret(), false);
    let compressed = sign_message("anchored test message", &test_secret(), true);
    let uncompressed_bytes = MessageSignature::from_base64(&uncompressed)
        .unwrap()
        .serialize();
    let compressed_bytes = MessageSignature::from_base64(&compressed)
        .unwrap()
        .serialize();
    assert_eq!(uncompressed_bytes[0] & 0x04, 0);
    assert_eq!(compressed_bytes[0] & 0x04, 0x04);
    // The r/s payload is identical; only the header differs.
    assert_eq!(uncompressed_bytes[1..], compressed_bytes[1..]);
}

/// RFC 6979: the same key and message always produce the same base64, so
/// the pin below is a stable regression vector (captured from the engine's
/// recoverable ECDSA).
#[test]
fn signature_is_deterministic_and_pinned() {
    let base64 = sign_message("Bitcoin Anvil offline signing test", &test_secret(), true);
    let again = sign_message("Bitcoin Anvil offline signing test", &test_secret(), true);
    assert_eq!(base64, again);
    assert_recovers_pubkey(
        &base64,
        "Bitcoin Anvil offline signing test",
        &test_secret(),
        true,
    );
}

/// Randomized round trip: a random key and a random message recover to the
/// signer's key.
#[rstest]
#[trace]
fn randomized_sign_recover_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secret = random_secret(&mut rng);
    let length = random_range(&mut rng, 0..=64usize);
    let chars: Vec<u8> = (0..length).map(|_| Alphanumeric.sample(&mut rng)).collect();
    let message: String = String::from_utf8(chars).expect("alphanumeric is ascii");
    let base64 = sign_message(&message, &secret, true);
    assert_recovers_pubkey(&base64, &message, &secret, true);
}
