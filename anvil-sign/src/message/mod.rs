//! Legacy Bitcoin signed-message format (the "Bitcoin Signed Message:"
//! protocol Core's `signmessage` implements).
//!
//! - The digest is the engine's `sign_message::signed_msg_hash`: double
//!   SHA-256 over the magic prefix, the message's varint length, and the
//!   message bytes. It is reused, not recomputed.
//! - The signature is recoverable ECDSA (RFC 6979 deterministic nonce) in
//!   the 65-byte compact form: a header byte carrying the recovery id (plus
//!   4 when the key is compressed) over the 64-byte r/s pair, base64
//!   encoded, exactly as Core emits it.
//! - BIP 322 is a different protocol and is NOT implemented here; see the
//!   crate docs for the evaluation note.
//! - Verifying a message signature recovers the signer's public key from
//!   the digest (engine `recover_ecdsa`); callers compare it against the
//!   expected key or address.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sign_message::MessageSignature;

/// Signs a message in the legacy Bitcoin signed-message format.
///
/// Returns the base64 string Core's `signmessage` prints. `compressed`
/// selects the header convention matching the key's public-key form.
pub fn sign_message(message: &str, secret: &SecretKey, compressed: bool) -> String {
    let digest = bitcoin::sign_message::signed_msg_hash(message);
    let secp = Secp256k1::signing_only();
    let signature =
        secp.sign_ecdsa_recoverable(&Message::from_digest(digest.to_byte_array()), secret);
    MessageSignature::new(signature, compressed).to_base64()
}

#[cfg(test)]
mod tests;
