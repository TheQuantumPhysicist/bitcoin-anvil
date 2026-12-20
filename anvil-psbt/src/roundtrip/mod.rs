//! Serialize PSBTs back to text encodings (spec section 10: export).
//!
//! - Base64 is the BIP 174 interchange encoding; hex is the byte-level
//!   view used across this workspace.
//! - Both are exact re-encodings of the engine's wire serialization; the
//!   round-trip property (decode(encode(x)) is byte-identical) is pinned
//!   in tests.

use crate::base64;
use bitcoin::psbt;

/// Serialize a PSBT to base64 (standard alphabet, padded, no whitespace).
pub fn to_base64(psbt: &psbt::Psbt) -> String {
    base64::encode(&psbt.serialize())
}

/// Serialize a PSBT to lowercase hex.
pub fn to_hex(psbt: &psbt::Psbt) -> String {
    psbt.serialize_hex()
}

#[cfg(test)]
mod workflow;

#[cfg(test)]
mod tests;
