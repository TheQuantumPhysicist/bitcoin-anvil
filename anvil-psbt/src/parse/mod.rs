//! Layered PSBT parsing: base64 or hex text, then the engine's strict wire
//! and semantic validation (BIP 174).
//!
//! - Every failure names its layer: base64, hex, magic, wire, or semantic.
//! - Nothing is softened: malformed, duplicate, and conflicting fields fail
//!   exactly where the engine's strict parse rejects them; this module only
//!   classifies the failure.
//! - Layer split: base64/hex failures never reach the wire; magic failures
//!   are checked before the engine so a wrong-magic blob is never confused
//!   with a wire problem; wire failures are structural encoding problems;
//!   semantic failures are well-formed wire data violating PSBT semantics.

use crate::base64::{self, Base64Error};
use bitcoin::hex::FromHex;
use bitcoin::psbt;
use thiserror::Error;

/// PSBT parse failures, classified by the layer that failed.
#[derive(Debug, Error)]
pub enum ParseError {
    /// The input is not valid base64 (after whitespace stripping).
    #[error("base64 layer: {0}")]
    Base64(
        #[source]
        #[from]
        Base64Error,
    ),
    /// The input is not valid hex.
    #[error("hex layer: {0}")]
    Hex(
        #[source]
        #[from]
        bitcoin::hex::HexToBytesError,
    ),
    /// The decoded bytes do not start with the PSBT magic `psbt\xff`.
    #[error("magic layer: bytes do not start with the PSBT magic")]
    Magic,
    /// The bytes are not a well-formed PSBT key-value encoding.
    #[error("wire layer: {0}")]
    Wire(#[source] psbt::Error),
    /// The wire encoding is well formed but violates PSBT semantics.
    #[error("semantic layer: {0}")]
    Semantic(#[source] psbt::Error),
    /// Well-formed PSBT data followed by extra bytes. The encoding ends
    /// at the last output map; anything after it is a different object,
    /// not part of the PSBT (the transaction decode seam requires exact
    /// consumption; this seam matches it).
    #[error("wire layer: trailing bytes after the PSBT starting at offset {offset}")]
    TrailingBytes {
        /// Byte offset where the trailing data begins.
        offset: usize,
    },
}

/// Parse a base64 PSBT, tolerating embedded whitespace and newlines.
pub fn parse_base64(text: &str) -> Result<psbt::Psbt, ParseError> {
    let bytes = base64::decode(text)?;
    parse_wire(&bytes)
}

/// Parse a hex PSBT (lower or upper case).
pub fn parse_hex(text: &str) -> Result<psbt::Psbt, ParseError> {
    let bytes = Vec::<u8>::from_hex(text)?;
    parse_wire(&bytes)
}

/// Parse the raw PSBT wire encoding.
pub fn parse_wire(bytes: &[u8]) -> Result<psbt::Psbt, ParseError> {
    check_magic(bytes)?;
    // The engine's slice `deserialize` stops after the last output map
    // without asserting full consumption; reading through a cursor keeps
    // the engine parser and exposes how much it consumed, so trailing
    // bytes are refused exactly like the transaction decode seam refuses
    // them.
    let mut reader = std::io::Cursor::new(bytes);
    let parsed = psbt::Psbt::deserialize_from_reader(&mut reader).map_err(classify_engine_error)?;
    let consumed =
        usize::try_from(reader.position()).expect("cursor position is bounded by the slice length");
    if consumed < bytes.len() {
        return Err(ParseError::TrailingBytes { offset: consumed });
    }
    Ok(parsed)
}

/// The magic is `psbt` followed by the 0xff separator.
const MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xff];

fn check_magic(bytes: &[u8]) -> Result<(), ParseError> {
    if bytes.len() >= MAGIC.len() && bytes[..MAGIC.len()] == MAGIC {
        return Ok(());
    }
    Err(ParseError::Magic)
}

/// Classify an engine parse error into the wire or semantic layer.
///
/// The engine's error enum is `#[non_exhaustive]`: the catch-all arm absorbs
/// future engine variants into the wire layer (a structural encoding
/// failure is the conservative default for a decode path), and the BIP 174
/// invalid vectors pin both directions.
fn classify_engine_error(error: psbt::Error) -> ParseError {
    use psbt::Error as E;
    match error {
        E::InvalidMagic => ParseError::Magic,
        E::UnsignedTxHasScriptSigs
        | E::UnsignedTxHasScriptWitnesses
        | E::MustHaveUnsignedTx
        | E::MissingUtxo
        | E::PsbtUtxoOutOfbounds
        | E::InvalidKey(_)
        | E::InvalidProprietaryKey
        | E::NonStandardSighashType(_)
        | E::InvalidPreimageHashPair {
            hash_type: _,
            preimage: _,
            hash: _,
        }
        | E::InvalidHash(_)
        | E::InvalidPublicKey(_)
        | E::InvalidSecp256k1PublicKey(_)
        | E::InvalidXOnlyPublicKey
        | E::InvalidEcdsaSignature(_)
        | E::InvalidTaprootSignature(_)
        | E::InvalidControlBlock
        | E::InvalidLeafVersion
        | E::Taproot(_)
        | E::TapTree(_)
        | E::XPubKey(_)
        | E::Version(_) => ParseError::Semantic(error),
        E::InvalidSeparator
        | E::DuplicateKey(_)
        | E::NoMorePairs
        | E::ConsensusEncoding(_)
        | E::PartialDataConsumption
        | E::Io(_) => ParseError::Wire(error),
        _ => ParseError::Wire(error),
    }
}

#[cfg(test)]
mod tests;
