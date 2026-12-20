//! Layered validity status per spec section 7.
//!
//! - Layers are distinct types: parse, structural, per-input signature
//!   material. Each layer is reported as checked or explicitly `NotReached`;
//!   nothing is silently assumed.
//! - Consensus validity, mempool acceptance, and standard relay policy are
//!   NOT evaluated in Phase 1; no type here claims them.
//! - Decoding is not validation: `validity` never presents a successful
//!   decode as a validation. Signature status describes where signature
//!   material IS, never whether it verifies (Phase 1 does not execute
//!   scripts).

use crate::decode::{DecodeError, parse_tx};
use crate::structure::{StructureError, structure};
use anvil_script::disassemble;
use bitcoin::Transaction;
use bitcoin::hex::FromHex;
use serde::Serialize;
use strum::EnumIter;
use thiserror::Error;

/// Layered evaluation, per layer: checked, failed with a reason, or not
/// reached because an earlier layer failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidityReport {
    /// Layer 1: did the bytes parse as a transaction?
    pub parse: ParseStatus,
    /// Layer 2: is the parsed transaction structurally sound?
    pub structure: StructuralStatus,
    /// Layer 3: per-input signature-material status.
    pub signatures: SignatureLayer,
}

/// Parse-layer status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ParseStatus {
    /// The bytes parse as a transaction. Not a validity claim.
    Ok,
    /// The bytes do not parse; later layers were not reached.
    Error(ParseErrorClass),
}

/// Parse failure classes, mirroring `DecodeError` without its payload detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, EnumIter)]
pub enum ParseErrorClass {
    /// Not valid hexadecimal.
    Hex,
    /// The byte stream ended early.
    Truncated,
    /// A count requested an excessive allocation.
    ExcessiveCount,
    /// A varint was encoded non-minimally or oversized.
    NonMinimalVarInt,
    /// Any other consensus-decode failure.
    Malformed,
}

/// Structural-layer status.
///
/// Structural validity is a step above parse: the transaction's shape must be
/// one consensus could accept (non-empty inputs and outputs, canonical
/// encodings, no trailing bytes). Script execution and signatures are NOT
/// part of this layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum StructuralStatus {
    /// Shape is sound. Not a validity claim beyond shape.
    Ok,
    /// Shape is broken, with the reason.
    Error { reason: StructuralIssue },
    /// Unreached because the parse layer failed.
    NotReached,
}

/// Structural issues this layer detects in Phase 1.
///
/// Noncanonical varint encodings are NOT here: the parse layer rejects them
/// already, so a structural report can only see canonical ones. The
/// structure module still notes canonicality when walked directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Error)]
pub enum StructuralIssue {
    /// No inputs: consensus cannot accept a transaction with an empty input
    /// list.
    #[error("transaction has no inputs")]
    EmptyInputs,
    /// No outputs: consensus cannot accept a transaction with an empty
    /// output list.
    #[error("transaction has no outputs")]
    EmptyOutputs,
    /// Unexpected trailing bytes.
    #[error("unexpected trailing bytes starting at offset {offset}")]
    TrailingBytes {
        /// Offset of the first trailing byte.
        offset: usize,
    },
    /// The byte walk disagreed with the parsed transaction; this is an
    /// internal-consistency failure, not a transaction property.
    #[error("byte structure disagrees with the parsed transaction: {0}")]
    LayoutMismatch(Box<StructureError>),
}

/// Signature-material status for all inputs, as a layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SignatureLayer {
    /// Unreached because an earlier layer failed.
    NotReached,
    /// One status per input, in input order.
    PerInput(Vec<SignatureStatus>),
}

/// Per-input signature-material status.
///
/// Phase 1 does not execute scripts: `Signed` means signature-shaped material
/// is present and this input is a candidate for signature checks, NOT that
/// any signature verifies. `Unknown` means material was found that this layer
/// cannot interpret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SignatureStatus {
    /// Signature-shaped material present, with where it lives. Unverified.
    Signed { evidence: SignatureEvidence },
    /// No signature material in scriptSig or witness.
    Unsigned,
    /// Material present that this layer cannot interpret.
    Unknown { reason: SignatureUnknownReason },
}

/// Where signature material was found in an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SignatureEvidence {
    /// Push-only scriptSig, empty witness (legacy spend).
    ScriptSig,
    /// Empty scriptSig, non-empty witness (native segwit spend).
    Witness,
    /// Both present (typically P2SH-wrapped segwit spend).
    ScriptSigAndWitness,
}

/// Why signature material could not be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SignatureUnknownReason {
    /// The scriptSig contains non-push opcodes, so signature pushes cannot be
    /// located by shape alone.
    ScriptSigNotPushOnly,
}

/// Layered validity status of raw transaction bytes.
///
/// Runs the parse, structural, and signature-material layers in order,
/// stopping at the first failure. Pure function over the input bytes.
pub fn validity(raw: &[u8]) -> ValidityReport {
    let tx = match parse_tx(raw) {
        Ok(tx) => tx,
        Err(decode_error) => {
            return ValidityReport {
                parse: ParseStatus::Error(parse_class(decode_error)),
                structure: StructuralStatus::NotReached,
                signatures: SignatureLayer::NotReached,
            };
        }
    };
    ValidityReport {
        parse: ParseStatus::Ok,
        structure: structural_layer(&tx, raw),
        signatures: SignatureLayer::PerInput(tx.input.iter().map(signature_status).collect()),
    }
}

/// Layered validity status of raw transaction hex.
pub fn validity_hex(hex_str: &str) -> ValidityReport {
    match Vec::from_hex(hex_str) {
        Ok(raw) => validity(&raw),
        Err(_) => ValidityReport {
            parse: ParseStatus::Error(ParseErrorClass::Hex),
            structure: StructuralStatus::NotReached,
            signatures: SignatureLayer::NotReached,
        },
    }
}

/// Map a decode failure to its parse-layer class.
fn parse_class(decode_error: DecodeError) -> ParseErrorClass {
    match decode_error {
        DecodeError::Hex(_) => ParseErrorClass::Hex,
        DecodeError::Truncated => ParseErrorClass::Truncated,
        DecodeError::ExcessiveCount => ParseErrorClass::ExcessiveCount,
        DecodeError::NonMinimalVarInt => ParseErrorClass::NonMinimalVarInt,
        DecodeError::Malformed { detail: _ } => ParseErrorClass::Malformed,
    }
}

/// Structural layer: shape checks over the parsed transaction and raw bytes.
fn structural_layer(tx: &Transaction, raw: &[u8]) -> StructuralStatus {
    if tx.input.is_empty() {
        return StructuralStatus::Error {
            reason: StructuralIssue::EmptyInputs,
        };
    }
    if tx.output.is_empty() {
        return StructuralStatus::Error {
            reason: StructuralIssue::EmptyOutputs,
        };
    }
    match structure(tx, raw) {
        Ok(_report) => StructuralStatus::Ok,
        Err(structure_error) => match structure_error {
            StructureError::TrailingBytes { offset } => StructuralStatus::Error {
                reason: StructuralIssue::TrailingBytes { offset },
            },
            other => StructuralStatus::Error {
                reason: StructuralIssue::LayoutMismatch(Box::new(other)),
            },
        },
    }
}

/// Signature-material status of one input, by shape only.
///
/// Signature material means pushed data: a signature can only enter the
/// stack through a push. A scriptSig of bare opcodes (as an unsigned legacy
/// input restating the prevout's scriptPubKey) carries no pushed data.
fn signature_status(txin: &bitcoin::TxIn) -> SignatureStatus {
    // Exhaustive over `ItemPayload`: a new disasm variant must decide here
    // whether it counts as signature material.
    let script_has_pushes = disassemble(txin.script_sig.as_script())
        .iter()
        .any(|item| match item.payload {
            anvil_script::ItemPayload::Push { opcode: _, data: _ } => true,
            anvil_script::ItemPayload::Opcode(_)
            | anvil_script::ItemPayload::Truncated { opcode: _ } => false,
        });
    let witness_present = !txin.witness.is_empty();
    match (script_has_pushes, witness_present) {
        (false, false) => SignatureStatus::Unsigned,
        (false, true) => SignatureStatus::Signed {
            evidence: SignatureEvidence::Witness,
        },
        (true, witness_present) => {
            if txin.script_sig.is_push_only() {
                let evidence = if witness_present {
                    SignatureEvidence::ScriptSigAndWitness
                } else {
                    SignatureEvidence::ScriptSig
                };
                SignatureStatus::Signed { evidence }
            } else {
                SignatureStatus::Unknown {
                    reason: SignatureUnknownReason::ScriptSigNotPushOnly,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
