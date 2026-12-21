//! Sighash explanation and single-signature verification over
//! `anvil-core`'s sighash seam: what a signature commits to, and
//! whether one signature verifies.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::{narrow, parse_tx_hex};
use crate::tx::{TxOutSpec, engine_prevouts, money_text, prevout_rows};
use anvil_core::{SighashAlgorithm, SignatureValidity, explain, verify};
use serde::{Deserialize, Serialize};

/// A sighash explanation view wrapping the engine's own serde type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SighashView {
    pub explanation: anvil_core::SighashExplanation,
}

/// Arguments of the explain capability.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SighashExplainArgs {
    pub tx_hex: String,
    pub input_index: u64,
    /// The sighash type's consensus value (0..=3 plus 0x40/0x80 flags).
    pub sighash_type: u32,
    /// One slot per input; segwit v0 digests commit to the spent
    /// output's value and script, so those slots must be filled.
    pub prevouts: Vec<Option<TxOutSpec>>,
}

/// Arguments of the verify capability.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SighashVerifyArgs {
    pub tx_hex: String,
    pub input_index: u64,
    pub sighash_type: u32,
    /// The signature: strict DER with a sighash suffix (legacy/segwit
    /// v0) or BIP 340 (taproot), hex.
    pub signature_hex: String,
    /// The verifying pubkey, hex.
    pub pubkey_hex: String,
    pub prevouts: Vec<Option<TxOutSpec>>,
}

// --- typed doors -----------------------------------------------------------

/// Explains what a signature over one input commits to.
pub fn sighash_explain_typed(
    args: &SighashExplainArgs,
) -> Result<anvil_core::SighashExplanation, WasmError> {
    let tx = parse_tx_hex(&args.tx_hex)?;
    let prevouts = engine_prevouts(&args.prevouts)?;
    explain(&tx, narrow(args.input_index)?, args.sighash_type, &prevouts)
        .map_err(WasmError::rejected)
}

/// Verifies one signature against the recomputed digest. A malformed
/// signature is a not-verifiable verdict, not a crash.
pub fn sighash_verify_typed(args: &SighashVerifyArgs) -> Result<SignatureValidity, WasmError> {
    let tx = parse_tx_hex(&args.tx_hex)?;
    let prevouts = engine_prevouts(&args.prevouts)?;
    let pubkey = crate::support::hex_bytes(&args.pubkey_hex)?;
    verify(
        &tx,
        narrow(args.input_index)?,
        args.sighash_type,
        &args.signature_hex,
        &pubkey,
        &prevouts,
    )
    .map_err(WasmError::rejected)
}

// --- report formation ------------------------------------------------------

/// The explanation as an inspection report: what the signature
/// commits to, coverage named field by field (D-2-5's evidence).
pub fn sighash_explain_report(
    explanation: &anvil_core::SighashExplanation,
    args: &SighashExplainArgs,
) -> InspectionReport {
    let mut evidence = vec![EvidenceGroup::new(
        "Inputs' previous outputs",
        prevout_rows(&args.prevouts),
    )];
    let amount_text = explanation
        .prevout_amount
        .map(|amount| money_text(amount.to_sat()))
        .unwrap_or_else(|| "unavailable".into());
    let script_text = explanation
        .prevout_script_hex
        .clone()
        .unwrap_or_else(|| "unavailable".into());
    evidence.push(EvidenceGroup::new(
        "What the digest commits to",
        vec![
            Row::text("Prevout amount", amount_text),
            Row::hex("Prevout scriptPubKey", script_text),
        ],
    ));
    InspectionReport {
        heading: "Sighash explanation".into(),
        badge: Badge::new(BadgeKind::Decoded, "Explained"),
        rows: vec![
            Row::hex("Signature hash (digest)", explanation.digest_hex.clone()),
            Row::text("Algorithm", explanation.algorithm.to_string()),
            Row::text("Sighash type", explanation.sighash_type.to_string()),
        ],
        evidence,
        verdict: Verdict {
            conclusion: "The digest is recomputed locally over exactly the fields listed.".into(),
            reason: "The digest's coverage follows the sighash type; the committed fields are named above.".into(),
            evidence: vec![format!("algorithm {}", explanation.algorithm)],
            next_action: "Verify the signature under this digest, then sign the input.".into(),
        },
    }
}

/// The verification as an inspection report.
pub fn sighash_verify_report(validity: &SignatureValidity, input_index: u64) -> InspectionReport {
    let (badge, conclusion, reason, next_action): (Badge, String, String, String) = match validity {
        SignatureValidity::Valid => (
            Badge::new(BadgeKind::Verified, "Signature valid"),
            "The signature verifies against the recomputed digest.".into(),
            "The same digest, signed by the same key, reproduces the signature exactly.".into(),
            "The input's authorization holds; continue to the next input or finalize.".into(),
        ),
        SignatureValidity::Invalid { reason } => (
            Badge::new(BadgeKind::Rejected, "Signature invalid"),
            "The signature does NOT verify against the recomputed digest.".into(),
            format!("The check failed: {reason}."),
            "Do not sign or broadcast on top of this input until the mismatch is explained.".into(),
        ),
        SignatureValidity::NotVerifiable { why } => (
            Badge::new(BadgeKind::Unknown, "Not verifiable"),
            "The signature could not be checked with the material supplied.".into(),
            format!("The check is not even runnable: {why}."),
            "Fix the named encoding problem and verify again.".into(),
        ),
    };
    InspectionReport {
        heading: format!("Signature verification (input {input_index})"),
        badge,
        rows: vec![Row::text("Outcome", conclusion.clone())],
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence: vec![],
            next_action,
        },
    }
}

/// Exposes the algorithm name for the sign page's summary rows.
pub fn algorithm_name(algorithm: &SighashAlgorithm) -> String {
    algorithm.to_string()
}
