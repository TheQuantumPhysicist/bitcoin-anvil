//! PSBT workbench surfaces over `anvil-psbt` (BIP 174): layered
//! inspection, combine, finalizability, finalize/extract, and the pure
//! edit operations. One engine entry point per capability; report
//! formation is pure Rust here.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::{narrow, tx_to_hex, widen};
use anvil_chain::ChainProfile;
use anvil_core::InvalidationReason;
pub use anvil_psbt::{FinalizableStatus, PsbtEditOutcome};
use anvil_psbt::{
    combine, finalizability, finalize, inspect, parse_base64, parse_hex, to_base64, to_hex,
};
use bitcoin::absolute::LockTime;
use bitcoin::{Amount, ScriptBuf, Sequence, TxOut};
use serde::{Deserialize, Serialize};

/// Which text encoding a PSBT argument arrives in. The BIP 174
/// interchange encoding is base64; hex is the byte-level view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PsbtEncoding {
    Base64,
    Hex,
}

fn parse_text(text: &str, encoding: PsbtEncoding) -> Result<bitcoin::psbt::Psbt, WasmError> {
    match encoding {
        PsbtEncoding::Base64 => parse_base64(text).map_err(WasmError::rejected),
        PsbtEncoding::Hex => parse_hex(text).map_err(WasmError::rejected),
    }
}

/// A PSBT plus both of its serializations: every PSBT-returning
/// capability hands the caller the canonical forms it can round-trip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsbtView {
    pub canonical_base64: String,
    pub hex: String,
}

fn psbt_view(psbt: &bitcoin::psbt::Psbt) -> Result<PsbtView, WasmError> {
    Ok(PsbtView {
        canonical_base64: to_base64(psbt),
        hex: to_hex(psbt),
    })
}

/// A PSBT edit's outcome view: the edited PSBT in both encodings plus
/// the engine's invalidation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsbtEditView {
    pub psbt: PsbtView,
    pub invalidated: Vec<InvalidationRow>,
    pub warnings: Vec<String>,
}

/// One invalidated signature holder, named and explained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvalidationRow {
    pub input: u64,
    pub metadata: String,
    pub reason: String,
}

fn metadata_name(metadata: &anvil_psbt::SignatureMetadata) -> &'static str {
    match metadata {
        anvil_psbt::SignatureMetadata::PartialSigs => "partial signatures",
        anvil_psbt::SignatureMetadata::FinalScriptSig => "the final scriptSig",
        anvil_psbt::SignatureMetadata::FinalScriptWitness => "the final witness",
        anvil_psbt::SignatureMetadata::TapKeySig => "the taproot key-path signature",
        anvil_psbt::SignatureMetadata::TapScriptSigs => "the taproot script-path signatures",
    }
}

fn invalidation_row(invalidated: &anvil_psbt::InvalidatedSignature) -> InvalidationRow {
    InvalidationRow {
        input: widen(invalidated.index),
        metadata: metadata_name(&invalidated.metadata).to_string(),
        reason: invalidation_sentence(&invalidated.reason),
    }
}

fn invalidation_sentence(reason: &InvalidationReason) -> String {
    match reason {
        InvalidationReason::OutputSetChanged => "signatures commit to the output set".into(),
        InvalidationReason::InputSetChanged => "the input set changed".into(),
        InvalidationReason::FieldEdited(field) => format!(
            "signatures commit to the edited {}",
            edited_field_name(field)
        ),
    }
}

fn edited_field_name(field: &anvil_core::EditedField) -> &'static str {
    match field {
        anvil_core::EditedField::Version => "version",
        anvil_core::EditedField::LockTime => "lock time",
        anvil_core::EditedField::Sequence => "sequence",
        anvil_core::EditedField::RedeemScript => "redeem script",
        anvil_core::EditedField::WitnessScript => "witness script",
    }
}

fn warning_sentence(warning: &anvil_psbt::EditWarning) -> String {
    match warning {
        anvil_psbt::EditWarning::NonzeroOpReturnValue => {
            "an OP_RETURN output carries a nonzero value; the value is unrecoverable".into()
        }
        anvil_psbt::EditWarning::NonstandardOpReturnPayload => "the OP_RETURN payload exceeds the 80-byte standardness limit; nodes may refuse to relay".into(),
        anvil_psbt::EditWarning::NonstandardBareMultisigKeys => "the bare multisig output has more than 3 keys; consensus-valid but nonstandard to relay".into(),
    }
}

fn psbt_edit_view(outcome: &PsbtEditOutcome) -> Result<PsbtEditView, WasmError> {
    Ok(PsbtEditView {
        psbt: psbt_view(&outcome.psbt)?,
        invalidated: outcome
            .report
            .invalidated
            .iter()
            .map(invalidation_row)
            .collect(),
        warnings: outcome
            .report
            .warnings
            .iter()
            .map(warning_sentence)
            .collect(),
    })
}

// --- typed doors -----------------------------------------------------------

/// Inspects a PSBT (base64) with an explicit profile.
pub fn psbt_inspect_base64_typed(
    psbt_base64: &str,
    profile: ChainProfile,
) -> Result<anvil_psbt::InspectReport, WasmError> {
    let parsed = parse_base64(psbt_base64).map_err(WasmError::rejected)?;
    inspect(&parsed, profile).map_err(WasmError::rejected)
}

/// Inspects a PSBT (hex) with an explicit profile.
pub fn psbt_inspect_hex_typed(
    psbt_hex: &str,
    profile: ChainProfile,
) -> Result<anvil_psbt::InspectReport, WasmError> {
    let parsed = parse_hex(psbt_hex).map_err(WasmError::rejected)?;
    inspect(&parsed, profile).map_err(WasmError::rejected)
}

/// Inspects a PSBT and returns the report TOGETHER with the parsed
/// PSBT's canonical serializations (one parse, both facts).
pub fn psbt_inspect_view_typed(
    text: &str,
    encoding: PsbtEncoding,
    profile: ChainProfile,
) -> Result<(anvil_psbt::InspectReport, PsbtView), WasmError> {
    let parsed = parse_text(text, encoding)?;
    let report = inspect(&parsed, profile).map_err(WasmError::rejected)?;
    Ok((report, psbt_view(&parsed)?))
}

/// Merges two PSBTs per BIP 174; conflicts are refused, never picked.
pub fn psbt_combine_typed(
    psbt_base64_a: &str,
    psbt_base64_b: &str,
) -> Result<bitcoin::psbt::Psbt, WasmError> {
    let a = parse_base64(psbt_base64_a).map_err(WasmError::rejected)?;
    let b = parse_base64(psbt_base64_b).map_err(WasmError::rejected)?;
    combine(&a, &b).map_err(WasmError::rejected)
}

/// The per-input missing-information report for finalization.
pub fn psbt_finalizability_typed(
    psbt_base64: &str,
) -> Result<anvil_psbt::FinalizabilityReport, WasmError> {
    let parsed = parse_base64(psbt_base64).map_err(WasmError::rejected)?;
    Ok(finalizability(&parsed))
}

/// The finalize outcome: the finalized PSBT plus its extracted
/// transaction.
pub fn psbt_finalize_typed(psbt_base64: &str) -> Result<anvil_psbt::FinalizeOutcome, WasmError> {
    let parsed = parse_base64(psbt_base64).map_err(WasmError::rejected)?;
    finalize(&parsed).map_err(WasmError::rejected)
}

/// Extracts the finalized transaction's hex from a finalized PSBT:
/// the `anvil psbt extract` parity (finalize, then take the
/// transaction).
pub fn psbt_extract_typed(psbt_base64: &str) -> Result<String, WasmError> {
    let outcome = psbt_finalize_typed(psbt_base64)?;
    Ok(tx_to_hex(&outcome.transaction))
}

fn parse_locked(psbt_base64: &str) -> Result<bitcoin::psbt::Psbt, WasmError> {
    parse_base64(psbt_base64).map_err(WasmError::rejected)
}

/// Appends an output paying a raw scriptPubKey.
pub fn psbt_edit_add_output_typed(
    psbt_base64: &str,
    value_sats: u64,
    script_pubkey_hex: &str,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    let script_pubkey = ScriptBuf::from_hex(script_pubkey_hex).map_err(WasmError::rejected)?;
    anvil_psbt::add_output(
        &parsed,
        TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey,
        },
        bitcoin::psbt::Output::default(),
    )
    .map_err(WasmError::rejected)
}

/// Sets the value of the output at `index`.
pub fn psbt_edit_set_value_typed(
    psbt_base64: &str,
    index: u64,
    value_sats: u64,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    anvil_psbt::set_value(&parsed, narrow(index)?, Amount::from_sat(value_sats))
        .map_err(WasmError::rejected)
}

/// Replaces the scriptPubKey of the output at `index`.
pub fn psbt_edit_set_script_pubkey_typed(
    psbt_base64: &str,
    index: u64,
    script_pubkey_hex: &str,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    let script_pubkey = ScriptBuf::from_hex(script_pubkey_hex).map_err(WasmError::rejected)?;
    anvil_psbt::set_script_pubkey(&parsed, narrow(index)?, script_pubkey)
        .map_err(WasmError::rejected)
}

/// Sets the redeem script of the input at `index` (P2SH inputs).
pub fn psbt_edit_set_redeem_script_typed(
    psbt_base64: &str,
    index: u64,
    script_hex: &str,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    let script = ScriptBuf::from_hex(script_hex).map_err(WasmError::rejected)?;
    anvil_psbt::set_redeem_script(&parsed, narrow(index)?, script).map_err(WasmError::rejected)
}

/// Sets the witness script of the input at `index` (P2WSH inputs).
pub fn psbt_edit_set_witness_script_typed(
    psbt_base64: &str,
    index: u64,
    script_hex: &str,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    let script = ScriptBuf::from_hex(script_hex).map_err(WasmError::rejected)?;
    anvil_psbt::set_witness_script(&parsed, narrow(index)?, script).map_err(WasmError::rejected)
}

/// Sets the locktime (consensus form).
pub fn psbt_edit_set_locktime_typed(
    psbt_base64: &str,
    locktime: u32,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    anvil_psbt::set_locktime(&parsed, LockTime::from_consensus(locktime))
        .map_err(WasmError::rejected)
}

/// Sets the sequence of the input at `index`.
pub fn psbt_edit_set_sequence_typed(
    psbt_base64: &str,
    index: u64,
    sequence: u32,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    anvil_psbt::set_sequence(&parsed, narrow(index)?, Sequence::from_consensus(sequence))
        .map_err(WasmError::rejected)
}

/// Appends a zero-value OP_RETURN output carrying `data` (hex).
pub fn psbt_edit_add_op_return_typed(
    psbt_base64: &str,
    data_hex: &str,
) -> Result<PsbtEditOutcome, WasmError> {
    let parsed = parse_locked(psbt_base64)?;
    let data = crate::support::hex_bytes(data_hex)?;
    anvil_psbt::add_op_return(&parsed, &data).map_err(WasmError::rejected)
}

// --- report formation ------------------------------------------------------

/// The inspect report as an inspection report. The engine's
/// `InspectReport` is the fact source; the per-input
/// missing-for-finalization list is the readiness verdict (D-2-5:
/// unknown means information missing, never a fake pass).
pub fn psbt_inspect_report(
    report: &anvil_psbt::InspectReport,
    psbt: &PsbtView,
) -> InspectionReport {
    let rows = vec![
        Row::text("PSBT (base64, canonical)", psbt.canonical_base64.clone()),
        Row::number("Inputs", widen(report.inputs.len())),
        Row::number("Outputs", widen(report.outputs.len())),
    ];
    let mut evidence = Vec::new();
    let mut missing_facts = Vec::new();
    for input in &report.missing.inputs {
        let mut rows = vec![Row::text("Input type", input.input_type.to_string())];
        for missing in &input.missing_for_signing {
            rows.push(Row::text("Missing for signing", missing.to_string()));
            missing_facts.push(format!(
                "input {}: missing {missing} for signing",
                input.index
            ));
        }
        for missing in &input.missing_for_finalization {
            rows.push(Row::text("Missing for finalization", missing.to_string()));
            missing_facts.push(format!(
                "input {}: missing {missing} for finalization",
                input.index
            ));
        }
        evidence.push(EvidenceGroup::new(format!("Input {}", input.index), rows));
    }
    for (index, output) in report.outputs.iter().enumerate() {
        let mut rows = vec![Row::sats("Value", output.value_sat)];
        if let Some(address) = &output.address {
            rows.push(Row::address("Address", address.clone()));
        }
        evidence.push(EvidenceGroup::new(format!("Output {index}"), rows));
    }
    let (badge, conclusion, reason, next_action) = if missing_facts.is_empty() {
        (
            Badge::new(BadgeKind::Verified, "Complete"),
            "Every input carries the fields its type needs for finalization.".into(),
            "The per-input missing-field report is empty, so finalization has everything it needs."
                .into(),
            "Finalize the PSBT, then verify the extracted transaction.".into(),
        )
    } else {
        (
            Badge::new(BadgeKind::Unknown, "Incomplete"),
            format!("{} required field(s) are missing across the inputs.", missing_facts.len()),
            "A PSBT finalizes only when every input's type-specific fields are present; the missing ones are named per input.".into(),
            "Collect the named signatures and UTXO fields, or sign the PSBT with the signing key.".into(),
        )
    };
    InspectionReport {
        heading: "PSBT inspection".into(),
        badge,
        rows,
        evidence,
        verdict: Verdict {
            conclusion,
            reason,
            evidence: missing_facts.clone(),
            next_action,
        },
    }
}

/// The finalizability report as an inspection report.
pub fn psbt_finalizability_report(report: &anvil_psbt::FinalizabilityReport) -> InspectionReport {
    let mut rows = Vec::new();
    let mut facts = Vec::new();
    let mut blocked = false;
    for input in &report.inputs {
        match &input.status {
            FinalizableStatus::Ready => {
                rows.push(Row::text(
                    format!("Input {}", input.index),
                    "ready to finalize",
                ));
            }
            FinalizableStatus::Blocked(reasons) => {
                blocked = true;
                for reason in reasons {
                    rows.push(Row::text(
                        format!("Input {}", input.index),
                        blockage_sentence(reason),
                    ));
                    facts.push(format!(
                        "input {}: {}",
                        input.index,
                        blockage_sentence(reason)
                    ));
                }
            }
        }
    }
    InspectionReport {
        heading: "Finalizability".into(),
        badge: Badge::new(
            if blocked {
                BadgeKind::Unknown
            } else {
                BadgeKind::Verified
            },
            if blocked { "Blocked" } else { "Ready" },
        ),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion: if blocked {
                "This PSBT cannot be finalized yet.".into()
            } else {
                "This PSBT finalizes: every input's script type is supported and its fields are complete.".into()
            },
            reason: if blocked {
                "Finalization needs per-input signature and script material; the named pieces are absent.".into()
            } else {
                "Finalization refuses nothing: every input reported ready.".into()
            },
            evidence: facts,
            next_action: if blocked {
                "Supply the named fields, or sign the inputs that lack signatures.".into()
            } else {
                "Finalize the PSBT and verify the extracted transaction.".into()
            },
        },
    }
}

fn blockage_sentence(blockage: &anvil_psbt::BlockageReason) -> String {
    match blockage {
        anvil_psbt::BlockageReason::MissingField(field) => {
            format!("missing {}", field)
        }
        anvil_psbt::BlockageReason::AmbiguousSignature => {
            "an ambiguous signature: conflicting data for the same input".into()
        }
        anvil_psbt::BlockageReason::UnsupportedType => {
            "an input type this finalize path does not support".into()
        }
        anvil_psbt::BlockageReason::UnsupportedScriptShape => {
            "a script shape this finalize path does not support".into()
        }
        anvil_psbt::BlockageReason::IncompleteFinalFields => {
            "final fields incomplete after finalization".into()
        }
    }
}

/// The finalize outcome as an inspection report.
pub fn psbt_finalize_report(
    outcome: &anvil_psbt::FinalizeOutcome,
) -> Result<InspectionReport, WasmError> {
    let view = psbt_view(&outcome.psbt)?;
    let transaction_hex = tx_to_hex(&outcome.transaction);
    Ok(InspectionReport {
        heading: "Finalized PSBT".into(),
        badge: Badge::new(BadgeKind::Verified, "Finalized"),
        rows: vec![
            Row::text("Finalized PSBT (base64)", view.canonical_base64),
            Row::hex("Extracted transaction (hex)", transaction_hex.clone()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "Finalization succeeded and produced the signed transaction.".into(),
            reason: "Every input's final fields were built from its partial data; the extracted transaction carries them.".into(),
            evidence: vec![format!("transaction hex {transaction_hex}")],
            next_action: "Verify the extracted transaction before broadcasting it.".into(),
        },
    })
}

/// The combine outcome as an inspection report.
pub fn psbt_combine_report(combined: &bitcoin::psbt::Psbt) -> Result<InspectionReport, WasmError> {
    let view = psbt_view(combined)?;
    Ok(InspectionReport {
        heading: "Combined PSBT".into(),
        badge: Badge::new(BadgeKind::Decoded, "Combined"),
        rows: vec![
            Row::text("Combined PSBT (base64)", view.canonical_base64.clone()),
            Row::number("Inputs", widen(combined.inputs.len())),
            Row::number("Outputs", widen(combined.outputs.len())),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The two PSBTs merged: no field conflicted, so nothing was picked or dropped.".into(),
            reason: "BIP 174 combining refuses conflicting data instead of choosing a side; the merge completed, so there were none.".into(),
            evidence: vec![format!("{} inputs, {} outputs", combined.inputs.len(), combined.outputs.len())],
            next_action: "Check finalizability to see what is still missing.".into(),
        },
    })
}

/// A PSBT edit outcome as an inspection report.
pub fn psbt_edit_report(
    outcome: &PsbtEditOutcome,
    what: &str,
) -> Result<InspectionReport, WasmError> {
    let view = psbt_edit_view(outcome)?;
    let (badge, conclusion) = if view.invalidated.is_empty() {
        (
            Badge::new(BadgeKind::Decoded, "Edited"),
            format!("{what} applied cleanly."),
        )
    } else {
        (
            Badge::new(BadgeKind::Decoded, "Edited, signatures invalidated"),
            format!(
                "{what} applied; existing signature metadata no longer commits to the edited PSBT."
            ),
        )
    };
    let mut rows = vec![
        Row::text("Edited PSBT (base64)", view.psbt.canonical_base64.clone()),
        Row::hex("Edited PSBT (hex)", view.psbt.hex.clone()),
    ];
    for invalidated in &view.invalidated {
        rows.push(Row::text(
            format!("Input {} invalidated", invalidated.input),
            format!("{}: {}", invalidated.metadata, invalidated.reason),
        ));
    }
    for warning in &view.warnings {
        rows.push(Row::text("Warning", warning.clone()));
    }
    Ok(InspectionReport {
        heading: what.to_string(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason: if view.invalidated.is_empty() {
                "Nothing the edit touched was signed before it.".into()
            } else {
                "A signature commits to the bytes the edit changed, so those signatures are dead."
                    .into()
            },
            evidence: view
                .invalidated
                .iter()
                .map(|row| format!("input {}: {} ({})", row.input, row.reason, row.metadata))
                .collect(),
            next_action: "Check finalizability, then finalize when the PSBT is complete.".into(),
        },
    })
}

/// The extract outcome as an inspection report.
pub fn psbt_extract_report(transaction_hex: String) -> InspectionReport {
    InspectionReport {
        heading: "Extracted transaction".into(),
        badge: Badge::new(BadgeKind::Decoded, "Extracted"),
        rows: vec![Row::hex(
            "Signed transaction (hex)",
            transaction_hex.clone(),
        )],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The finalized PSBT's transaction is extracted and ready for verification."
                .into(),
            reason: "Extraction reads the consensus serialization the finalizer produced.".into(),
            evidence: vec![format!("transaction hex {transaction_hex}")],
            next_action: "Verify the transaction, then take it to Broadcast.".into(),
        },
    }
}
