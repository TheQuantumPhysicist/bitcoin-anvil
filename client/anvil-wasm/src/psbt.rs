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
use anvil_psbt::{combine, finalizability, finalize, inspect, parse_base64, parse_hex, to_hex};
// The workbench keeps stage products as typed PSBTs and needs their
// canonical interchange encoding at the next stage's door.
pub use anvil_psbt::FinalizeOutcome;
pub use anvil_psbt::to_base64;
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
    #[serde(skip)]
    pub readiness: Readiness,
    pub canonical_base64: String,
    pub hex: String,
}

fn psbt_view(psbt: &bitcoin::psbt::Psbt) -> Result<PsbtView, WasmError> {
    Ok(PsbtView {
        readiness: readiness(&finalizability(psbt)),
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
        anvil_psbt::EditWarning::UnknownSignatureMaterial => {
            "some input's signature material could not be read; the verdicts make no claim about it -- check in the signer".into()
        }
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

/// Inspects a PSBT pasted in either text form: the canonical base64
/// or the wire encoding in hex. The base64 parse is tried first, the
/// hex parse second, and the base64 error is the reported one when
/// neither parses (both forms' refusals name the PSBT text).
pub fn psbt_inspect_text_typed(
    text: &str,
    profile: ChainProfile,
) -> Result<(anvil_psbt::InspectReport, PsbtView), WasmError> {
    match psbt_inspect_view_typed(text, PsbtEncoding::Base64, profile) {
        Ok(both) => Ok(both),
        Err(base64_error) => match psbt_inspect_view_typed(text, PsbtEncoding::Hex, profile) {
            Ok(both) => Ok(both),
            Err(_) => Err(base64_error),
        },
    }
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

/// The unsigned transaction's hex: the PSBT's editable core, the
/// transaction builder's starting point (the workbench's Edit
/// operation loads it into the builder's rows).
pub fn psbt_unsigned_tx_typed(psbt_base64: &str) -> Result<String, WasmError> {
    let parsed = parse_base64(psbt_base64).map_err(WasmError::rejected)?;
    Ok(tx_to_hex(&parsed.unsigned_tx))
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

/// Only signature-only blockages on the engine's ECDSA key spends are actionable here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readiness {
    Finalize,
    Sign(Vec<usize>),
    Blocked(String),
}

impl Readiness {
    pub fn action(&self) -> String {
        match self {
            Self::Finalize => "Finalize the PSBT, then verify the extracted transaction.".into(),
            Self::Sign(indices) => format!(
                "Review and sign input {} with its authorized key.",
                indices[0]
            ),
            Self::Blocked(reason) => reason.clone(),
        }
    }
}

pub fn readiness(report: &anvil_psbt::FinalizabilityReport) -> Readiness {
    use anvil_psbt::{BlockageReason, InputType, MissingField};
    let mut indices = Vec::new();
    let mut blocked = Vec::new();
    for input in &report.inputs {
        if let FinalizableStatus::Blocked(reasons) = &input.status {
            let kind = input.input_type;
            let supported = match kind {
                InputType::P2pkh | InputType::P2wpkh | InputType::P2shP2wpkh => true,
                InputType::P2sh
                | InputType::P2wsh
                | InputType::P2shP2wsh
                | InputType::P2trKeyPath
                | InputType::P2trScriptPath
                | InputType::Unknown => false,
            };
            if supported
                && reasons.as_slice()
                    == [BlockageReason::MissingField(MissingField::PartialSignature)]
            {
                indices.push(input.index);
            } else {
                let details = reasons
                    .iter()
                    .map(blockage_sentence)
                    .collect::<Vec<_>>()
                    .join(", ");
                blocked.push(format!("Input #{} ({kind}): {details}. Supply the missing UTXO or script data, resolve conflicting signatures, or use a compatible signer for unsupported spends.",input.index));
            }
        }
    }
    if !indices.is_empty() {
        Readiness::Sign(indices)
    } else if blocked.is_empty() {
        Readiness::Finalize
    } else {
        Readiness::Blocked(blocked.join(" "))
    }
}

/// Only a decoded BIP 370 document earns the unsupported-workflow verdict.
/// Malformed input still goes through the normal v0 error path.
pub fn unsupported_v2_report(text: &str) -> Option<InspectionReport> {
    let document = anvil_psbt::parse_base64_v2(text).ok()?;
    Some(InspectionReport {
        heading: "PSBT Workbench".into(),
        badge: Badge::new(BadgeKind::Decoded, "Unsupported workflow"),
        rows: vec![Row::text("Version", "PSBT v2 (BIP 370)")],
        evidence: vec![EvidenceGroup::new(
            "Decoded maps",
            vec![
                Row::number("Inputs", widen(document.inputs.len())),
                Row::number("Outputs", widen(document.outputs.len())),
            ],
        )],
        verdict: Verdict {
            conclusion: "This workbench cannot process PSBT v2.".into(),
            reason: "The workbench supports PSBT v0 (BIP 174) only.".into(),
            evidence: vec!["The BIP 370 parser decoded a version 2 document.".into()],
            next_action: "Request a PSBT v0 from the creator or use a PSBT v2-compatible tool."
                .into(),
        },
    })
}

/// Render inspection evidence with the same decision used for routing.
pub fn psbt_inspect_report(
    report: &anvil_psbt::InspectReport,
    psbt: &PsbtView,
) -> InspectionReport {
    let opaque = report.global.unknown.len()
        + report.global.proprietary.len()
        + report
            .inputs
            .iter()
            .map(|input| input.unknown.len() + input.proprietary.len())
            .sum::<usize>()
        + report
            .outputs
            .iter()
            .map(|output| output.unknown.len() + output.proprietary.len())
            .sum::<usize>();
    let rows = vec![
        Row::text(
            "Version",
            format!("PSBT v{} (BIP 174)", report.global.psbt_version),
        ),
        Row::text(
            "Unknown or proprietary fields",
            format!(
                "{opaque} preserved in the canonical PSBT; their contents were not interpreted or validated."
            ),
        ),
        Row::text("PSBT (base64, canonical)", psbt.canonical_base64.clone()),
        Row::number("Inputs", widen(report.inputs.len())),
        Row::number("Outputs", widen(report.outputs.len())),
    ];
    let mut evidence = Vec::new();
    let mut missing_facts = Vec::new();

    // The wallet-level derivation records: one row per global xpub.
    if !report.global.xpubs.is_empty() {
        let mut xpub_rows = Vec::new();
        for xpub in &report.global.xpubs {
            xpub_rows.push(Row::text(
                format!("Extended key (master fingerprint {})", xpub.fingerprint),
                format!("{} {}", xpub.derivation_path, xpub.xpub),
            ));
        }
        evidence.push(EvidenceGroup::new("Global extended keys", xpub_rows));
    }

    // Per-input detail: every field the input map carries, in input
    // order. A signer (or the owner) can read the whole contract from
    // these rows without a second tool.
    let mut input_groups: Vec<(String, Vec<Row>)> = Vec::new();
    for (index, input) in report.inputs.iter().enumerate() {
        let mut rows = vec![
            Row::text(
                "Spends",
                format!("{}:{}", input.outpoint.txid, input.outpoint.vout),
            ),
            Row::number("Sequence", u64::from(input.sequence)),
        ];
        if let Some(utxo) = &input.witness_utxo {
            rows.push(Row::sats("Witness UTXO value", utxo.value_sat));
            if let Some(address) = &utxo.address {
                rows.push(Row::address("Witness UTXO address", address.clone()));
            }
            rows.push(Row::hex("Witness UTXO script", utxo.script.hex.clone()));
            rows.push(Row::asm(
                "Witness UTXO script (asm)",
                utxo.script.asm.clone(),
            ));
        }
        if let Some(utxo) = &input.non_witness_utxo {
            rows.push(Row::text("Spent transaction (txid)", utxo.txid.clone()));
            rows.push(Row::sats("Spent output value", utxo.spent_output.value_sat));
            rows.push(Row::hex(
                "Spent output script",
                utxo.spent_output.script.hex.clone(),
            ));
            if let Some(address) = &utxo.spent_output.address {
                rows.push(Row::address("Spent output address", address.clone()));
            }
        }
        if let Some(script) = &input.redeem_script {
            rows.push(Row::hex("Redeem script", script.hex.clone()));
            rows.push(Row::asm("Redeem script (asm)", script.asm.clone()));
        }
        if let Some(script) = &input.witness_script {
            rows.push(Row::hex("Witness script", script.hex.clone()));
            rows.push(Row::asm("Witness script (asm)", script.asm.clone()));
        }
        for key in &input.bip32_derivation {
            rows.push(Row::text(
                format!("Derivation path (master fingerprint {})", key.fingerprint),
                format!("{} {}", key.derivation_path, key.pubkey),
            ));
        }
        rows.push(Row::number(
            "Partial signatures",
            widen(input.partial_sigs.count),
        ));
        for sig in &input.partial_sigs.entries {
            rows.push(Row::text(
                format!("Signature by {}", sig.p2pkh_address),
                sig.signature_hex.clone(),
            ));
        }
        if let Some(sighash) = &input.sighash_type {
            let name = sighash
                .standard_name
                .clone()
                .unwrap_or_else(|| format!("raw {}", sighash.raw));
            rows.push(Row::text("Sighash type", name));
        }
        if let Some(taproot) = &input.taproot {
            if let Some(key) = &taproot.internal_key {
                rows.push(Row::hex("Taproot internal key", key.clone()));
            }
            if let Some(root) = &taproot.merkle_root {
                rows.push(Row::hex("Taproot merkle root", root.clone()));
            }
            rows.push(Row::text(
                "Taproot script leaves",
                format!(
                    "{} script(s), {} key origin(s)",
                    taproot.script_count, taproot.key_origin_count
                ),
            ));
        }
        if let Some(sig) = &input.final_script_sig {
            rows.push(Row::hex("Final scriptSig", sig.hex.clone()));
            rows.push(Row::asm("Final scriptSig (asm)", sig.asm.clone()));
        }
        if let Some(witness) = &input.final_script_witness {
            rows.push(Row::text("Final witness items", witness.items.join(", ")));
        }
        input_groups.push((format!("Input #{index}"), rows));
    }
    // The missing-for-signing/finalization rows fold into the input
    // group they belong to (the missing report iterates in input
    // order with its own index).
    for missing_input in &report.missing.inputs {
        let title = format!("Input #{}", missing_input.index);
        if let Some((_, rows)) = input_groups.iter_mut().find(|(group, _)| *group == title) {
            rows.push(Row::text(
                "Input type",
                missing_input.input_type.to_string(),
            ));
            for missing in &missing_input.missing_for_signing {
                rows.push(Row::text("Missing for signing", missing.to_string()));
                missing_facts.push(format!(
                    "input {}: missing {missing} for signing",
                    missing_input.index
                ));
            }
            for missing in &missing_input.missing_for_finalization {
                rows.push(Row::text("Missing for finalization", missing.to_string()));
                missing_facts.push(format!(
                    "input {}: missing {missing} for finalization",
                    missing_input.index
                ));
            }
        }
    }
    for (title, rows) in input_groups {
        evidence.push(EvidenceGroup::new(title, rows));
    }
    for (index, output) in report.outputs.iter().enumerate() {
        let mut rows = vec![Row::sats("Value", output.value_sat)];
        if let Some(address) = &output.address {
            rows.push(Row::address("Address", address.clone()));
        }
        rows.push(Row::hex("Script", output.script_pubkey.hex.clone()));
        rows.push(Row::asm("Script (asm)", output.script_pubkey.asm.clone()));
        for key in &output.bip32_derivation {
            rows.push(Row::text(
                format!("Derivation path (master fingerprint {})", key.fingerprint),
                format!("{} {}", key.derivation_path, key.pubkey),
            ));
        }
        if let Some(script) = &output.redeem_script {
            rows.push(Row::hex("Redeem script", script.hex.clone()));
            rows.push(Row::asm("Redeem script (asm)", script.asm.clone()));
        }
        if let Some(script) = &output.witness_script {
            rows.push(Row::hex("Witness script", script.hex.clone()));
            rows.push(Row::asm("Witness script (asm)", script.asm.clone()));
        }
        if let Some(taproot) = &output.taproot
            && let Some(key) = &taproot.internal_key
        {
            rows.push(Row::hex("Taproot internal key", key.clone()));
        }
        evidence.push(EvidenceGroup::new(format!("Output #{index}"), rows));
    }
    let (badge, conclusion, reason) = if psbt.readiness == Readiness::Finalize {
        (
            Badge::new(BadgeKind::Verified, "Complete"),
            "Every input carries the fields its type needs for finalization.".into(),
            "The engine reports every input ready to finalize.".into(),
        )
    } else {
        (
            Badge::new(BadgeKind::Unknown, "Incomplete"),
            "This PSBT cannot be finalized yet.".into(),
            "At least one input lacks required material or uses an unsupported spend.".into(),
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
            evidence: missing_facts,
            next_action: psbt.readiness.action(),
        },
    }
}

/// Resolve embedded outputs against the unsigned transaction, rejecting contradictory sources.
pub fn authorization_rows(
    text: &str,
    index: u64,
    profile: ChainProfile,
) -> Result<Vec<Row>, WasmError> {
    use bitcoin::hex::DisplayHex as _;
    let psbt = parse_base64(text).map_err(WasmError::rejected)?;
    let mut prevouts = Vec::new();
    for (input, map) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
        let point = input.previous_output;
        let mut output = map.witness_utxo.as_ref();
        if let Some(parent) = &map.non_witness_utxo {
            let spent = parent
                .output
                .get(narrow(u64::from(point.vout))?)
                .ok_or_else(|| WasmError::msg("Previous output index out of range."))?;
            if parent.compute_txid() != point.txid || output.is_some_and(|other| other != spent) {
                return Err(WasmError::msg(
                    "Embedded previous outputs disagree with the transaction.",
                ));
            }
            output = Some(spent);
        }
        prevouts.push(output.map(|out| crate::tx::TxOutSpec {
            value_sats: out.value.to_sat(),
            script_pubkey_hex: out.script_pubkey.as_bytes().as_hex().to_string(),
        }));
    }
    crate::tx::authorization_rows(&tx_to_hex(&psbt.unsigned_tx), index, &prevouts, profile)
}

/// The finalizability report as an inspection report.
pub fn psbt_finalizability_report(report: &anvil_psbt::FinalizabilityReport) -> InspectionReport {
    let mut rows = Vec::new();
    let mut facts = Vec::new();
    let mut blocked = false;
    for input in &report.inputs {
        match &input.status {
            FinalizableStatus::Ready => {
                facts.push(format!("Input #{} is ready to finalize.", input.index));
                rows.push(Row::text(
                    format!("Input #{}", input.index),
                    "ready to finalize",
                ));
            }
            FinalizableStatus::Blocked(reasons) => {
                blocked = true;
                for reason in reasons {
                    rows.push(Row::text(
                        format!("Input #{}", input.index),
                        blockage_sentence(reason),
                    ));
                    facts.push(format!(
                        "input #{}: {}",
                        input.index,
                        blockage_sentence(reason)
                    ));
                }
            }
        }
    }
    InspectionReport {
        heading: "Finalization readiness".into(),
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
            next_action: readiness(report).action(),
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
            reason: "Anvil refuses conflicting fields rather than choosing between them. No conflicts were found.".into(),
            evidence: vec![crate::tx::counts(combined.inputs.len(), combined.outputs.len())],
            next_action: "Use the readiness report below to supply missing fields or finalize the combined PSBT.".into(),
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
