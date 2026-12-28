//! Transaction tools over `anvil-core`: decode, byte structure,
//! layered validity, fee, dust, diff, the pure edit operations, and
//! the OP_RETURN replay mark. One engine entry point per capability;
//! the report formation (rows, badge, four-layer verdict) is pure
//! Rust here, so the UI only renders.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::{
    fee_line_text, narrow, parse_raw, parse_tx_hex, tx_to_hex, unsigned_fee_line_text, widen,
};
use anvil_chain::ChainProfile;
use anvil_core::{
    DustCheck, FeeEstimate, FeeRate, ParseStatus, SignatureEvidence, SignatureLayer,
    SignatureStatus, SignatureUnknownReason, StructuralIssue, StructuralStatus, StructureError,
    TransactionDiff, ValidityReport, add_input, add_output, decode_hex, diff, fee, fee_rate,
    remove_input, remove_output, reorder_input, reorder_output, replace_input, replace_output,
    replay_mark, set_locktime, set_sequence, set_version, standardness_dust, structure,
    validity_hex,
};
use bitcoin::hex::FromHex;
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use serde::{Deserialize, Serialize};

/// The exact decimal BTC form of a sat amount, 8 fraction digits, no
/// rounding: pure integer arithmetic (D-1-5: a conversion, labeled,
/// never the stored value).
pub fn decimal_btc(value_sat: u64) -> String {
    format!("{}.{:08}", value_sat / 100_000_000, value_sat % 100_000_000)
}

/// Money row text: exact sats plus the labeled BTC conversion.
pub fn money_text(value_sat: u64) -> String {
    format!("{value_sat} sats ({} BTC)", decimal_btc(value_sat))
}

/// The previous output one input spends, when its value and script are
/// known. The fee and segwit digests are never fabricated from
/// partial knowledge.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TxOutSpec {
    /// The output's value in integer satoshis (D-1-5).
    pub value_sats: u64,
    /// The output's scriptPubKey, hex.
    pub script_pubkey_hex: String,
}

/// One input's spending spec: the same five fields the CLI's
/// add-input/replace-input take, in one struct.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InputSpec {
    pub previous_txid: String,
    pub previous_vout: u32,
    pub script_sig_hex: String,
    pub sequence: u32,
    pub witness_items: Vec<String>,
}

fn engine_txout(spec: &TxOutSpec) -> Result<TxOut, WasmError> {
    Ok(TxOut {
        value: Amount::from_sat(spec.value_sats),
        script_pubkey: ScriptBuf::from_hex(&spec.script_pubkey_hex).map_err(WasmError::rejected)?,
    })
}

pub fn engine_prevouts(specs: &[Option<TxOutSpec>]) -> Result<Vec<Option<TxOut>>, WasmError> {
    specs
        .iter()
        .map(|slot| slot.as_ref().map(engine_txout).transpose())
        .collect()
}

fn prevout_row(label: String, spec: &Option<TxOutSpec>) -> Row {
    match spec {
        Some(spec) => Row::text(
            label,
            format!(
                "{} sats, script {}",
                spec.value_sats, spec.script_pubkey_hex
            ),
        ),
        None => Row::text(label, "not supplied"),
    }
}

/// A tx edit's outcome view: the edited hex plus the engine's own
/// invalidation/warning report (a raw `Transaction` is not a wire
/// type; its hex is the return form everywhere).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditView {
    pub edited_tx_hex: String,
    pub invalidated_inputs: Vec<InvalidationRow>,
    /// Per input, every signature the transaction actually carries,
    /// with its verdict: broken signatures warn, surviving ones name
    /// what they still commit to.
    pub signature_verdicts: Vec<SignatureVerdictView>,
    pub warnings: Vec<String>,
}

/// One invalidated input, named and explained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvalidationRow {
    pub input: u64,
    pub reason: String,
}

/// One input's signatures and their per-signature verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureVerdictView {
    pub input: u64,
    /// The sighash preimage era the input signs under.
    pub era: String,
    /// One sentence per signature detected on the input.
    pub signatures: Vec<String>,
}

fn edit_view(outcome: &anvil_core::EditOutcome) -> EditView {
    EditView {
        edited_tx_hex: tx_to_hex(&outcome.transaction),
        invalidated_inputs: outcome
            .report
            .invalidated_inputs
            .iter()
            .map(|invalidated| InvalidationRow {
                input: widen(invalidated.index),
                reason: invalidation_sentence(&invalidated.reason),
            })
            .collect(),
        signature_verdicts: outcome
            .report
            .signature_verdicts
            .iter()
            .map(|input_report| SignatureVerdictView {
                input: widen(input_report.input_index),
                era: era_name(input_report.era),
                signatures: input_report
                    .signatures
                    .iter()
                    .map(signature_sentence)
                    .collect(),
            })
            .collect(),
        warnings: outcome
            .report
            .warnings
            .iter()
            .map(warning_sentence)
            .collect(),
    }
}

/// The sighash preimage era's display name.
fn era_name(era: anvil_core::SigEra) -> String {
    match era {
        anvil_core::SigEra::Legacy => "legacy".into(),
        anvil_core::SigEra::SegwitV0 => "segwit v0".into(),
        anvil_core::SigEra::Taproot => "taproot".into(),
    }
}

/// The signature's sighash type as the flags' names (the type byte's
/// own vocabulary: ALL, NONE, SINGLE, the ANYONECANPAY modifier,
/// taproot's byteless DEFAULT).
fn sighash_name(kind: anvil_core::SighashKind) -> String {
    use anvil_core::SighashBase;
    let base = match kind.base {
        SighashBase::All => "SIGHASH_ALL",
        SighashBase::None => "SIGHASH_NONE",
        SighashBase::Single => "SIGHASH_SINGLE",
        SighashBase::TaprootDefault => "SIGHASH_DEFAULT",
    };
    if kind.anyonecanpay {
        format!("{base}|SIGHASH_ANYONECANPAY")
    } else {
        base.into()
    }
}

/// One signature's verdict as one sentence: a break warns, a survivor
/// names what it commits to (the user's order).
fn signature_sentence(report: &anvil_core::SignatureReport) -> String {
    use anvil_core::SignatureVerdict;
    let name = sighash_name(report.kind);
    match &report.verdict {
        SignatureVerdict::Invalidated { reason } => {
            format!(
                "{name} signature NO LONGER COMMITS to the edited bytes: {}",
                break_sentence(reason)
            )
        }
        SignatureVerdict::Unaffected { commitment } => format!(
            "{name} signature still commits to: {} ({}; {})",
            commitment.outputs, commitment.inputs, commitment.also
        ),
    }
}

/// The break's reason as a fragment of the warning sentence.
fn break_sentence(reason: &anvil_core::CommitmentBreak) -> String {
    use anvil_core::CommitmentBreak;
    match reason {
        CommitmentBreak::OutputCommitmentChanged => {
            "the outputs it commits to changed or moved".into()
        }
        CommitmentBreak::InputVectorChanged => "the input vector it commits to changed".into(),
        CommitmentBreak::OwnOutpointChanged => "this input's own outpoint changed".into(),
        CommitmentBreak::FieldChanged { field } => {
            format!("the {field} field it commits to changed")
        }
        CommitmentBreak::OwnSequenceChanged => "this input's own sequence changed".into(),
    }
}

fn invalidation_sentence(reason: &anvil_core::InvalidationReason) -> String {
    match reason {
        anvil_core::InvalidationReason::OutputSetChanged => {
            "signatures commit to the output set".into()
        }
        anvil_core::InvalidationReason::InputSetChanged => "the input set changed".into(),
        anvil_core::InvalidationReason::FieldEdited(field) => format!(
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

fn warning_sentence(warning: &anvil_core::EditWarning) -> String {
    match warning {
        anvil_core::EditWarning::NonzeroOpReturnValue => {
            "an OP_RETURN output carries a nonzero value; the value is unrecoverable".into()
        }
        anvil_core::EditWarning::NonstandardOpReturnPayload => "the OP_RETURN payload exceeds the 80-byte standardness limit; nodes may refuse to relay".into(),
        anvil_core::EditWarning::NonstandardBareMultisigKeys => "the bare multisig output has more than 3 keys; consensus-valid but nonstandard to relay".into(),
        anvil_core::EditWarning::UnknownSignatureMaterial => {
            "some input's signature material could not be read; the verdicts make no claim about it -- check in the signer".into()
        }
    }
}

fn edit_report(outcome: &anvil_core::EditOutcome, what: &str) -> InspectionReport {
    let view = edit_view(outcome);
    let any_broken = !view.invalidated_inputs.is_empty();
    // The Unknown-material honesty: when the report carries the
    // unknown-material warning, "no signatures" would be a false
    // claim -- the badge names the silence.
    let unknown_material = outcome.report.warnings.iter().any(|warning| match warning {
        anvil_core::EditWarning::UnknownSignatureMaterial => true,
        anvil_core::EditWarning::NonzeroOpReturnValue
        | anvil_core::EditWarning::NonstandardOpReturnPayload
        | anvil_core::EditWarning::NonstandardBareMultisigKeys => false,
    });
    let (badge, conclusion) = if !any_broken
        && view.signature_verdicts.is_empty()
        && !unknown_material
    {
        (
            Badge::new(BadgeKind::Decoded, "Edited"),
            format!("{what} applied cleanly; the transaction carried no signatures."),
        )
    } else if !any_broken && unknown_material {
        (
            Badge::new(BadgeKind::Decoded, "Edited, signature status unknown"),
            format!(
                "{what} applied; some input's signature material could not be read, so no verdict covers it. Check in the signer."
            ),
        )
    } else if any_broken {
        (
            Badge::new(BadgeKind::Decoded, "Edited, signatures invalidated"),
            format!("{what} applied; existing signatures no longer commit to the edited bytes."),
        )
    } else {
        (
            Badge::new(BadgeKind::Decoded, "Edited, signatures unaffected"),
            format!("{what} applied; the existing signatures still commit to what they signed."),
        )
    };
    let mut rows = vec![Row::hex(
        "Edited transaction (hex)",
        view.edited_tx_hex.clone(),
    )];
    for verdicts in &view.signature_verdicts {
        for (position, sentence) in verdicts.signatures.iter().enumerate() {
            rows.push(Row::text(
                format!(
                    "Input #{} signature {} ({})",
                    verdicts.input, position, verdicts.era
                ),
                sentence.clone(),
            ));
        }
    }
    for invalidated in &view.invalidated_inputs {
        rows.push(Row::text(
            format!("Input #{} invalidated", invalidated.input),
            invalidated.reason.clone(),
        ));
    }
    for warning in &view.warnings {
        rows.push(Row::text("Warning", warning.clone()));
    }
    let reason = if any_broken {
        "A signature commits to the bytes the edit changed, so those signatures are dead.".into()
    } else if view.signature_verdicts.is_empty() {
        "Nothing the edit touched was signed before it.".into()
    } else {
        "Every signature's sighash type commits to data the edit left alone; each names what it covers.".into()
    };
    InspectionReport {
        heading: what.to_string(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence: view
                .signature_verdicts
                .iter()
                .flat_map(|row| {
                    row.signatures
                        .iter()
                        .map(|s| format!("input {}: {s}", row.input))
                })
                .collect(),
            next_action: "Verify the edited transaction, then sign it again before broadcasting."
                .into(),
        },
    }
}

// --- typed doors -----------------------------------------------------------

/// Decodes a raw transaction from hex into the full decode report.
pub fn tx_decode_typed(tx_hex: &str) -> Result<anvil_core::DecodeReport, WasmError> {
    decode_hex(tx_hex).map_err(WasmError::rejected)
}

/// The loaded transaction's own per-input spend facts: for each
/// input, the serialized spend weight its scriptsig and witness
/// actually carry (the scriptsig at 4x, the witness at 1x), with the
/// witness marker+flag's 2 wu charged to the FIRST witness-carrying
/// input - so the weights' sum is the loaded transaction's exact
/// spend cost. The edited draft's estimate reads these as FACTS: an
/// input kind whose spend size is unknowable from the prevout script
/// alone (P2SH, P2WSH, script-path taproot) still sizes exactly as
/// the loaded transaction did.
pub fn tx_input_spend_weights_typed(tx_hex: &str) -> Result<Vec<u64>, WasmError> {
    let report = decode_hex(tx_hex).map_err(WasmError::rejected)?;
    let mut weights = Vec::with_capacity(report.inputs.len());
    let mut marker_spent = false;
    let tx_is_segwit = report
        .inputs
        .iter()
        .any(|input| !input.witness_items.is_empty());
    for input in &report.inputs {
        // The cost is relative to the script-less form the draft's
        // skeleton assembles (the empty scriptsig's one-byte varint
        // is already there): an empty scriptsig costs nothing beyond
        // it; a non-empty one costs its bytes plus the varint's own
        // growth past one byte (a scriptsig of 253+ bytes widens it
        // to three).
        let scriptsig_len = input.script_sig_hex.len() / 2;
        let mut weight = if scriptsig_len == 0 {
            0
        } else {
            let varint_bytes = if scriptsig_len < 253 { 1 } else { 3 };
            4 * u64::try_from(scriptsig_len + varint_bytes - 1)
                .map_err(|_| WasmError::msg("the input's spend weight overflows"))?
        };
        // In a segwit transaction EVERY input serializes a witness
        // stack: a legacy input's empty stack still costs the one
        // item-count byte.
        if tx_is_segwit && input.witness_items.is_empty() {
            weight += 1;
        }
        if !input.witness_items.is_empty() {
            weight += 1;
            for item in &input.witness_items {
                // The item's length varint widens to three bytes from
                // 253 (a script-path taproot's script item does).
                let item_len = item.len() / 2;
                let len_varint = if item_len < 253 { 1 } else { 3 };
                weight += u64::try_from(len_varint + item_len)
                    .map_err(|_| WasmError::msg("the witness item's cost overflows"))?;
            }
            if !marker_spent {
                weight += 2;
                marker_spent = true;
            }
        }
        weights.push(weight);
    }
    Ok(weights)
}

/// Walks the raw bytes and reports every field's offset and length.
pub fn tx_structure_typed(tx_hex: &str) -> Result<anvil_core::StructureReport, WasmError> {
    let (tx, raw) = parse_raw(tx_hex)?;
    structure(&tx, &raw).map_err(WasmError::rejected)
}

/// Runs the layered validity check: parse, structure, signature
/// material. Never fails: every layer failure is reported data.
pub fn tx_validity_typed(tx_hex: &str) -> ValidityReport {
    validity_hex(tx_hex)
}

/// Whether any input lacks signature material: the engine's own
/// completeness distinction, read from the layered validity's
/// per-input statuses. An unsigned transaction's size is not final
/// (signing grows it), so a fee rate over it is an estimate; a
/// transaction whose every input carries signature material sizes
/// exactly. A layer that never ran is treated as unfinished.
pub fn unsigned_inputs_present(tx_hex: &str) -> bool {
    match &validity_hex(tx_hex).signatures {
        SignatureLayer::PerInput(statuses) => statuses.iter().any(|status| match status {
            SignatureStatus::Unsigned => true,
            SignatureStatus::Signed { evidence: _ } | SignatureStatus::Unknown { reason: _ } => {
                false
            }
        }),
        SignatureLayer::NotReached => true,
    }
}

/// The verify page's next step from the signature layer: one pure
/// decision over the per-input statuses, so the UI only renders it.
/// Any unclassifiable input, an empty input list, or a layer that
/// never ran is "unknown"; all-signed is "signed"; none signed is
/// "unsigned"; a mix is "incomplete".
pub fn signature_action(layer: &SignatureLayer) -> (&'static str, &'static str) {
    let unknown = ("unknown", "Recheck transaction");
    let SignatureLayer::PerInput(inputs) = layer else {
        return unknown;
    };
    let mut signed = 0;
    for status in inputs {
        match status {
            SignatureStatus::Unknown { reason: _ } => return unknown,
            SignatureStatus::Signed { evidence: _ } => signed += 1,
            SignatureStatus::Unsigned => {}
        }
    }
    match (signed, inputs.len()) {
        (_, 0) => unknown,
        (0, _) => ("unsigned", "Sign transaction"),
        (count, total) if count == total => ("signed", "Review broadcast"),
        _ => ("incomplete", "Sign remaining inputs"),
    }
}

pub fn counts(inputs: usize, outputs: usize) -> String {
    format!("Inputs: {inputs}, outputs: {outputs}")
}

/// Keep all payments visible, including those outside the requested sighash scope.
pub fn authorization_rows(
    hex: &str,
    index: u64,
    prevouts: &[Option<TxOutSpec>],
    profile: anvil_chain::ChainProfile,
) -> Result<Vec<Row>, WasmError> {
    use bitcoin::hex::DisplayHex as _;
    let tx = parse_tx_hex(hex)?;
    let input = tx
        .input
        .get(narrow(index)?)
        .ok_or_else(|| WasmError::msg("Input index out of range."))?;
    let selected = prevouts
        .get(crate::support::narrow(index)?)
        .and_then(Option::as_ref)
        .ok_or_else(|| {
            WasmError::msg("Supply the selected input's previous output before signing.")
        })?;
    let mut rows = vec![
        Row::number("Signing input", index),
        Row::text("Signing outpoint", input.previous_output.to_string()),
        Row::sats("Previous output (sats)", selected.value_sats),
        Row::hex("Previous output script", &selected.script_pubkey_hex),
    ];
    let mut total = 0_u64;
    for (i, output) in tx.output.iter().enumerate() {
        let label = format!("Output #{i} recipient");
        rows.push(
            match bitcoin::Address::from_script(
                &output.script_pubkey,
                bitcoin::Network::from(profile),
            ) {
                Ok(address) => Row::address(label, address.to_string()),
                Err(_) => Row::text(label, "Custom script (no address)"),
            },
        );
        let sats = output.value.to_sat();
        total = total
            .checked_add(sats)
            .ok_or_else(|| WasmError::msg("Output total overflow."))?;
        rows.push(Row::hex(
            format!("Output #{i} script"),
            output.script_pubkey.as_bytes().as_hex().to_string(),
        ));
        rows.push(Row::sats(format!("Output #{i} (sats)"), sats));
    }
    rows.push(Row::sats("Total outputs (sats)", total));
    let values: Vec<_> = prevouts
        .iter()
        .map(|p| p.as_ref().map(|out| out.value_sats))
        .collect();
    // The sign spending summary's fee figure carries both units (sats
    // plus sats/vByte) when it is exact, and names what is missing when
    // it is not (D-2-5).
    let (estimate, vsize, _rate) = tx_fee_typed(hex, &values)?;
    rows.push(match estimate {
        FeeEstimate::Exact(amount) => {
            // The sats figure is exact; the rate is labeled estimated
            // exactly where the size it divides is not final (the
            // build report's own distinction, the round-14 finding).
            if unsigned_inputs_present(hex) {
                Row::text("Fee", unsigned_fee_line_text(amount.to_sat(), vsize))
            } else {
                Row::text("Fee", fee_line_text(amount.to_sat(), vsize))
            }
        }
        FeeEstimate::Unknown { missing_count: _ } => {
            Row::text("Fee", "Unknown: missing previous output values")
        }
    });
    Ok(rows)
}

/// Computes the fee from the inputs' prevout values: the estimate,
/// the transaction's vsize, and the rate when the fee is known.
pub fn tx_fee_typed(
    tx_hex: &str,
    prevout_values_sats: &[Option<u64>],
) -> Result<(FeeEstimate, u64, Option<FeeRate>), WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    crate::analysis::unique_inputs(&tx)?;
    let prevouts: Vec<Option<Amount>> = prevout_values_sats
        .iter()
        .map(|value| value.map(Amount::from_sat))
        .collect();
    let estimate = fee(&tx, &prevouts).map_err(WasmError::rejected)?;
    let report = decode_hex(tx_hex).map_err(WasmError::rejected)?;
    let rate = fee_rate(&estimate, report.vsize);
    Ok((estimate, widen(report.vsize), rate))
}

/// Runs the standardness dust check on every output, in output order.
pub fn tx_dust_typed(tx_hex: &str) -> Result<Vec<DustCheck>, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    Ok(tx.output.iter().map(standardness_dust).collect())
}

/// Diffs two transactions field by field.
pub fn tx_diff_typed(tx_hex_a: &str, tx_hex_b: &str) -> Result<TransactionDiff, WasmError> {
    let a = parse_tx_hex(tx_hex_a)?;
    let b = parse_tx_hex(tx_hex_b)?;
    Ok(diff(&a, &b))
}

/// Parses one input's spending spec into the engine's `TxIn`.
fn parse_txin(
    previous_txid: &str,
    previous_vout: u32,
    script_sig_hex: &str,
    sequence: u32,
    witness_items: &[String],
) -> Result<TxIn, WasmError> {
    let script_sig = ScriptBuf::from_hex(script_sig_hex).map_err(WasmError::rejected)?;
    let items: Result<Vec<Vec<u8>>, WasmError> = witness_items
        .iter()
        .enumerate()
        .map(|(position, item)| {
            // An empty cell decodes as a 0-byte element and would ride
            // the transaction silently (spec 6: unexpected input is
            // never silent corruption); the comma form cannot express
            // an empty item, so it is refused with its position.
            if item.trim().is_empty() {
                return Err(WasmError::msg(format!(
                    "the witness item at position {position} is empty; drop it from the list instead"
                )));
            }
            Vec::from_hex(item).map_err(WasmError::rejected)
        })
        .collect();
    let txid = previous_txid.parse().map_err(|_| {
        WasmError::msg(format!(
            "previous transaction ID {previous_txid:?} is not a 32-byte transaction id in hex"
        ))
    })?;
    Ok(TxIn {
        previous_output: bitcoin::OutPoint {
            txid,
            vout: previous_vout,
        },
        script_sig,
        sequence: Sequence::from_consensus(sequence),
        witness: Witness::from_slice(&items?),
    })
}

/// Adds an input. The added input carries no signature and must be
/// signed later.
pub fn tx_edit_add_input_typed(
    tx_hex: &str,
    spec: &InputSpec,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let input = parse_txin(
        &spec.previous_txid,
        spec.previous_vout,
        &spec.script_sig_hex,
        spec.sequence,
        &spec.witness_items,
    )?;
    add_input(&tx, input).map_err(WasmError::rejected)
}

/// Removes the input at `index`.
pub fn tx_edit_remove_input_typed(
    tx_hex: &str,
    index: u64,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    remove_input(&tx, narrow(index)?).map_err(WasmError::rejected)
}

/// Replaces the input at `index` in place.
pub fn tx_edit_replace_input_typed(
    tx_hex: &str,
    index: u64,
    spec: &InputSpec,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let input = parse_txin(
        &spec.previous_txid,
        spec.previous_vout,
        &spec.script_sig_hex,
        spec.sequence,
        &spec.witness_items,
    )?;
    replace_input(&tx, narrow(index)?, input).map_err(WasmError::rejected)
}

/// Moves input `from` to position `to`.
pub fn tx_edit_reorder_input_typed(
    tx_hex: &str,
    from: u64,
    to: u64,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    reorder_input(&tx, narrow(from)?, narrow(to)?).map_err(WasmError::rejected)
}

/// Appends an output paying a raw scriptPubKey.
pub fn tx_edit_add_output_typed(
    tx_hex: &str,
    value_sats: u64,
    script_pubkey_hex: &str,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let script_pubkey = ScriptBuf::from_hex(script_pubkey_hex).map_err(WasmError::rejected)?;
    add_output(
        &tx,
        TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey,
        },
    )
    .map_err(WasmError::rejected)
}

/// Removes the output at `index`.
pub fn tx_edit_remove_output_typed(
    tx_hex: &str,
    index: u64,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    remove_output(&tx, narrow(index)?).map_err(WasmError::rejected)
}

/// Replaces the output at `index` in place.
pub fn tx_edit_replace_output_typed(
    tx_hex: &str,
    index: u64,
    value_sats: u64,
    script_pubkey_hex: &str,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let script_pubkey = ScriptBuf::from_hex(script_pubkey_hex).map_err(WasmError::rejected)?;
    replace_output(
        &tx,
        narrow(index)?,
        TxOut {
            value: Amount::from_sat(value_sats),
            script_pubkey,
        },
    )
    .map_err(WasmError::rejected)
}

/// Moves output `from` to position `to`.
pub fn tx_edit_reorder_output_typed(
    tx_hex: &str,
    from: u64,
    to: u64,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    reorder_output(&tx, narrow(from)?, narrow(to)?).map_err(WasmError::rejected)
}

/// Sets the transaction version.
pub fn tx_edit_set_version_typed(
    tx_hex: &str,
    version: i32,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    set_version(&tx, Version(version)).map_err(WasmError::rejected)
}

/// Sets the locktime (consensus form: height below 500000000, else time).
pub fn tx_edit_set_locktime_typed(
    tx_hex: &str,
    locktime: u32,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    set_locktime(&tx, bitcoin::absolute::LockTime::from_consensus(locktime))
        .map_err(WasmError::rejected)
}

/// Sets the sequence of the input at `index`.
pub fn tx_edit_set_sequence_typed(
    tx_hex: &str,
    index: u64,
    sequence: u32,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    set_sequence(&tx, narrow(index)?, Sequence::from_consensus(sequence))
        .map_err(WasmError::rejected)
}

/// The replay mark's payload: exactly one recipe (an enum, so an
/// impossible combination is unrepresentable).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkPayload {
    /// Raw payload bytes, hex.
    Hex(String),
    /// A UTF-8 message, encoded as the payload.
    Message(String),
    /// The engine's default mark (`REPLAY_MARK_DEFAULT_PAYLOAD`).
    Default,
}

/// Appends the zero-value OP_RETURN replay mark.
pub fn tx_replay_mark_typed(
    tx_hex: &str,
    payload: &MarkPayload,
) -> Result<anvil_core::EditOutcome, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let data: Vec<u8> = match payload {
        MarkPayload::Hex(hex) => Vec::from_hex(hex).map_err(WasmError::rejected)?,
        MarkPayload::Message(message) => message.as_bytes().to_vec(),
        MarkPayload::Default => anvil_core::REPLAY_MARK_DEFAULT_PAYLOAD.to_vec(),
    };
    replay_mark(&tx, &data).map_err(WasmError::rejected)
}

// --- report formation (pure; the UI renders these verbatim) ---------------

/// One evidence group's or row's human label: the group's noun with
/// the raw zero-based index (Bitcoin convention: the first input is
/// input 0, the first output is vout 0; the displayed index IS the
/// protocol index everywhere).
pub fn human_index_label(noun: &str, index: usize) -> String {
    format!("{noun} #{index}")
}

/// The decode report as an inspection report (D-2-4).
pub fn tx_decode_report(
    report: &anvil_core::DecodeReport,
    profile: anvil_chain::ChainProfile,
) -> InspectionReport {
    let mut evidence = Vec::new();
    for (index, input) in report.inputs.iter().enumerate() {
        let mut rows = vec![
            Row::text(
                "Spent output",
                format!("{}:{}", input.previous_txid, input.previous_vout),
            ),
            Row::hex("scriptSig", input.script_sig_hex.clone()),
        ];
        if !input.script_sig_asm.is_empty() {
            rows.push(Row::asm("scriptSig asm", input.script_sig_asm.clone()));
        }
        rows.push(Row::text("Sequence", input.sequence.to_string()));
        rows.push(Row::text(
            "Replaceable (BIP 125)",
            if input.rbf {
                "signaled"
            } else {
                "not signaled"
            },
        ));
        if !input.witness_items.is_empty() {
            rows.push(Row::text(
                "Witness stack",
                format!("{} items", input.witness_items.len()),
            ));
            for (item, data) in input.witness_items.iter().enumerate() {
                rows.push(Row::hex(format!("Witness item {item}"), data.clone()));
            }
        }
        evidence.push(EvidenceGroup::new(human_index_label("Input", index), rows));
    }
    for (index, output) in report.outputs.iter().enumerate() {
        evidence.push(EvidenceGroup::new(
            human_index_label("Output", index),
            vec![
                Row::sats("Value", output.value.to_sat()),
                Row::hex("scriptPubKey", output.script_pubkey_hex.clone()),
                Row::asm("scriptPubKey asm", output.script_pubkey_asm.clone()),
                Row::text("Type", output_type_text(output, profile)),
            ],
        ));
    }
    InspectionReport {
        heading: "Decoded transaction".into(),
        badge: Badge::new(BadgeKind::Decoded, "Decoded"),
        rows: vec![
            Row::text("TXID", report.txid.to_string()),
            Row::text("WTXID", report.wtxid.to_string()),
            // The wire's own bits: the version is a 4-byte little-endian
            // value on the wire; the display names it exactly, even for
            // the non-standard values an i32 read renders negative.
            Row::number(
                "Version",
                u64::from(u32::from_le_bytes(report.version.0.to_le_bytes())),
            ),
            Row::text("Lock time", report.locktime.to_consensus_u32().to_string()),
            Row::number("Total size (bytes)", widen(report.total_size)),
            Row::number("Stripped size (bytes)", widen(report.stripped_size)),
            Row::number("Virtual size (vbytes)", widen(report.vsize)),
            Row::number("Weight units", report.weight),
        ],
        evidence,
        verdict: Verdict {
            conclusion: "The bytes decode into a well-formed transaction; this is a reading, not a validation.".into(),
            reason: "Every field parsed within the consensus encoding; no claim is made about signatures or policy.".into(),
            evidence: vec![format!("txid {}", report.txid), counts(report.inputs.len(), report.outputs.len())],
            next_action: "The encoding and structure check out here; spend validity needs the spent outputs and signatures. Sign the inputs, then review the fee and each signature before broadcasting."
                .into(),
        },
    }
}

/// One output's Type row: the classified script type, plus the address
/// it pays under the report's chain profile when the script is an
/// address form. P2SH and P2WSH name the missing spend condition: the
/// script hash commits to a redeem/witness script the transaction does
/// not carry. A bare multisig renders its threshold; a nonstandard
/// script renders its honest verdict, never a near-miss guess.
fn output_type_text(output: &anvil_core::OutputReport, profile: ChainProfile) -> String {
    let class = output.script_class;
    let script = ScriptBuf::from_hex(&output.script_pubkey_hex)
        .expect("the decode report's own scriptPubKey hex re-parses");
    match class {
        anvil_core::ScriptClass::P2pkh
        | anvil_core::ScriptClass::P2wpkh
        | anvil_core::ScriptClass::P2tr => {
            address_form_text(script.as_script(), profile, class, "")
        }
        anvil_core::ScriptClass::P2sh => address_form_text(
            script.as_script(),
            profile,
            class,
            "; spending needs the redeem script",
        ),
        anvil_core::ScriptClass::P2wsh => address_form_text(
            script.as_script(),
            profile,
            class,
            "; spending needs the witness script",
        ),
        anvil_core::ScriptClass::P2pk
        | anvil_core::ScriptClass::OpReturn
        | anvil_core::ScriptClass::Multisig { m: _, n: _ }
        | anvil_core::ScriptClass::BareData
        | anvil_core::ScriptClass::NonStandard => class.to_string(),
    }
}

/// The Type text for a classified address form: type, address, and the
/// named profile the address was derived under (D-2-2: the profile is
/// always visible and always matters).
fn address_form_text(
    script: &bitcoin::Script,
    profile: ChainProfile,
    class: anvil_core::ScriptClass,
    spend_note: &str,
) -> String {
    let address = crate::address::script_address(script, profile)
        .expect("a classified address form derives its address");
    format!("{class} - {address} (the address under {profile}{spend_note})")
}

/// The structure report as an inspection report.
pub fn tx_structure_report(report: &anvil_core::StructureReport) -> InspectionReport {
    let mut evidence = Vec::new();
    evidence.push(EvidenceGroup::new(
        "Header",
        vec![
            byte_row("Version", &report.version),
            Row::number("Total length (bytes)", widen(report.total_len)),
        ],
    ));
    if let Some(marker_flag) = &report.marker_flag {
        evidence.push(EvidenceGroup::new(
            "SegWit marker and flag",
            vec![
                byte_row(
                    "Marker",
                    &anvil_core::ByteField {
                        offset: marker_flag.marker_offset,
                        byte_len: 1,
                    },
                ),
                byte_row(
                    "Flag",
                    &anvil_core::ByteField {
                        offset: marker_flag.flag_offset,
                        byte_len: 1,
                    },
                ),
            ],
        ));
    }
    for (index, input) in report.inputs.iter().enumerate() {
        evidence.push(EvidenceGroup::new(
            format!("{} bytes", human_index_label("Input", index)),
            vec![
                byte_row("Previous txid", &input.previous_txid),
                byte_row("Previous vout", &input.previous_vout),
                varint_row("scriptSig length", &input.script_sig_len),
                byte_row("scriptSig", &input.script_sig),
                byte_row("Sequence", &input.sequence),
            ],
        ));
    }
    for (index, output) in report.outputs.iter().enumerate() {
        evidence.push(EvidenceGroup::new(
            format!("{} bytes", human_index_label("Output", index)),
            vec![
                byte_row("Value", &output.value),
                varint_row("scriptPubKey length", &output.script_pubkey_len),
                byte_row("scriptPubKey", &output.script_pubkey),
            ],
        ));
    }
    for (index, witness) in report.witnesses.iter().enumerate() {
        let mut rows = vec![varint_row("Item count", &witness.item_count)];
        for (item, structure) in witness.items.iter().enumerate() {
            rows.push(varint_row(format!("Item {item} length"), &structure.len));
            rows.push(byte_row(format!("Item {item} data"), &structure.data));
        }
        evidence.push(EvidenceGroup::new(
            format!("{} witness", human_index_label("Input", index)),
            rows,
        ));
    }
    evidence.push(EvidenceGroup::new(
        "Footer",
        vec![byte_row("Lock time", &report.lock_time)],
    ));
    InspectionReport {
        heading: "Byte structure".into(),
        badge: Badge::new(BadgeKind::Decoded, "Walked"),
        rows: vec![Row::number("Total length (bytes)", widen(report.total_len))],
        evidence,
        verdict: Verdict {
            conclusion: "Every byte is accounted for by a named field.".into(),
            reason:
                "The walk covered version, inputs, outputs, witnesses, and lock time end to end."
                    .into(),
            evidence: vec![format!(
                "{}, witness stacks: {}",
                counts(report.inputs.len(), report.outputs.len()),
                report.witnesses.len()
            )],
            next_action: "Use the offsets to point at any byte you want to explain or check."
                .into(),
        },
    }
}

fn byte_row(label: impl Into<String>, field: &anvil_core::ByteField) -> Row {
    Row::text(
        label,
        format!("byte {}, {} long", field.offset, field.byte_len),
    )
}

fn varint_row(label: impl Into<String>, varint: &anvil_core::VarInt) -> Row {
    Row::text(
        label,
        format!(
            "value {}, at byte {}, {} bytes, {}",
            varint.value,
            varint.offset,
            varint.byte_len,
            if varint.canonical {
                "canonical"
            } else {
                "non-minimal"
            }
        ),
    )
}

/// The validity report as an inspection report. Distinguishes verified
/// (every layer checked and passing), unknown (signatures cannot be
/// checked without prevout material or are absent), and rejected.
pub fn tx_validity_report(report: &ValidityReport) -> InspectionReport {
    let mut rows = Vec::new();
    let mut evidence = Vec::new();
    let (badge, conclusion, reason, next_action) = match (&report.parse, &report.structure) {
        (ParseStatus::Error(class), _) => (
            Badge::new(BadgeKind::Rejected, "Rejected"),
            "The bytes are not a transaction that consensus could even read.".into(),
            format!("The parse layer failed: {class:?}."),
            "Check the hex for truncation or corruption and paste it again.".into(),
        ),
        (ParseStatus::Ok, StructuralStatus::Error { reason }) => (
            Badge::new(BadgeKind::Rejected, "Rejected"),
            "The transaction parses but its shape is not one consensus accepts.".into(),
            format!(
                "The structure layer failed: {}.",
                structural_issue_sentence(reason)
            ),
            "Fix the structural problem named in the evidence before signing.".into(),
        ),
        (ParseStatus::Ok, StructuralStatus::NotReached) => (
            Badge::new(BadgeKind::Unknown, "Unknown"),
            "The structural layer never ran, so the transaction cannot be judged.".into(),
            "The parse layer's outcome left the structure check unreached.".into(),
            "Re-run the check with the complete transaction hex.".into(),
        ),
        (ParseStatus::Ok, StructuralStatus::Ok) => match &report.signatures {
            SignatureLayer::NotReached => (
                Badge::new(BadgeKind::Unknown, "Unknown"),
                "The parse and structure layers pass; the signature layer never ran.".into(),
                "The signature check depends on layers that did not complete.".into(),
                "Re-run the check with the complete transaction hex.".into(),
            ),
            SignatureLayer::PerInput(statuses) => {
                // One exhaustive pass counts every status; a new
                // SignatureStatus must join this tally.
                let mut signed = 0usize;
                let mut unsigned = 0usize;
                let mut unknown = 0usize;
                for status in statuses {
                    match status {
                        SignatureStatus::Signed { evidence: _ } => signed += 1,
                        SignatureStatus::Unsigned => unsigned += 1,
                        SignatureStatus::Unknown { reason: _ } => unknown += 1,
                    }
                }
                if signed + unsigned + unknown != statuses.len() {
                    // Unreachable by construction; every status is one of the three.
                    (
                        Badge::new(BadgeKind::Unknown, "Unknown"),
                        "The signature layer returned an unrecognized status.".into(),
                        "A status fell outside the known classification.".into(),
                        "Inspect the per-input evidence.".into(),
                    )
                } else if unsigned == statuses.len() {
                    (
                        Badge::new(BadgeKind::Unknown, "Unsigned"),
                        format!("Unsigned inputs: {unsigned}."),
                        "No input carries signature material; the transaction cannot be spent as-is.".into(),
                        "Sign the transaction, then verify it again.".into(),
                    )
                } else if unknown > 0 {
                    (
                        Badge::new(BadgeKind::Unknown, "Partly checkable"),
                        format!("Inputs with signatures: {signed} of {}; unclassified: {unknown}.", statuses.len()),
                        "A scriptSig that is not push-only cannot be assessed from its bytes alone.".into(),
                        "Inspect the named inputs' scripts to classify them by hand.".into(),
                    )
                } else if unsigned > 0 {
                    (
                        Badge::new(BadgeKind::Unknown, "Incomplete"),
                        format!("Inputs with signature material: {signed}; unsigned: {unsigned}."),
                        "Signature presence alone does not establish validity.".into(),
                        "Sign the remaining inputs and check each signature against its spent output.".into(),
                    )
                } else {
                    (
                        Badge::new(BadgeKind::Verified, "Structurally verified"),
                        format!("Parse, structure, and signature presence all check out ({signed} signed, {unsigned} unsigned)."),
                        "This layer checks signature PRESENCE, not validity: validity needs the spent outputs.".into(),
                        "Explain a signature with the sighash tool before trusting an input.".into(),
                    )
                }
            }
        },
    };
    match &report.parse {
        ParseStatus::Ok => rows.push(Row::text("Parse layer", "passed")),
        ParseStatus::Error(class) => {
            rows.push(Row::text("Parse layer", format!("failed: {class:?}")))
        }
    }
    match &report.structure {
        StructuralStatus::Ok => rows.push(Row::text("Structure layer", "passed")),
        StructuralStatus::Error { reason } => rows.push(Row::text(
            "Structure layer",
            format!("failed: {}", structural_issue_sentence(reason)),
        )),
        StructuralStatus::NotReached => rows.push(Row::text("Structure layer", "not reached")),
    }
    match &report.signatures {
        SignatureLayer::NotReached => rows.push(Row::text("Signature layer", "not reached")),
        SignatureLayer::PerInput(statuses) => {
            for (index, status) in statuses.iter().enumerate() {
                rows.push(Row::text(
                    human_index_label("Input", index),
                    status_sentence(status),
                ));
            }
        }
    }
    if let StructuralStatus::Error { reason } = &report.structure {
        evidence.push(EvidenceGroup::new(
            "Structural failure",
            vec![Row::text("Issue", structural_issue_sentence(reason))],
        ));
    }
    let observations = rows
        .iter()
        .map(|row| format!("{}: {}", row.label, row.value))
        .collect();
    InspectionReport {
        heading: "Layered validity".into(),
        badge,
        rows,
        evidence,
        verdict: Verdict {
            conclusion,
            reason,
            evidence: observations,
            next_action,
        },
    }
}

fn status_sentence(status: &SignatureStatus) -> String {
    match status {
        SignatureStatus::Signed { evidence } => format!("signed ({})", evidence_sentence(evidence)),
        SignatureStatus::Unsigned => "unsigned: no signature material present".into(),
        SignatureStatus::Unknown { reason } => match reason {
            SignatureUnknownReason::ScriptSigNotPushOnly => {
                "unknown: the scriptSig is not push-only, so its bytes cannot be read as signatures"
                    .into()
            }
        },
    }
}

fn evidence_sentence(evidence: &SignatureEvidence) -> &'static str {
    match evidence {
        SignatureEvidence::ScriptSig => "signature material in the scriptSig",
        SignatureEvidence::Witness => "signature material in the witness",
        SignatureEvidence::ScriptSigAndWitness => {
            "signature material in both scriptSig and witness"
        }
    }
}

fn structural_issue_sentence(issue: &StructuralIssue) -> String {
    match issue {
        StructuralIssue::EmptyInputs => "the transaction has no inputs".into(),
        StructuralIssue::EmptyOutputs => "the transaction has no outputs".into(),
        StructuralIssue::TrailingBytes { offset } => {
            format!("unexpected trailing bytes start at offset {offset}")
        }
        StructuralIssue::LayoutMismatch(detail) => format!(
            "byte layout disagrees with the parse: {}",
            structure_error_sentence(detail)
        ),
    }
}

fn structure_error_sentence(error: &StructureError) -> String {
    match error {
        StructureError::TooShort { offset, needed } => {
            format!("the byte stream ends at {offset} but {needed} more bytes were needed")
        }
        StructureError::VarIntTooLarge { offset, value } => {
            format!("a varint at offset {offset} encodes {value}, larger than this encoding allows")
        }
        StructureError::CountMismatch {
            reported,
            actual,
            what,
        } => {
            format!("{what}: the count field says {reported} but {actual} were read")
        }
        StructureError::TrailingBytes { offset } => {
            format!("the structure walk has trailing bytes left at offset {offset}")
        }
        StructureError::UnsupportedSegwitFlag { offset, flag } => {
            format!(
                "a segwit marker was followed by flag {flag} at offset {offset}; only flag 1 exists"
            )
        }
    }
}

/// The fee report as an inspection report. The fee figure carries BOTH
/// units (exact sats plus the rate per virtual byte from the engine's
/// weight/4 ceil, integer math, no floats). Unknown fee is an unknown
/// badge naming the missing count -- never a fabricated number. The
/// rate is labeled estimated exactly where the size it divides is not
/// final (`unsigned_size`: unsigned inputs present, the engine's own
/// completeness distinction); the sats figure stays exact-labeled in
/// both cases (the round-14 finding). The Conclusion carries the two
/// facts as two clean statements (the round-15 finding); the Fee row
/// keeps the long qualification.
pub fn tx_fee_report(estimate: &FeeEstimate, vsize: u64, unsigned_size: bool) -> InspectionReport {
    let (badge, rows, conclusion, reason, next_action) = match estimate {
        FeeEstimate::Exact(amount) => {
            let fee_sat = amount.to_sat();
            let fee_row = if unsigned_size {
                Row::text("Fee", unsigned_fee_line_text(fee_sat, vsize))
            } else {
                Row::text("Fee", fee_line_text(fee_sat, vsize))
            };
            let conclusion = if unsigned_size {
                // Two clean statements (the round-15 finding): the
                // exact sats and the estimated rate never share one
                // parenthetical; the long qualification stays on the
                // Fee row above and in the build report's evidence.
                format!(
                    "The fee is exactly {} sats. The fee rate is estimated from the unsigned transaction size.",
                    crate::support::grouped(fee_sat)
                )
            } else {
                format!("The fee is exactly {}.", fee_line_text(fee_sat, vsize))
            };
            (
                Badge::new(BadgeKind::Verified, "Fee known"),
                vec![
                    fee_row,
                    Row::number("Virtual size (vbytes)", vsize),
                ],
                conclusion,
                "Every input's previous output value was supplied, so inputs minus outputs is exact.".into(),
                "Check the fee rate against what you are willing to pay, then verify the transaction.".into(),
            )
        }
        FeeEstimate::Unknown { missing_count } => (
            Badge::new(BadgeKind::Unknown, "Fee unknown"),
            vec![
                Row::text("Fee", "Unknown: missing previous output values"),
                Row::number("Inputs missing their value", widen(*missing_count)),
                Row::number("Virtual size (vbytes)", vsize),
            ],
            "The fee cannot be computed from the information supplied.".into(),
            format!(
                "{missing_count} input(s) are missing their previous output value, and the fee is inputs minus outputs."
            ),
            "Supply each input's exact previous output value and run the fee again.".into(),
        ),
    };
    InspectionReport {
        heading: "Fee report".into(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence: vec![format!("Virtual size: {vsize} vB.")],
            next_action,
        },
    }
}

/// The dust report as an inspection report. Dust is a RELAY-policy
/// fact, not a consensus failure (D-2-5's distinction).
pub fn tx_dust_report(checks: &[DustCheck]) -> InspectionReport {
    let mut rows = Vec::new();
    let mut dust_free = true;
    for (index, check) in checks.iter().enumerate() {
        match check {
            DustCheck::NotDust => rows.push(Row::text(
                human_index_label("Output", index),
                "not below its applicable dust threshold",
            )),
            DustCheck::Dust { minimal_non_dust } => {
                rows.push(Row::text(
                    human_index_label("Output", index),
                    format!("DUST: below the {} sats minimum", minimal_non_dust.to_sat()),
                ));
                dust_free = false;
            }
        }
    }
    let facts = rows
        .iter()
        .map(|row| format!("{}: {}", row.label, row.value))
        .collect();
    InspectionReport {
        heading: "Dust check (Core default relay policy)".into(),
        badge: Badge::new(
            if dust_free {
                BadgeKind::Verified
            } else {
                BadgeKind::Rejected
            },
            if dust_free { "No dust" } else { "Dust found" },
        ),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion: if dust_free {
                "No output falls below its applicable dust threshold.".into()
            } else {
                "Some outputs fall below Core's default dust thresholds.".into()
            },
            reason: "This relay-policy check compares each value with its script's dust threshold. It does not verify spendability or consensus validity.".into(),
            evidence: facts,
            next_action: if dust_free {
                "Continue to verification.".into()
            } else {
                "Raise the dust outputs' values or merge them into another output.".into()
            },
        },
    }
}

/// The diff as an inspection report.
pub fn tx_diff_report(diff: &TransactionDiff) -> InspectionReport {
    let mut rows = Vec::new();
    let mut evidence_facts = Vec::new();
    if let Some(version) = &diff.version {
        rows.push(Row::text("Version", format!("changed to {}", version.0)));
        evidence_facts.push("version changed".into());
    }
    if let Some(lock_time) = &diff.lock_time {
        rows.push(Row::text(
            "Lock time",
            format!("changed to {}", lock_time.to_consensus_u32()),
        ));
        evidence_facts.push("lock time changed".into());
    }
    for index in &diff.inputs.added {
        rows.push(Row::text("Inputs", format!("input {index} added")));
        evidence_facts.push(format!("input {index} added"));
    }
    for index in &diff.inputs.removed {
        rows.push(Row::text("Inputs", format!("input {index} removed")));
        evidence_facts.push(format!("input {index} removed"));
    }
    for changed in &diff.inputs.changed {
        rows.push(Row::text(
            "Inputs",
            format!(
                "input {} changed{}{}{}{}",
                changed.index,
                if changed.previous_output.is_some() {
                    ", spent output changed"
                } else {
                    ""
                },
                if changed.script_sig.is_some() {
                    ", scriptSig changed"
                } else {
                    ""
                },
                if changed.sequence.is_some() {
                    ", sequence changed"
                } else {
                    ""
                },
                if changed.witness.is_some() {
                    ", witness changed"
                } else {
                    ""
                },
            ),
        ));
        evidence_facts.push(format!("input {} changed", changed.index));
    }
    for index in &diff.outputs.added {
        rows.push(Row::text("Outputs", format!("output {index} added")));
        evidence_facts.push(format!("output {index} added"));
    }
    for index in &diff.outputs.removed {
        rows.push(Row::text("Outputs", format!("output {index} removed")));
        evidence_facts.push(format!("output {index} removed"));
    }
    for changed in &diff.outputs.changed {
        let value_text = changed
            .value
            .map(|value| format!("value changed to {}", money_text(value.to_sat())))
            .unwrap_or_else(|| "value unchanged".into());
        let script_text = if changed.script_pubkey.is_some() {
            ", scriptPubKey changed"
        } else {
            ""
        };
        rows.push(Row::text(
            "Outputs",
            format!(
                "output {} changed: {}{}",
                changed.index, value_text, script_text
            ),
        ));
        evidence_facts.push(format!("output {} changed", changed.index));
    }
    let same = rows.is_empty();
    if same {
        rows.push(Row::text("Fields", "no field differs"));
    }
    InspectionReport {
        heading: "Field diff".into(),
        badge: Badge::new(
            if same {
                BadgeKind::Verified
            } else {
                BadgeKind::Decoded
            },
            if same {
                "Identical"
            } else {
                "Differences found"
            },
        ),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion: if same {
                "The two transactions are the same transaction.".into()
            } else {
                format!(
                    "The transactions differ in {} place(s); every difference is listed above.",
                    evidence_facts.len()
                )
            },
            reason: if same {
                "Both decodes agree field by field."
            } else {
                "The diff walks version, lock time, inputs, and outputs and names each change."
            }
            .into(),
            evidence: evidence_facts,
            next_action: if same {
                "No action needed.".into()
            } else {
                "Verify the transaction you intend to keep.".into()
            },
        },
    }
}

/// The edit outcome as an inspection report.
pub fn tx_edit_report(outcome: &anvil_core::EditOutcome, what: &str) -> InspectionReport {
    edit_report(outcome, what)
}

/// Prevout rows for the evidence group of fee/sighash actions.
pub fn prevout_rows(prevouts: &[Option<TxOutSpec>]) -> Vec<Row> {
    prevouts
        .iter()
        .enumerate()
        .map(|(index, spec)| prevout_row(format!("Input #{index} previous output"), spec))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The signature layer's one decision, every state it can name:
    /// the fixture-status list per case and the exact (state, label)
    /// pair the verify page renders verbatim.
    #[rstest]
    #[case::not_reached(SignatureLayer::NotReached, ("unknown", "Recheck transaction"))]
    #[case::no_inputs(SignatureLayer::PerInput(vec![]), ("unknown", "Recheck transaction"))]
    #[case::unknown_input(
        SignatureLayer::PerInput(vec![
            SignatureStatus::Signed { evidence: SignatureEvidence::Witness },
            SignatureStatus::Unknown { reason: SignatureUnknownReason::ScriptSigNotPushOnly },
        ]),
        ("unknown", "Recheck transaction")
    )]
    #[case::all_signed(
        SignatureLayer::PerInput(vec![
            SignatureStatus::Signed { evidence: SignatureEvidence::ScriptSig },
            SignatureStatus::Signed { evidence: SignatureEvidence::Witness },
        ]),
        ("signed", "Review broadcast")
    )]
    #[case::none_signed(
        SignatureLayer::PerInput(vec![SignatureStatus::Unsigned, SignatureStatus::Unsigned]),
        ("unsigned", "Sign transaction")
    )]
    #[case::partly_signed(
        SignatureLayer::PerInput(vec![
            SignatureStatus::Signed { evidence: SignatureEvidence::ScriptSigAndWitness },
            SignatureStatus::Unsigned,
        ]),
        ("incomplete", "Sign remaining inputs")
    )]
    fn the_signature_action_names_the_next_step(
        #[case] layer: SignatureLayer,
        #[case] want: (&'static str, &'static str),
    ) {
        assert_eq!(signature_action(&layer), want);
    }
}
