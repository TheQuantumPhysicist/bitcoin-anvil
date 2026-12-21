//! The wasm door surface: every capability as one `#[wasm_bindgen]`
//! export, in one module, so the JS-visible list is enumerable and the
//! client README's parity table maps exactly it. Each door
//! deserializes one typed args struct (the boundary types are serde
//! types, sats exact), calls the typed door, and serializes the
//! report back. The typed doors beside them are the seam the DOM
//! wiring and the native tests use.

use crate::error::WasmError;
use bitcoin::hex::DisplayHex as _;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

/// Reads one typed args struct off a JsValue.
fn args<T: for<'de> serde::Deserialize<'de>>(value: &JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value.clone())
        .map_err(|error| JsValue::from(format!("unreadable arguments: {error}")))
}

/// Serializes a report (or any serde type) back out.
fn out<T: serde::Serialize>(value: &T) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(value)
        .map_err(|error| JsValue::from(format!("result serialization failed: {error}")))
}

fn reject(error: WasmError) -> JsValue {
    JsValue::from(error.detail)
}

impl From<WasmError> for JsValue {
    fn from(error: WasmError) -> Self {
        reject(error)
    }
}

fn profile_of(id: &str) -> Result<anvil_chain::ChainProfile, JsValue> {
    crate::profile::parse_profile(id).map_err(reject)
}

// --- profile: the header's always-visible selector --------------------------

#[wasm_bindgen]
pub fn chain_profiles() -> Result<JsValue, JsValue> {
    out(&crate::profile::chain_profiles_typed())
}

// --- tx: decode / structure / validity / fee / dust / diff ------------------

#[derive(serde::Deserialize)]
pub struct TxHexArgs {
    pub tx_hex: String,
}

#[derive(serde::Deserialize)]
pub struct TxFeeArgs {
    pub tx_hex: String,
    /// One slot per input; `null` where unknown.
    pub prevout_values_sats: Vec<Option<u64>>,
}

#[derive(serde::Deserialize)]
pub struct TxDiffArgs {
    pub tx_hex_a: String,
    pub tx_hex_b: String,
}

/// Decodes a raw transaction into the inspection report.
#[wasm_bindgen]
pub fn tx_decode(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxHexArgs = args(&arguments)?;
    let report = crate::tx::tx_decode_report(&crate::tx::tx_decode_typed(&typed.tx_hex)?);
    out(&report)
}

/// Walks the raw bytes and reports every field's offset and length.
#[wasm_bindgen]
pub fn tx_structure(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxHexArgs = args(&arguments)?;
    let report = crate::tx::tx_structure_report(&crate::tx::tx_structure_typed(&typed.tx_hex)?);
    out(&report)
}

/// Runs the layered validity check: parse, structure, signatures.
#[wasm_bindgen]
pub fn tx_validity(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxHexArgs = args(&arguments)?;
    let report = crate::tx::tx_validity_report(&crate::tx::tx_validity_typed(&typed.tx_hex));
    out(&report)
}

/// Computes the fee from the inputs' prevout values.
#[wasm_bindgen]
pub fn tx_fee(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxFeeArgs = args(&arguments)?;
    let (estimate, vsize, rate) =
        crate::tx::tx_fee_typed(&typed.tx_hex, &typed.prevout_values_sats)?;
    out(&crate::tx::tx_fee_report(&estimate, vsize, rate))
}

/// Runs the standardness dust check on every output.
#[wasm_bindgen]
pub fn tx_dust(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxHexArgs = args(&arguments)?;
    let checks = crate::tx::tx_dust_typed(&typed.tx_hex)?;
    out(&crate::tx::tx_dust_report(&checks))
}

/// Diffs two transactions field by field.
#[wasm_bindgen]
pub fn tx_diff(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxDiffArgs = args(&arguments)?;
    let diff = crate::tx::tx_diff_typed(&typed.tx_hex_a, &typed.tx_hex_b)?;
    out(&crate::tx::tx_diff_report(&diff))
}

// --- tx edits ---------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct TxEditInputArgs {
    pub tx_hex: String,
    pub index: u64,
    pub previous_txid: String,
    pub previous_vout: u32,
    pub script_sig_hex: String,
    pub sequence: u32,
    pub witness_items: Vec<String>,
    /// Indexes that were signed BEFORE the edit, for the invalidation report.
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditIndexArgs {
    pub tx_hex: String,
    pub index: u64,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditMoveArgs {
    pub tx_hex: String,
    pub from: u64,
    pub to: u64,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditAddOutputArgs {
    pub tx_hex: String,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditReplaceOutputArgs {
    pub tx_hex: String,
    pub index: u64,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditVersionArgs {
    pub tx_hex: String,
    pub version: i32,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditLocktimeArgs {
    pub tx_hex: String,
    pub locktime: u32,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxEditSequenceArgs {
    pub tx_hex: String,
    pub index: u64,
    pub sequence: u32,
    pub signed_indexes: Vec<u64>,
}

#[derive(serde::Deserialize)]
pub struct TxReplayMarkArgs {
    pub tx_hex: String,
    /// Exactly one recipe: hex, message, or the default mark.
    pub payload: crate::tx::MarkPayload,
    pub signed_indexes: Vec<u64>,
}

/// Reports one edit outcome.
fn edit_out(
    outcome: Result<anvil_core::EditOutcome, WasmError>,
    what: &str,
) -> Result<JsValue, JsValue> {
    let report = crate::tx::tx_edit_report(&outcome.map_err(reject)?, what);
    out(&report)
}

#[wasm_bindgen]
pub fn tx_edit_add_input(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditInputArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_add_input_typed(
            &t.tx_hex,
            &crate::tx::InputSpec {
                previous_txid: t.previous_txid.clone(),
                previous_vout: t.previous_vout,
                script_sig_hex: t.script_sig_hex.clone(),
                sequence: t.sequence,
                witness_items: t.witness_items.clone(),
            },
            &t.signed_indexes,
        ),
        "Add input",
    )
}

#[wasm_bindgen]
pub fn tx_edit_replace_input(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditInputArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_replace_input_typed(
            &t.tx_hex,
            t.index,
            &crate::tx::InputSpec {
                previous_txid: t.previous_txid.clone(),
                previous_vout: t.previous_vout,
                script_sig_hex: t.script_sig_hex.clone(),
                sequence: t.sequence,
                witness_items: t.witness_items.clone(),
            },
            &t.signed_indexes,
        ),
        "Replace input",
    )
}

#[wasm_bindgen]
pub fn tx_edit_remove_input(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditIndexArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_remove_input_typed(&t.tx_hex, t.index, &t.signed_indexes),
        "Remove input",
    )
}

#[wasm_bindgen]
pub fn tx_edit_reorder_input(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditMoveArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_reorder_input_typed(&t.tx_hex, t.from, t.to, &t.signed_indexes),
        "Reorder inputs",
    )
}

#[wasm_bindgen]
pub fn tx_edit_add_output(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditAddOutputArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_add_output_typed(
            &t.tx_hex,
            t.value_sats,
            &t.script_pubkey_hex,
            &t.signed_indexes,
        ),
        "Add output",
    )
}

#[wasm_bindgen]
pub fn tx_edit_replace_output(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditReplaceOutputArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_replace_output_typed(
            &t.tx_hex,
            t.index,
            t.value_sats,
            &t.script_pubkey_hex,
            &t.signed_indexes,
        ),
        "Replace output",
    )
}

#[wasm_bindgen]
pub fn tx_edit_remove_output(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditIndexArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_remove_output_typed(&t.tx_hex, t.index, &t.signed_indexes),
        "Remove output",
    )
}

#[wasm_bindgen]
pub fn tx_edit_reorder_output(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditMoveArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_reorder_output_typed(&t.tx_hex, t.from, t.to, &t.signed_indexes),
        "Reorder outputs",
    )
}

#[wasm_bindgen]
pub fn tx_edit_set_version(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditVersionArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_set_version_typed(&t.tx_hex, t.version, &t.signed_indexes),
        "Set version",
    )
}

#[wasm_bindgen]
pub fn tx_edit_set_locktime(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditLocktimeArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_set_locktime_typed(&t.tx_hex, t.locktime, &t.signed_indexes),
        "Set lock time",
    )
}

#[wasm_bindgen]
pub fn tx_edit_set_sequence(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxEditSequenceArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_edit_set_sequence_typed(&t.tx_hex, t.index, t.sequence, &t.signed_indexes),
        "Set sequence",
    )
}

/// Appends the zero-value OP_RETURN replay mark.
#[wasm_bindgen]
pub fn tx_replay_mark(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: TxReplayMarkArgs = args(&arguments)?;
    edit_out(
        crate::tx::tx_replay_mark_typed(&t.tx_hex, &t.payload, &t.signed_indexes),
        "Append replay mark",
    )
}

// --- psbt --------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct PsbtInspectArgs {
    pub psbt: String,
    /// "base64" | "hex".
    pub encoding: crate::psbt::PsbtEncoding,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct PsbtCombineArgs {
    pub psbt_base64_a: String,
    pub psbt_base64_b: String,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct PsbtArgs {
    pub psbt_base64: String,
}

#[derive(serde::Deserialize)]
pub struct PsbtAddOutputArgs {
    pub psbt_base64: String,
    pub value_sats: u64,
    pub script_pubkey_hex: String,
}

#[derive(serde::Deserialize)]
pub struct PsbtSetValueArgs {
    pub psbt_base64: String,
    pub index: u64,
    pub value_sats: u64,
}

#[derive(serde::Deserialize)]
pub struct PsbtSetScriptArgs {
    pub psbt_base64: String,
    pub index: u64,
    pub script_hex: String,
}

#[derive(serde::Deserialize)]
pub struct PsbtSetLocktimeArgs {
    pub psbt_base64: String,
    pub locktime: u32,
}

#[derive(serde::Deserialize)]
pub struct PsbtSetSequenceArgs {
    pub psbt_base64: String,
    pub index: u64,
    pub sequence: u32,
}

#[derive(serde::Deserialize)]
pub struct PsbtAddOpReturnArgs {
    pub psbt_base64: String,
    pub data_hex: String,
}

/// Reports one PSBT edit outcome.
fn psbt_edit_out(
    outcome: Result<anvil_psbt::PsbtEditOutcome, WasmError>,
    what: &str,
) -> Result<JsValue, JsValue> {
    let report = crate::psbt::psbt_edit_report(&outcome.map_err(reject)?, what).map_err(reject)?;
    out(&report)
}

/// Inspects a PSBT (base64) into the inspection report.
#[wasm_bindgen]
pub fn psbt_inspect_base64(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtInspectArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let (report, view) =
        crate::psbt::psbt_inspect_view_typed(&t.psbt, t.encoding, profile).map_err(reject)?;
    out(&crate::psbt::psbt_inspect_report(&report, &view))
}

/// Inspects a PSBT (hex) into the inspection report.
#[wasm_bindgen]
pub fn psbt_inspect_hex(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtInspectArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let (report, view) =
        crate::psbt::psbt_inspect_view_typed(&t.psbt, crate::psbt::PsbtEncoding::Hex, profile)
            .map_err(reject)?;
    out(&crate::psbt::psbt_inspect_report(&report, &view))
}

/// Merges two PSBTs per BIP 174.
#[wasm_bindgen]
pub fn psbt_combine(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtCombineArgs = args(&arguments)?;
    let combined =
        crate::psbt::psbt_combine_typed(&t.psbt_base64_a, &t.psbt_base64_b).map_err(reject)?;
    let report = crate::psbt::psbt_combine_report(&combined).map_err(reject)?;
    out(&report)
}

/// The per-input missing-information report for finalization.
#[wasm_bindgen]
pub fn psbt_finalizability(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtArgs = args(&arguments)?;
    let report = crate::psbt::psbt_finalizability_typed(&t.psbt_base64).map_err(reject)?;
    out(&crate::psbt::psbt_finalizability_report(&report))
}

/// Finalizes the PSBT.
#[wasm_bindgen]
pub fn psbt_finalize(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtArgs = args(&arguments)?;
    let outcome = crate::psbt::psbt_finalize_typed(&t.psbt_base64).map_err(reject)?;
    let report = crate::psbt::psbt_finalize_report(&outcome).map_err(reject)?;
    out(&report)
}

/// Extracts the finalized transaction hex.
#[wasm_bindgen]
pub fn psbt_extract(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtArgs = args(&arguments)?;
    let hex = crate::psbt::psbt_extract_typed(&t.psbt_base64).map_err(reject)?;
    out(&crate::psbt::psbt_extract_report(hex))
}

#[wasm_bindgen]
pub fn psbt_edit_add_output(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtAddOutputArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_add_output_typed(&t.psbt_base64, t.value_sats, &t.script_pubkey_hex),
        "Add output",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_set_value(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtSetValueArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_set_value_typed(&t.psbt_base64, t.index, t.value_sats),
        "Set value",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_set_script_pubkey(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtSetScriptArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_set_script_pubkey_typed(&t.psbt_base64, t.index, &t.script_hex),
        "Set scriptPubKey",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_set_redeem_script(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtSetScriptArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_set_redeem_script_typed(&t.psbt_base64, t.index, &t.script_hex),
        "Set redeem script",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_set_witness_script(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtSetScriptArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_set_witness_script_typed(&t.psbt_base64, t.index, &t.script_hex),
        "Set witness script",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_set_locktime(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtSetLocktimeArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_set_locktime_typed(&t.psbt_base64, t.locktime),
        "Set lock time",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_set_sequence(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtSetSequenceArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_set_sequence_typed(&t.psbt_base64, t.index, t.sequence),
        "Set sequence",
    )
}

#[wasm_bindgen]
pub fn psbt_edit_add_op_return(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PsbtAddOpReturnArgs = args(&arguments)?;
    psbt_edit_out(
        crate::psbt::psbt_edit_add_op_return_typed(&t.psbt_base64, &t.data_hex),
        "Add OP_RETURN",
    )
}

// --- script ------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct ScriptAssembleArgs {
    pub asm: String,
    /// "minimal" | "non_minimal".
    pub mode: crate::script::AsmModeArg,
}

#[derive(serde::Deserialize)]
pub struct ScriptHexArgs {
    pub script_hex: String,
}

#[derive(serde::Deserialize)]
pub struct ScriptTraceArgs {
    pub script_hex: String,
    /// One hex stack item per row, bottom first.
    pub initial_stack_hex: Vec<String>,
}

/// Assembles asm tokens into script hex.
#[wasm_bindgen]
pub fn script_assemble(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: ScriptAssembleArgs = args(&arguments)?;
    let hex = crate::script::script_assemble_typed(&t.asm, t.mode).map_err(reject)?;
    out(&crate::script::script_assemble_report(&hex))
}

/// Disassembles script hex into the inspection report.
#[wasm_bindgen]
pub fn script_disassemble(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: ScriptHexArgs = args(&arguments)?;
    let disassembly = crate::script::script_disassemble_typed(&t.script_hex).map_err(reject)?;
    out(&crate::script::script_disassemble_report(&disassembly))
}

/// Traces script execution.
#[wasm_bindgen]
pub fn script_trace(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: ScriptTraceArgs = args(&arguments)?;
    let trace =
        crate::script::script_trace_typed(&t.script_hex, &t.initial_stack_hex).map_err(reject)?;
    out(&crate::script::script_trace_report(&trace))
}

// --- sighash -----------------------------------------------------------------

/// Explains what a signature over one input commits to.
#[wasm_bindgen]
pub fn sighash_explain(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: crate::sighash::SighashExplainArgs = args(&arguments)?;
    let explanation = crate::sighash::sighash_explain_typed(&t).map_err(reject)?;
    out(&crate::sighash::sighash_explain_report(&explanation, &t))
}

/// Verifies one signature against the recomputed digest.
#[wasm_bindgen]
pub fn sighash_verify(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: crate::sighash::SighashVerifyArgs = args(&arguments)?;
    let validity = crate::sighash::sighash_verify_typed(&t).map_err(reject)?;
    out(&crate::sighash::sighash_verify_report(
        &validity,
        t.input_index,
    ))
}

// --- address -----------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct AddressArgs {
    pub address: String,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct AddressPairArgs {
    pub address_a: String,
    pub address_b: String,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct PubkeyArgs {
    pub pubkey_hex: String,
    pub profile_id: String,
}

/// Decodes an address under the explicit profile.
#[wasm_bindgen]
pub fn address_decode(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: AddressArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let decoded = crate::address::address_decode_typed(&t.address, profile).map_err(reject)?;
    out(&crate::address::address_decode_report(&decoded))
}

/// Compares two addresses' payloads.
#[wasm_bindgen]
pub fn address_compare(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: AddressPairArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let verdict = crate::address::address_compare_typed(&t.address_a, &t.address_b, profile)
        .map_err(reject)?;
    out(&crate::address::address_compare_report(&verdict))
}

/// Derives the address forms of one public key.
#[wasm_bindgen]
pub fn address_from_pubkey(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: PubkeyArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let addresses =
        crate::address::address_from_pubkey_typed(&t.pubkey_hex, profile).map_err(reject)?;
    out(&crate::address::address_from_pubkey_report(&addresses))
}

// --- key ---------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct KeyInspectArgs {
    /// The WIF, collected in a password-style input (D-1-6).
    pub wif: String,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct XkeyInspectArgs {
    pub xkey: String,
    pub profile_id: String,
}

/// Inspects a WIF; public material only.
#[wasm_bindgen]
pub fn key_wif_inspect(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: KeyInspectArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let view = crate::key::key_wif_inspect_typed(&t.wif, profile)
        .map_err(|refusal| reject(refusal.into()))?;
    out(&crate::key::key_wif_report(&view))
}

/// Inspects an extended key; public material only.
#[wasm_bindgen]
pub fn key_xkey_inspect(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: XkeyInspectArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let view = crate::key::key_xkey_inspect_typed(&t.xkey, profile).map_err(reject)?;
    out(&crate::key::key_xkey_report(&view))
}

// --- sign --------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct SignInputArgs {
    pub tx_hex: String,
    pub input_index: u64,
    pub sighash_mode: crate::sign::SighashModeName,
    pub prevouts: Vec<Option<crate::tx::TxOutSpec>>,
    /// The key, collected in a password-style input (D-1-6).
    pub key: crate::sign::SignKeySpec,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct SignScriptPathArgs {
    pub tx_hex: String,
    pub input_index: u64,
    pub sighash_mode: crate::sign::SighashModeName,
    pub prevouts: Vec<Option<crate::tx::TxOutSpec>>,
    pub leaf_script_hex: String,
    pub control_block_hex: String,
    pub key: crate::sign::SignKeySpec,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct SignPsbtArgs {
    pub psbt_base64: String,
    pub input_index: u64,
    pub sighash_mode: crate::sign::SighashModeName,
    pub key: crate::sign::SignKeySpec,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct SignMessageArgs {
    pub message: String,
    pub key: crate::sign::SignKeySpec,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct DeriveArgs {
    pub xprv: String,
    pub path: String,
}

/// Signs one ECDSA input (legacy + segwit v0).
#[wasm_bindgen]
pub fn sign_input_ecdsa(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SignInputArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let signature = crate::sign::sign_input_ecdsa_typed(
        &t.tx_hex,
        t.input_index,
        &t.sighash_mode,
        &t.prevouts,
        &t.key,
        profile,
    )
    .map_err(reject)?;
    out(&crate::sign::signature_report(
        &signature.sighash_hex,
        &signature.encoded.as_hex().to_string(),
        &signature.pubkey.as_hex().to_string(),
        t.input_index,
    ))
}

/// Signs one taproot key-path input.
#[wasm_bindgen]
pub fn sign_input_schnorr(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SignInputArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let signature = crate::sign::sign_input_schnorr_typed(
        &t.tx_hex,
        t.input_index,
        &t.sighash_mode,
        &t.prevouts,
        &t.key,
        profile,
    )
    .map_err(reject)?;
    out(&crate::sign::signature_report(
        &signature.sighash_hex,
        &signature.encoded.as_hex().to_string(),
        &signature.pubkey_xonly.as_hex().to_string(),
        t.input_index,
    ))
}

/// Signs one taproot script-path input.
#[wasm_bindgen]
pub fn sign_input_script_path(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SignScriptPathArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let signature = crate::sign::sign_input_script_path_typed(
        &t.tx_hex,
        t.input_index,
        &t.sighash_mode,
        &t.prevouts,
        &crate::sign::ScriptPathSpec {
            leaf_script_hex: t.leaf_script_hex.clone(),
            control_block_hex: t.control_block_hex.clone(),
        },
        &t.key,
        profile,
    )
    .map_err(reject)?;
    out(&crate::sign::signature_report(
        &signature.sighash_hex,
        &signature.encoded.as_hex().to_string(),
        "(script path: the leaf's key)",
        t.input_index,
    ))
}

/// Signs one PSBT input into a partial signature.
#[wasm_bindgen]
pub fn sign_psbt_input(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SignPsbtArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let (signature, psbt_base64) = crate::sign::sign_psbt_input_typed(
        &t.psbt_base64,
        t.input_index,
        &t.sighash_mode,
        &t.key,
        profile,
    )
    .map_err(reject)?;
    let mut report = crate::sign::signature_report(
        &signature.sighash_hex,
        signature.signature.to_string().as_str(),
        &signature.pubkey.to_string(),
        t.input_index,
    );
    report.rows.push(crate::report::Row::text(
        "Updated PSBT (base64)",
        psbt_base64,
    ));
    out(&report)
}

/// Signs a message in Core's signmessage format.
#[wasm_bindgen]
pub fn sign_message(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SignMessageArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let signature = crate::sign::sign_message_typed(&t.message, &t.key, profile).map_err(reject)?;
    out(&crate::sign::message_signature_report(
        &t.message, &signature,
    ))
}

/// Derives a child xprv along a BIP 32 path.
#[wasm_bindgen]
pub fn key_derive_xprv(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: DeriveArgs = args(&arguments)?;
    let view = crate::sign::key_derive_xprv_typed(&t.xprv, &t.path).map_err(reject)?;
    out(&crate::sign::derive_report(&view))
}

// --- analysis ----------------------------------------------------------------

#[wasm_bindgen]
pub fn analysis_rbf(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: crate::analysis::RbfCheckArgs = args(&arguments)?;
    let verdict = crate::analysis::analysis_rbf_typed(&t).map_err(|e| reject(e.into_error()))?;
    out(&crate::analysis::rbf_report(&verdict))
}

#[derive(serde::Deserialize)]
pub struct CpfpArgs {
    pub child: crate::analysis::PackageTxSpec,
    pub parents: Vec<crate::analysis::PackageTxSpec>,
    pub target_sat_per_vbyte: u64,
}

#[derive(serde::Deserialize)]
pub struct ReplayArgs {
    pub tx_hex_a: String,
    pub profile_id_a: String,
    pub tx_hex_b: String,
    pub profile_id_b: String,
}

/// The CPFP package verdict.
#[wasm_bindgen]
pub fn analysis_cpfp(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: CpfpArgs = args(&arguments)?;
    let view = crate::analysis::analysis_cpfp_typed(&t.child, &t.parents, t.target_sat_per_vbyte)
        .map_err(|e| reject(e.into_error()))?;
    out(&crate::analysis::cpfp_report(&view, t.target_sat_per_vbyte))
}

/// The cross-chain replay exposure.
#[wasm_bindgen]
pub fn analysis_replay(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: ReplayArgs = args(&arguments)?;
    let profile_a = profile_of(&t.profile_id_a)?;
    let profile_b = profile_of(&t.profile_id_b)?;
    let exposure =
        crate::analysis::analysis_replay_typed(&t.tx_hex_a, profile_a, &t.tx_hex_b, profile_b)
            .map_err(reject)?;
    out(&crate::analysis::replay_report(&exposure))
}

// --- network-facing surfaces the browser cannot execute ---------------------

#[derive(serde::Deserialize)]
pub struct ProbeArgs {
    pub host: String,
    pub port: u16,
    pub profile_id: String,
    pub timeout_secs: u64,
}

#[derive(serde::Deserialize)]
pub struct BroadcastArgs {
    pub node_label: String,
    pub signed_tx_hex: String,
    pub profile_id: String,
}

/// Shapes the probe request; the verdict names the browser's no-dial fact.
#[wasm_bindgen]
pub fn node_probe_request(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: ProbeArgs = args(&arguments)?;
    let request =
        crate::network::node_probe_request_typed(&t.host, t.port, &t.profile_id, t.timeout_secs)
            .map_err(reject)?;
    out(&crate::network::node_probe_report(&request))
}

/// Shapes the broadcast display; the verdict names the engine's only
/// broadcast path.
#[wasm_bindgen]
pub fn rpc_broadcast_request(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: BroadcastArgs = args(&arguments)?;
    let request =
        crate::network::rpc_broadcast_request_typed(&t.node_label, &t.signed_tx_hex, &t.profile_id)
            .map_err(reject)?;
    let report = crate::network::rpc_broadcast_report(&request).map_err(reject)?;
    out(&report)
}
