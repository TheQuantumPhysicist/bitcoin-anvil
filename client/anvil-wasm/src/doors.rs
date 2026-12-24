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

/// The decode door's args: the hex plus the profile the output
/// addresses are derived under (the address vocabulary is
/// profile-relative; D-2-2).
#[derive(serde::Deserialize)]
pub struct TxDecodeArgs {
    pub tx_hex: String,
    pub profile: String,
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

/// Decodes a raw transaction into the inspection report. The profile
/// is explicit: every address-form output renders its address under
/// the selected chain profile.
#[wasm_bindgen]
pub fn tx_decode(arguments: JsValue) -> Result<JsValue, JsValue> {
    let typed: TxDecodeArgs = args(&arguments)?;
    let profile = profile_of(&typed.profile)?;
    let report = crate::tx::tx_decode_report(&crate::tx::tx_decode_typed(&typed.tx_hex)?, profile);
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
    let (estimate, vsize, _rate) =
        crate::tx::tx_fee_typed(&typed.tx_hex, &typed.prevout_values_sats)?;
    // The rate's exact/estimated label follows the transaction's own
    // completeness (the engine's unsigned-inputs distinction).
    let unsigned = crate::tx::unsigned_inputs_present(&typed.tx_hex);
    out(&crate::tx::tx_fee_report(&estimate, vsize, unsigned))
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
    // The door's trace is standalone: script hex and an initial
    // stack, no transaction. The report's next action says so.
    out(&crate::script::script_trace_report(
        &trace,
        crate::script::TraceContext::Standalone,
    ))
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

/// Inspects an extended key; the key's honest scope (public material
/// only; an xprv's key hex is masked).
#[wasm_bindgen]
pub fn key_xkey_inspect(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: XkeyInspectArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let view = crate::key::key_xkey_inspect_typed(&t.xkey, profile)
        .map_err(|refusal| reject(refusal.into()))?;
    out(&crate::key::key_xkey_report(&view))
}

/// One relative-child derivation's args: the key (password-style
/// collected when private), the path RELATIVE to it, the address kind
/// the caller's wallet convention names, and the first page's window.
#[derive(serde::Deserialize)]
pub struct XkeyDeriveArgs {
    pub xkey: String,
    pub path: String,
    pub profile_id: String,
    pub kind: crate::key::XkeyAddressKind,
    pub start_index: u32,
    /// 1 to 20.
    pub count: u32,
}

/// Derives the child at a relative path from an extended key: any
/// path from an xprv, non-hardened only from an xpub (the hardened
/// refusal names the security boundary). The child xprv is SECRET and
/// comes back only in the report's masked naming; the report carries
/// public material.
#[wasm_bindgen]
pub fn xkey_derive(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: XkeyDeriveArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    let derive =
        crate::key::xkey_derive_typed(&t.xkey, &t.path, profile, t.kind, t.start_index, t.count)
            .map_err(|refusal| reject(refusal.into()))?;
    out(&crate::key::xkey_derive_report(&derive))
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

// --- the P2P probe: network-facing surface the browser cannot execute ------
// (the Broadcast page's RPC probe and broadcast are real browser
// actions now: anvil-wasm/src/network.rs's async typed doors, the
// explorer fetch's shape).

#[derive(serde::Deserialize)]
pub struct ProbeArgs {
    pub host: String,
    pub port: u16,
    pub profile_id: String,
    pub timeout_secs: u64,
}

/// Shapes the P2P probe request; the verdict names the browser's
/// no-dial fact and points at the Broadcast page's RPC probe.
#[wasm_bindgen]
pub fn node_probe_request(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: ProbeArgs = args(&arguments)?;
    let request =
        crate::network::node_probe_request_typed(&t.host, t.port, &t.profile_id, t.timeout_secs)
            .map_err(reject)?;
    out(&crate::network::node_probe_report(&request))
}

// --- seed QR: load from a QR, render the QR, the payload forms ---------
//
// The QR doors wrap the seed/qr module's chain. A Seed QR payload IS
// the seed: every return value is secret (never persisted, logged, or
// transmitted), and the refusals come back as the typed sentences.

#[derive(serde::Deserialize)]
pub struct SeedQrRenderArgs {
    /// The loaded mnemonic's words (the workbench's session).
    pub words: Vec<String>,
    /// The payload variant, `SeedQrVariant`'s snake_case name.
    pub variant: String,
}

/// Renders the session's Seed QR matrix for one variant: the side
/// length plus the row-major module flags the UI draws as an inline
/// SVG. SECRET (the matrix encodes the seed).
#[wasm_bindgen]
pub fn seed_qr_render(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedQrRenderArgs = args(&arguments)?;
    let variant = seed_qr_variant_of(&t.variant)?;
    out(&crate::seed::qr::render_seed_qr_typed(&t.words, variant).map_err(|e| reject(e.into()))?)
}

fn seed_qr_variant_of(name: &str) -> Result<crate::seed::qr::SeedQrVariant, JsValue> {
    name.parse::<crate::seed::qr::SeedQrVariant>()
        .map_err(|_| reject(crate::error::WasmError::msg(format!(
            "the Seed QR variant {name:?} is not one this tool renders (standard_words, numeric, compact_entropy, canonical_compact)"
        ))))
}

#[derive(serde::Deserialize)]
pub struct SeedQrImportPasteArgs {
    /// The scanned or pasted QR payload, verbatim. SECRET.
    pub payload: String,
}

/// Loads a seed from the QR payload's text (the paste leg): the same
/// decode chain the image leg feeds, with the payload form named.
/// SECRET (the words are the seed).
#[wasm_bindgen]
pub fn seed_qr_import_paste(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedQrImportPasteArgs = args(&arguments)?;
    out(&crate::seed::qr::decode_seed_qr_typed(&t.payload).map_err(|e| reject(e.into()))?)
}

/// Loads a seed from an uploaded image: the image's luminance plane
/// (the UI scales the image at the canvas and hands over one byte per
/// pixel), the QR detector on top, then the same decode chain. The
/// image is read in-session, never persisted. SECRET.
#[wasm_bindgen]
pub fn seed_qr_import_image(width: u32, height: u32, luma: &[u8]) -> Result<JsValue, JsValue> {
    out(
        &crate::seed::qr::decode_seed_qr_image_typed(width, height, luma)
            .map_err(|e| reject(e.into()))?,
    )
}

// --- seed: BIP 39 generation, check, and derivation ------------------------
//
// Every seed door is pure and offline like the rest; the SECRET fields
// (mnemonic words, xprv strings) come back only as the return value and
// are never persisted, logged, or transmitted (seed.rs's module doc
// carries the entropy model and the secret-field list).

#[derive(serde::Deserialize)]
pub struct SeedProgressArgs {
    /// The observation transcript, the canonical JSON list
    /// `{"source":"coin","outcome":"heads"|"tails"}` or
    /// `{"source":"dice","outcome":1..=6}` entries.
    pub observations_json: String,
}

#[derive(serde::Deserialize)]
pub struct SeedGenerateArgs {
    /// 128 (12 words) or 256 (24 words).
    pub strength: u32,
    pub observations_json: String,
}

#[derive(serde::Deserialize)]
pub struct SeedCheckArgs {
    pub words: Vec<String>,
}

#[derive(serde::Deserialize)]
pub struct SeedDeriveArgs {
    pub words: Vec<String>,
    pub passphrase: Option<String>,
    /// The chain paths, e.g. `m/84'/0'/0'/0`.
    pub paths: Vec<String>,
    pub profile_id: String,
}

#[derive(serde::Deserialize)]
pub struct SeedAddressesArgs {
    pub words: Vec<String>,
    pub passphrase: Option<String>,
    pub path: String,
    pub profile_id: String,
    pub start_index: u32,
    /// 1 to 20.
    pub count: u32,
}

/// The reference observation counts for one mnemonic strength.
#[wasm_bindgen]
pub fn entropy_spec(strength: u32) -> Result<JsValue, JsValue> {
    out(&crate::seed::entropy_spec_typed(strength).map_err(|e| reject(e.into()))?)
}

/// The transcript's nominal entropy in centipoints (bits x 100), the
/// observations only, never summed with the OS contribution.
#[wasm_bindgen]
pub fn entropy_progress(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedProgressArgs = args(&arguments)?;
    out(&crate::seed::entropy_progress_typed(&t.observations_json).map_err(|e| reject(e.into()))?)
}

/// Generates a mnemonic: the OS CSPRNG draw, XOR-masked with the
/// domain-separated hash of the observations when they are non-empty.
#[wasm_bindgen]
pub fn generate_mnemonic(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedGenerateArgs = args(&arguments)?;
    out(
        &crate::seed::generate_mnemonic_typed(t.strength, &t.observations_json)
            .map_err(|e| reject(e.into()))?,
    )
}

/// The mnemonic's syntax-and-checksum facts; the verdict copy lives in
/// the UI.
#[wasm_bindgen]
pub fn mnemonic_check(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedCheckArgs = args(&arguments)?;
    out(&crate::seed::mnemonic_check_typed(t.words))
}

/// Derives each chain path's extended keys and first address. The
/// `xprv` fields are SECRET.
#[wasm_bindgen]
pub fn derive_from_mnemonic(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedDeriveArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    out(
        &crate::seed::derive_from_mnemonic_typed(t.words, t.passphrase, t.paths, profile)
            .map_err(|e| reject(e.into()))?,
    )
}

/// One page of addresses along a chain path: public material only.
#[wasm_bindgen]
pub fn derive_addresses(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: SeedAddressesArgs = args(&arguments)?;
    let profile = profile_of(&t.profile_id)?;
    out(&crate::seed::derive_addresses_typed(
        t.words,
        t.passphrase,
        &t.path,
        profile,
        t.start_index,
        t.count,
    )
    .map_err(|e| reject(e.into()))?)
}

// --- BIP-85: deterministic entropy from the master (the five apps) -------
//
// Every app's outputs are SECRET (seed/bip85.rs's module doc): the
// entropy, the words, the WIF, the xprv, and the password render only
// behind the D-1-6 controls and are never persisted, logged, or
// transmitted.

#[derive(serde::Deserialize)]
pub struct Bip85MnemonicArgs {
    /// The BIP 32 master root key (an xprv or tprv at depth 0).
    pub master_xprv: String,
    /// 12, 15, 18, 21 or 24 (the spec's words table).
    pub words: u32,
    /// The hardened index, below 2^31.
    pub index: u32,
}

#[derive(serde::Deserialize)]
pub struct Bip85HexArgs {
    pub master_xprv: String,
    /// 16 to 64 bytes (the spec's hex app).
    pub num_bytes: u32,
    pub index: u32,
}

#[derive(serde::Deserialize)]
pub struct Bip85WifArgs {
    pub master_xprv: String,
    pub index: u32,
}

#[derive(serde::Deserialize)]
pub struct Bip85XprvArgs {
    pub master_xprv: String,
    pub index: u32,
}

#[derive(serde::Deserialize)]
pub struct Bip85Base64Args {
    pub master_xprv: String,
    /// 20 to 86 characters (the spec's base64 app).
    pub pwd_len: u32,
    pub index: u32,
}

/// The BIP-85 mnemonic app (39'): a BIP 39 phrase from the master.
#[wasm_bindgen]
pub fn bip85_mnemonic(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip85MnemonicArgs = args(&arguments)?;
    out(
        &crate::seed::bip85::bip85_mnemonic_typed(&t.master_xprv, t.words, t.index)
            .map_err(|e| reject(e.into()))?,
    )
}

/// The BIP-85 hex app (128169'): the digest truncated to num_bytes.
#[wasm_bindgen]
pub fn bip85_hex(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip85HexArgs = args(&arguments)?;
    out(
        &crate::seed::bip85::bip85_hex_typed(&t.master_xprv, t.num_bytes, t.index)
            .map_err(|e| reject(e.into()))?,
    )
}

/// The BIP-85 WIF app (2'): the compressed WIF per the master's network.
#[wasm_bindgen]
pub fn bip85_wif(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip85WifArgs = args(&arguments)?;
    out(
        &crate::seed::bip85::bip85_wif_typed(&t.master_xprv, t.index)
            .map_err(|e| reject(e.into()))?,
    )
}

/// The BIP-85 xprv app (32'): a master-form extended key (the chain
/// code first, the key second, per the spec's reversal note).
#[wasm_bindgen]
pub fn bip85_xprv(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip85XprvArgs = args(&arguments)?;
    out(
        &crate::seed::bip85::bip85_xprv_typed(&t.master_xprv, t.index)
            .map_err(|e| reject(e.into()))?,
    )
}

/// The BIP-85 base64 password app (707764'): the digest's base64,
/// sliced to pwd_len.
#[wasm_bindgen]
pub fn bip85_base64(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip85Base64Args = args(&arguments)?;
    out(
        &crate::seed::bip85::bip85_base64_typed(&t.master_xprv, t.pwd_len, t.index)
            .map_err(|e| reject(e.into()))?,
    )
}

// --- BIP 48 preset + account-level version serialization ------------------

#[derive(serde::Deserialize)]
pub struct Bip48PathArgs {
    /// The BIP 44-style coin type (0' BTC, 1' the testnet coins).
    pub coin: u32,
    /// The account number.
    pub account: u32,
    /// The script level: 0 (P2SH-P2WSH), 1 or 2 (P2WSH).
    pub script_version: u32,
}

#[derive(serde::Deserialize)]
pub struct Bip48ParseArgs {
    /// The path string, e.g. `m/48'/0'/0'/1'`.
    pub path: String,
}

#[derive(serde::Deserialize)]
pub struct AccountKeySerializeArgs {
    /// The extended key to re-serialize (xprv/xpub/tprv/tpub form).
    pub key: String,
    /// The registered version name (yprv/ypub/zprv/zpub/uprv/upub/
    /// vprv/vpub, or the multisig Yprv/Ypub/Zprv/Zpub/Uprv/Upub/
    /// Vprv/Vpub).
    pub version: String,
    /// The path the key sits at (the path-vs-version check's input).
    pub path: String,
}

/// Resolves the BIP 48 preset from its components.
#[wasm_bindgen]
pub fn bip48_path(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip48PathArgs = args(&arguments)?;
    out(
        &crate::seed::bip48_path_typed(t.coin, t.account, t.script_version)
            .map_err(|e| reject(e.into()))?,
    )
}

/// Parses a BIP 48 path string and resolves it.
#[wasm_bindgen]
pub fn bip48_path_parse(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: Bip48ParseArgs = args(&arguments)?;
    out(&crate::seed::bip48_path_parse_typed(&t.path).map_err(|e| reject(e.into()))?)
}

/// Re-serializes an extended key under a per-purpose account version
/// (a private version's key output is SECRET).
#[wasm_bindgen]
pub fn account_key_serialize(arguments: JsValue) -> Result<JsValue, JsValue> {
    let t: AccountKeySerializeArgs = args(&arguments)?;
    out(
        &crate::key::account_key_serialize_typed(&t.key, &t.version, &t.path)
            .map_err(|e| reject(e.into()))?,
    )
}
