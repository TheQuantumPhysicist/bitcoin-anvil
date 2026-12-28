//! Composition capabilities the CLI's command layer owns: building a
//! transaction from scratch through the SAME edit ops the CLI uses
//! (an empty base transaction, then one add per row), and the
//! multisig address assembly (`anvil address encode p2sh-script` +
//! `psbt edit add-multisig-output`'s assembler-built script).

mod locks;
mod plans;
mod rate;

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::{grouped, tx_to_hex, widen};
use anvil_chain::ChainProfile;
use bitcoin::Amount;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::hex::DisplayHex;
pub use locks::{
    LOCK_TIME_THRESHOLD, LockTimeEncoding, SEQUENCE_FINAL, SEQUENCE_NO_RBF, SequenceParts,
    classify_lock_time, decompose_sequence, lock_time_note, lock_time_version_warning,
    sequence_note, sequence_note_text,
};
pub use plans::{
    LastOutputAdjustment, PlanCardView, PlanStepView, ReductionPlan, ReductionStep, plan_card_view,
};
pub use rate::{
    CUSTOM_RATE_CAP_MILLI, CUSTOM_RATE_CAP_SAT_PER_VBYTE, CUSTOM_RATE_COARSE_STEP_MILLI,
    CUSTOM_RATE_FLOOR_MILLI, CUSTOM_RATE_STEP_MILLI, can_step_rate_down, can_step_rate_up,
    canonical_rate_text, fee_sats_for, rate_bounds_message, sat_per_vbyte_to_milli,
    step_rate_down_milli, step_rate_up_milli, validate_rate_milli, validate_rate_sat_per_vbyte,
};
use serde::{Deserialize, Serialize};

/// The empty base transaction every build starts from: consensus
/// serialization of version 2, no inputs, no outputs, lock time 0 --
/// the same empty base `anvil tx edit` composes onto.
pub fn empty_tx_hex() -> String {
    tx_to_hex(&Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![],
    })
}

/// One output's destination, exactly one form per variant.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DestinationSpec {
    /// Pay an address on the build's chain profile.
    Address { address: String },
    /// Pay a raw scriptPubKey.
    RawScript { script_pubkey_hex: String },
    /// Pay a bare multisig script (m of the given keys).
    Multisig {
        required: u64,
        pubkey_hexes: Vec<String>,
    },
    /// Burn-to-data OP_RETURN output.
    OpReturn { data_hex: String },
}

/// One payment row of the transaction builder.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OutputRow {
    /// The exact amount in integer satoshis (D-1-5).
    pub value_sats: u64,
    pub destination: DestinationSpec,
}

/// One spend row of the transaction builder.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InputRow {
    pub previous_txid: String,
    pub previous_vout: u32,
    /// The exact previous output value (the fee needs it).
    pub value_sats: u64,
    /// The spent output's scriptPubKey, hex (sighash/verification needs it).
    pub script_pubkey_hex: String,
    /// The input's scriptSig, hex: empty for an unsigned build, the
    /// loaded transaction's material when the load carried it.
    pub script_sig_hex: String,
    /// The input's witness stack, one hex string per item: empty for
    /// an unsigned build, the loaded stack when the load carried it.
    pub witness_items: Vec<String>,
    pub sequence: u32,
}

/// The build request: inputs, outputs, version, locktime, all under
/// the page's own chain profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BuildArgs {
    pub inputs: Vec<InputRow>,
    pub outputs: Vec<OutputRow>,
    pub version: i32,
    /// Consensus form: height below 500000000, else timestamp.
    pub locktime: u32,
    pub profile_id: String,
}

/// The built transaction view: unsigned hex plus the totals the card
/// requires (read-only, computed in Rust).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildView {
    pub unsigned_tx_hex: String,
    pub txid: String,
    pub input_count: u64,
    pub output_count: u64,
    pub total_in_sats: u64,
    pub total_out_sats: u64,
    pub fee_sats: u64,
    pub vsize: u64,
    /// The built transaction's own version and lock time, echoed so
    /// the report's verdict can name their semantics (the version-1
    /// lock-time warning).
    pub version: i32,
    pub locktime: u32,
    /// What the built transaction's inputs carry: the report's
    /// material sentence and its size labels branch on this (a
    /// rebuild carrying loaded signature material is never
    /// "unsigned", and its size is the transaction's own, not an
    /// estimate).
    pub material: BuiltMaterial,
}

/// The built transaction's signature-material state, read from the
/// validity layer over the built bytes. Closed: a new state must
/// decide the report's sentence and labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum BuiltMaterial {
    /// No input carries signature material: signing grows the
    /// transaction, so the size labels keep the estimate honesty.
    Unsigned,
    /// Every input carries signature material: the built bytes are
    /// the transaction's own size, no growth coming.
    Signed,
    /// Some inputs signed, some not: the signed count names the
    /// carried material; the unsigned inputs' signatures will grow
    /// the size.
    PartiallySigned { signed_inputs: u64 },
    /// An input's material could not be read; the report makes no
    /// claim about it (the Unknown honesty, I-7).
    UnreadableMaterial { unreadable_inputs: u64 },
}

/// The over-spend verdict over the typed rows: the first output row
/// whose running total passes the inputs (the offender the UI
/// focuses, D-2-6) and the shortfall the outputs exceed them by.
/// `None` when the outputs do not exceed the inputs. The running
/// total saturates so an absurd row amount cannot panic the check;
/// the shortfall's subtraction is guarded by the early return.
pub fn over_spend_offender(inputs: &[InputRow], outputs: &[OutputRow]) -> Option<(usize, u64)> {
    let total_in = inputs
        .iter()
        .fold(0u64, |sum, row| sum.saturating_add(row.value_sats));
    let total_out = outputs
        .iter()
        .fold(0u64, |sum, row| sum.saturating_add(row.value_sats));
    if total_out <= total_in {
        return None;
    }
    let mut running = 0u64;
    for (index, row) in outputs.iter().enumerate() {
        running = running.saturating_add(row.value_sats);
        if running > total_in {
            return Some((index, total_out - total_in));
        }
    }
    None
}

/// The change estimate's fee-rate assumption: the engine's standardness
/// dust-policy rate (Bitcoin Core's default `-dustrelayfee`, the same
/// constant behind `minimal_non_dust`). Every figure built on it is
/// labeled as an estimate naming this assumption; it is a policy floor,
/// never a market rate recommendation.
pub const DUST_POLICY_SAT_PER_VBYTE: u64 = 3;

/// The same policy rate on the milli basis: the unit every fee
/// computation in this module runs at.
pub const DUST_POLICY_RATE_MILLI: u64 = sat_per_vbyte_to_milli(DUST_POLICY_SAT_PER_VBYTE);

/// The excessive-fee guardrail: an actual fee above this factor
/// times the selected-rate estimate is flagged by the checklist's
/// fourth row (a sane threshold, not a network rule). The factor is
/// a product guardrail like the rate cap: it catches a fat fee the
/// estimate basis would otherwise read as free room.
pub const EXCESSIVE_FEE_FACTOR: u64 = 10;

/// The excessive-fee warning's sentence, `Some` exactly when the
/// actual fee exceeds the guardrail factor times the selected-rate
/// estimate. The effective rate (the actual fee over the size,
/// integer milli, floored) names the excess in the draft's own
/// units. Pure, so the threshold's behavior is natively tested.
fn excessive_fee_warning(actual_sats: u64, estimate_sats: u64, vsize: u64) -> Option<String> {
    if actual_sats <= EXCESSIVE_FEE_FACTOR.saturating_mul(estimate_sats) {
        return None;
    }
    // The decoded transaction's vsize is positive whenever any input
    // exists, and this runs only past the inputs-empty arm.
    let effective_milli =
        u128::from(actual_sats) * u128::from(rate::MILLI_PER_SAT_PER_VBYTE) / u128::from(vsize);
    let effective_milli = u64::try_from(effective_milli)
        .expect("the effective rate of a representable fee fits u64 milli");
    Some(format!(
        "The fee looks excessive: {} sats for {} vB ({}) - check the amounts.",
        crate::support::grouped(actual_sats),
        vsize,
        rate::canonical_rate_text(effective_milli)
    ))
}

/// The coverage row's state at one fee basis: the payments against
/// the TARGET fee of the basis. At the exact basis the target is the
/// transaction's OWN actual fee (a loaded transaction covers its own
/// fee by construction; the selected rate is an editing choice, not
/// this transaction's truth - the old estimate-based check
/// red-flagged valid loaded transactions paying below the selected
/// rate), at the estimate basis the selected rate's estimate over
/// the size. A loaded transaction with no fee (the outputs exceed
/// the inputs) does not cover its payments.
fn coverage_state(
    basis: FeeBasis,
    actual_fee: Option<u64>,
    total_in: u64,
    total_out: u64,
    estimated_fee: u64,
) -> CheckState {
    let target_fee = match basis {
        FeeBasis::Exact { actual_vsize: _ } => match actual_fee {
            Some(actual_sats) => actual_sats,
            None => return CheckState::Failed,
        },
        FeeBasis::Estimated => estimated_fee,
    };
    if total_in >= total_out.saturating_add(target_fee) {
        CheckState::Passed
    } else {
        CheckState::Failed
    }
}

/// One input's SIGNED spend weight, in weight units, over the
/// script-less form the skeleton assembles (the skeleton's input is
/// 41 bytes: txid, vout, sequence, the empty scriptsig varint - 164
/// wu). The prevout script's class decides what the real signing
/// carries:
///
/// - P2PKH: the scriptsig is the DER signature (72 with the sighash
///   byte) plus the compressed pubkey, pushed: 107 bytes, all at 4x
///   - 428 wu.
/// - P2PK: the scriptsig is the SIGNATURE ALONE (the pubkey lives
///   in the prevout script itself): 73 bytes (the 72-byte canonical
///   signature with the sighash byte, pushed) whether the key is
///   compressed or not - 292 wu.
/// - P2WPKH: the witness is the item count, the 72-byte signature
///   (with the sighash byte), and the 33-byte pubkey: 108 bytes at
///   1x - 108 wu.
/// - P2TR: the witness is the item count and the 64-byte signature:
///   66 wu. The witness marker and flag (2 wu per SEGWIT
///   transaction) the caller adds once.
///
/// Script-based spends (P2SH, P2WSH) and anything else are `None`:
/// the redeem or witness script's size is unknowable from the
/// prevout script alone, so the estimate keeps the skeleton's
/// floor - an honest understatement, never a guess dressed as fact.
fn input_spend_weight_delta(script_pubkey_hex: &str) -> Option<u64> {
    let bytes = crate::support::hex_bytes(script_pubkey_hex).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let class = anvil_core::classify(&bitcoin::ScriptBuf::from_bytes(bytes.clone()));
    match class {
        anvil_core::ScriptClass::P2pkh => Some(107 * 4),
        anvil_core::ScriptClass::P2pk => Some(73 * 4),
        anvil_core::ScriptClass::P2wpkh => Some(108),
        anvil_core::ScriptClass::P2tr => Some(66),
        _ => None,
    }
}

/// Whether the script is a SEGWIT spend (its witness is 1x weight,
/// and its transaction carries the marker and flag).
fn input_is_segwit(script_pubkey_hex: &str) -> bool {
    let bytes = crate::support::hex_bytes(script_pubkey_hex).unwrap_or_default();
    if bytes.is_empty() {
        return false;
    }
    // An exhaustive match on the class: a new ScriptClass variant
    // must decide here whether its spend is witness-carrying (the
    // marker and flag ride the transaction once any input is).
    match anvil_core::classify(&bitcoin::ScriptBuf::from_bytes(bytes)) {
        anvil_core::ScriptClass::P2wpkh
        | anvil_core::ScriptClass::P2wsh
        | anvil_core::ScriptClass::P2tr => true,
        anvil_core::ScriptClass::P2pkh
        | anvil_core::ScriptClass::P2pk
        | anvil_core::ScriptClass::P2sh
        | anvil_core::ScriptClass::OpReturn
        | anvil_core::ScriptClass::Multisig { m: _, n: _ }
        | anvil_core::ScriptClass::BareData
        | anvil_core::ScriptClass::NonStandard => false,
    }
}

fn output_script(
    destination: &DestinationSpec,
    profile: ChainProfile,
) -> Result<ScriptBuf, WasmError> {
    match destination {
        DestinationSpec::Address { address } => {
            // The address is decoded and re-encoded as its scriptPubKey
            // through the same seams `anvil address decode` uses.
            let decoded = anvil_keys::address::decode_address(address, profile)
                .map_err(WasmError::rejected)?;
            Ok(decoded.to_address().script_pubkey())
        }
        DestinationSpec::RawScript { script_pubkey_hex } => {
            ScriptBuf::from_hex(script_pubkey_hex).map_err(WasmError::rejected)
        }
        DestinationSpec::Multisig {
            required,
            pubkey_hexes,
        } => multisig_script(*required, pubkey_hexes).map(|built| built.script),
        DestinationSpec::OpReturn { data_hex } => {
            let data = crate::support::hex_bytes(data_hex)?;
            let (output, _warnings) = anvil_core::op_return_output(&data, bitcoin::Amount::ZERO)
                .map_err(WasmError::rejected)?;
            Ok(output.script_pubkey)
        }
    }
}

/// The assembled multisig script plus its ordered keys.
pub struct MultisigScript {
    pub script: ScriptBuf,
    pub asm: String,
    pub ordered_keys_hex: Vec<String>,
}

fn multisig_script(required: u64, pubkey_hexes: &[String]) -> Result<MultisigScript, WasmError> {
    let keys: Result<Vec<bitcoin::PublicKey>, WasmError> = pubkey_hexes
        .iter()
        .map(|hex| anvil_keys::pubkey::from_hex(hex).map_err(WasmError::rejected))
        .collect();
    let keys = keys?;
    let n = keys.len();
    // Degenerate shapes are refused explicitly, exactly like
    // `psbt edit add-multisig-output`: m in 1..=n, n at most 20.
    if n == 0 {
        return Err(WasmError::msg(
            "a multisig needs at least one participant key",
        ));
    }
    let m = usize::try_from(required)
        .map_err(|_| WasmError::msg("required signature count must fit this platform"))?;
    if m == 0 || m > n {
        return Err(WasmError::msg(format!(
            "{m} signatures cannot be required from {n} keys. Lower the threshold or add a key."
        )));
    }
    if n > 20 {
        return Err(WasmError::msg(format!(
            "{n} keys exceed the 20-key CHECKMULTISIG consensus limit."
        )));
    }
    // OP_<m> <keys...> OP_<n> OP_CHECKMULTISIG, assembler-built.
    let mut tokens: Vec<String> = vec![format!("OP_{m}")];
    tokens.extend(keys.iter().map(|key| key.to_string()));
    tokens.push(format!("OP_{n}"));
    tokens.push("OP_CHECKMULTISIG".into());
    let script = anvil_script::assemble(&tokens.join(" "), anvil_script::AsmMode::Minimal)
        .map_err(WasmError::rejected)?;
    Ok(MultisigScript {
        asm: anvil_script::to_asm_string(&script),
        script,
        ordered_keys_hex: keys.iter().map(|key| key.to_string()).collect(),
    })
}

/// The multisig address capability (Card 3): assemble the script, then
/// encode the chosen address kind from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultisigScriptKind {
    Bare,
    P2sh,
    P2wsh,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MultisigArgs {
    pub required: u64,
    /// One participant hex pubkey per row, in entered order.
    pub pubkey_hexes: Vec<String>,
    /// Keep entered order or sort lexicographically.
    pub sort_keys: bool,
    pub script_kind: MultisigScriptKind,
    pub profile_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MultisigView {
    pub address: String,
    pub threshold: u64,
    pub key_count: u64,
    pub ordered_keys_hex: Vec<String>,
    pub script_hex: String,
    pub script_asm: String,
    pub script_kind: String,
}

/// The typed door: the multisig address + its script + its ASM.
pub fn multisig_address_typed(args: &MultisigArgs) -> Result<MultisigView, WasmError> {
    let profile = crate::profile::parse_profile(&args.profile_id)?;
    let mut hexes = args.pubkey_hexes.clone();
    if args.sort_keys {
        hexes.sort();
    }
    let built = multisig_script(args.required, &hexes)?;
    let address = match args.script_kind {
        MultisigScriptKind::Bare => {
            return Err(WasmError::msg(
                "a bare multisig output has no address; take the script hex from the report",
            ));
        }
        MultisigScriptKind::P2sh => anvil_keys::address::p2sh_from_script(&built.script, profile)
            .map_err(WasmError::rejected)?
            .to_string(),
        MultisigScriptKind::P2wsh => {
            anvil_keys::address::p2wsh_from_script(&built.script, profile).to_string()
        }
    };
    Ok(MultisigView {
        address,
        threshold: args.required,
        key_count: widen(hexes.len()),
        ordered_keys_hex: built.ordered_keys_hex,
        script_hex: built.script.as_bytes().as_hex().to_string(),
        script_asm: built.asm,
        script_kind: match args.script_kind {
            MultisigScriptKind::Bare => "bare".into(),
            MultisigScriptKind::P2sh => "p2sh".into(),
            MultisigScriptKind::P2wsh => "p2wsh".into(),
        },
    })
}

/// The multisig threshold's typed refusal over the participant rows:
/// the create action's decision layer (the engine's script door
/// repeats the checks for its own callers, unchanged). `None` means
/// the threshold can hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdRefusal {
    /// No participant key rows exist; the add control is the control
    /// to correct (the UI's focus map decides).
    NoKeys,
    /// The threshold cannot hold over the keys present.
    Impossible { required: u64, key_count: u64 },
}

impl ThresholdRefusal {
    /// The refusal's sentence: the same words the script door
    /// refuses with, composed once here for the UI's render.
    pub fn detail(&self) -> String {
        match self {
            Self::NoKeys => "a multisig needs at least one participant key".into(),
            Self::Impossible {
                required,
                key_count,
            } => format!(
                "{required} signatures cannot be required from {key_count} keys. Lower the threshold or add a key."
            ),
        }
    }
}

/// The threshold decision: `None` when a spend of `required`
/// signatures over `key_count` participants is representable, the
/// refusal naming the mistake otherwise. The no-keys case outranks
/// the threshold's (the create action's standing order: add
/// participants before tuning the threshold).
pub fn threshold_refusal_typed(required: u64, key_count: usize) -> Option<ThresholdRefusal> {
    if key_count == 0 {
        return Some(ThresholdRefusal::NoKeys);
    }
    let key_count_u64 = widen(key_count);
    if required == 0 || required > key_count_u64 {
        return Some(ThresholdRefusal::Impossible {
            required,
            key_count: key_count_u64,
        });
    }
    None
}

/// The built unsigned transaction as a Base64 PSBT (BIP 174's
/// creator form: the maps start empty, the global holds the tx).
/// The same hex build_tx_typed produced, re-wrapped.
pub fn unsigned_tx_psbt_base64(tx_hex: &str) -> Result<String, WasmError> {
    let tx = crate::support::parse_tx_hex(tx_hex)?;
    let psbt =
        anvil_psbt::from_unsigned_tx(&tx).map_err(|error| WasmError::msg(format!("{error}")))?;
    Ok(anvil_psbt::to_base64(&psbt))
}

/// The PSBT export's round-trip view: the built transaction wrapped
/// as a PSBT whose per-input maps came from the loaded source PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsbtRoundtripView {
    /// The built transaction's PSBT, base64.
    pub psbt_base64: String,
    /// How many of the built transaction's inputs carried a per-input
    /// map from the source PSBT.
    pub carried_inputs: u64,
    /// The built transaction's input count.
    pub input_count: u64,
    /// Carried inputs whose page-applied material the PSBT's maps do
    /// not hold: the export re-derives those inputs from the maps, so
    /// the exported PSBT's wire form differs from the built hex.
    pub diverged_inputs: u64,
}

/// Wraps the built transaction as a PSBT that carries the loaded
/// source PSBT's per-input maps (matched by previous outpoint). This
/// is the export a Sparrow-style round trip needs: the witness and
/// redeem scripts, UTXO data, derivations, and signatures the
/// signer's tool supplied must ride the edit, or the re-imported
/// PSBT reports a missing WitnessScript and cannot sign.
pub fn built_psbt_roundtrip_view(
    source_psbt_base64: &str,
    built_tx_hex: &str,
) -> Result<PsbtRoundtripView, WasmError> {
    let base = anvil_psbt::parse_base64(source_psbt_base64.trim()).map_err(WasmError::rejected)?;
    let tx = crate::support::parse_tx_hex(built_tx_hex.trim())?;
    // The count comes from the carry itself (consume-on-match), so a
    // duplicated outpoint cannot over-report a map that rode once.
    let outcome = anvil_psbt::carry_input_maps(&base, &tx)
        .map_err(|error| WasmError::msg(format!("{error}")))?;
    Ok(PsbtRoundtripView {
        psbt_base64: anvil_psbt::to_base64(&outcome.psbt),
        carried_inputs: widen(outcome.carried),
        input_count: widen(tx.input.len()),
        diverged_inputs: widen(outcome.diverged),
    })
}

/// The typed door: build the transaction through the edit surface.
pub fn build_tx_typed(args: &BuildArgs) -> Result<BuildView, WasmError> {
    let profile = crate::profile::parse_profile(&args.profile_id)?;
    let tx_hex = assemble_rows_tx(args, profile)?;

    let tx = crate::support::parse_tx_hex(&tx_hex)?;
    let decode = anvil_core::decode_hex(&tx_hex).map_err(WasmError::rejected)?;
    let total_in: u64 = checked_sum(args.inputs.iter().map(|row| row.value_sats))?;
    let total_out: u64 = checked_sum(args.outputs.iter().map(|row| row.value_sats))?;
    if total_out > total_in {
        return Err(WasmError::msg(format!(
            "Outputs exceed inputs by {} sats. Reduce a payment or add funds.",
            total_out - total_in
        )));
    }
    Ok(BuildView {
        unsigned_tx_hex: tx_hex.clone(),
        txid: tx.compute_txid().to_string(),
        input_count: widen(tx.input.len()),
        output_count: widen(tx.output.len()),
        total_in_sats: total_in,
        total_out_sats: total_out,
        fee_sats: total_in - total_out,
        vsize: widen(decode.vsize),
        version: args.version,
        locktime: args.locktime,
        material: built_material(&tx, widen(tx.input.len())),
    })
}

/// The built transaction's material state over the validity layer's
/// per-input statuses. Any unreadable input dominates the sentence
/// (no claim is made about it); a fully signed build is the
/// transaction's own size; a partial one names what it carries.
fn built_material(tx: &Transaction, total_inputs: u64) -> BuiltMaterial {
    use anvil_core::{SignatureLayer, SignatureStatus as Status};
    let report = anvil_core::validity(&bitcoin::consensus::serialize(tx));
    let statuses = match &report.signatures {
        SignatureLayer::PerInput(statuses) => statuses,
        // The parse layer built this transaction; the signature
        // layer's absence is itself unreadable material.
        SignatureLayer::NotReached => {
            return BuiltMaterial::UnreadableMaterial {
                unreadable_inputs: total_inputs,
            };
        }
    };
    let mut signed_inputs = 0u64;
    let mut unreadable_inputs = 0u64;
    for status in statuses {
        match status {
            Status::Signed { evidence: _ } => signed_inputs += 1,
            Status::Unsigned => {}
            Status::Unknown { reason: _ } => unreadable_inputs += 1,
        }
    }
    if unreadable_inputs > 0 {
        BuiltMaterial::UnreadableMaterial { unreadable_inputs }
    } else if signed_inputs == widen(statuses.len()) {
        BuiltMaterial::Signed
    } else if signed_inputs == 0 {
        BuiltMaterial::Unsigned
    } else {
        BuiltMaterial::PartiallySigned { signed_inputs }
    }
}

/// The outpoint and sequence one draft input contributes to the
/// assembled transaction (an unsigned tx carries no amounts and no
/// prevout scripts).
struct DraftSpend {
    previous_txid: String,
    previous_vout: u32,
    sequence: u32,
    script_sig_hex: String,
    witness_items: Vec<String>,
}

/// Assembles the unsigned transaction the rows describe through the
/// SAME edit ops the build runs, WITHOUT the over-spend refusal: the
/// balance strip must estimate sizes even for a draft that over-assigns
/// its inputs. Version and lock time come from the args.
fn assemble_rows_tx(args: &BuildArgs, profile: ChainProfile) -> Result<String, WasmError> {
    let spends: Vec<DraftSpend> = args
        .inputs
        .iter()
        .map(|row| DraftSpend {
            previous_txid: row.previous_txid.clone(),
            previous_vout: row.previous_vout,
            sequence: row.sequence,
            script_sig_hex: row.script_sig_hex.clone(),
            witness_items: row.witness_items.clone(),
        })
        .collect();
    assemble_draft_tx(&spends, &args.outputs, args.version, args.locktime, profile)
}

/// One builder input row's own serialized footprint on the weight
/// basis: the 41-byte skeleton's 164 wu plus the row's signed spend
/// weight (the loaded facts win, the filled prevout script names
/// the class, a script-less row keeps the bare skeleton). The
/// segwit marker is the transaction's own, not a row's, so it is
/// not part of this figure.
pub fn input_row_weight_wu(row: &BalanceInput) -> u64 {
    164 + row
        .spend_weight_wu
        .or_else(|| input_spend_weight_delta(&row.script_pubkey_hex))
        .unwrap_or(0)
}

/// The CompactSize prefix's own length in bytes: 1 below 253, 3
/// through two bytes of value, 5 above.
fn compact_size_len(bytes: usize) -> u64 {
    match bytes {
        0..=252 => 1,
        253..=65_535 => 3,
        _ => 5,
    }
}

/// One builder output row's own serialized footprint on the weight
/// basis: the 8-byte value, the script's CompactSize prefix, and the
/// script itself, all weight-units (x4). None when the row's
/// destination does not build into a script (an unparseable entry).
pub fn output_row_weight_wu(row: &OutputRow, profile: ChainProfile) -> Option<u64> {
    let script = output_script(&row.destination, profile).ok()?;
    let script_bytes = script.as_bytes().len();
    Some(4 * (8 + compact_size_len(script_bytes) + script_bytes as u64))
}

/// The builder rows' own serialized footprint, split by section:
/// (the inputs' vbytes, the outputs' vbytes). Each section's weight
/// rides the same assembly the estimate basis uses, measured against
/// the empty skeleton's: the difference is exactly the section's
/// rows (the count varints' moves and the segwit marker land where
/// they belong, because each side's assemble is a real transaction).
/// The same honesty rules apply: the loaded spend facts win, the
/// filled prevout scripts name the class, a script-less input row
/// reads the P2PKH-assumed skeleton.
pub fn section_vbytes(
    inputs: &[BalanceInput],
    outputs: &[OutputRow],
    profile: ChainProfile,
) -> Result<(u64, u64), WasmError> {
    // The skeleton, unsigned: the input side's signed weights ride the
    // carried per-input figures, never this reassembly.
    let spends: Vec<DraftSpend> = inputs
        .iter()
        .map(|row| DraftSpend {
            previous_txid: row.previous_txid.clone(),
            previous_vout: row.previous_vout,
            sequence: row.sequence,
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
        })
        .collect();
    let weight_of = |rows: &[OutputRow]| -> Result<u64, WasmError> {
        let tx_hex = assemble_draft_tx(&spends, rows, 2, 0, profile)?;
        let decoded = anvil_core::decode_hex(&tx_hex)
            .map_err(|_| WasmError::msg("the draft does not decode"))?;
        Ok(decoded.weight)
    };
    // The split: the outputs' weight is the whole skeleton minus the
    // inputs-only one; the inputs' own weight is the inputs-only
    // skeleton minus the empty base, plus each input's signed spend
    // weight (the loaded facts win, the filled prevout scripts name
    // the class, a script-less row reads the P2PKH-assumed skeleton)
    // and the class-only-segwit marker's 2 wu -- the same additions
    // the estimate basis makes.
    let base_tx_hex = assemble_draft_tx(&[], &[], 2, 0, profile)?;
    let base_wu = anvil_core::decode_hex(&base_tx_hex)
        .map_err(|_| WasmError::msg("the base does not decode"))?
        .weight;
    let inputs_only_wu = weight_of(&[])?;
    let whole_wu = weight_of(outputs)?;
    let spent: u64 = inputs
        .iter()
        .map(|row| {
            row.spend_weight_wu
                .or_else(|| input_spend_weight_delta(&row.script_pubkey_hex))
                .unwrap_or(0)
        })
        .sum();
    let class_only_segwit = inputs
        .iter()
        .any(|row| row.spend_weight_wu.is_none() && input_is_segwit(&row.script_pubkey_hex));
    let marker = if class_only_segwit { 2 } else { 0 };
    let outputs_wu = whole_wu - inputs_only_wu;
    let inputs_wu = inputs_only_wu - base_wu + spent + marker;
    Ok((inputs_wu.div_ceil(4), outputs_wu.div_ceil(4)))
}

fn assemble_draft_tx(
    spends: &[DraftSpend],
    outputs: &[OutputRow],
    version: i32,
    locktime: u32,
    profile: ChainProfile,
) -> Result<String, WasmError> {
    let mut tx_hex = empty_tx_hex();
    for row in spends {
        let outcome = crate::tx::tx_edit_add_input_typed(
            &tx_hex,
            &crate::tx::InputSpec {
                previous_txid: row.previous_txid.clone(),
                previous_vout: row.previous_vout,
                script_sig_hex: row.script_sig_hex.clone(),
                sequence: row.sequence,
                witness_items: row.witness_items.clone(),
            },
        )?;
        tx_hex = outcome_report_hex(&outcome);
    }
    for row in outputs {
        let script_pubkey = output_script(&row.destination, profile)?;
        let outcome = crate::tx::tx_edit_add_output_typed(
            &tx_hex,
            row.value_sats,
            &script_pubkey.as_bytes().as_hex().to_string(),
        )?;
        tx_hex = outcome_report_hex(&outcome);
    }
    // The requested version and locktime are set on the built tx: the
    // page's fields are facts about the transaction, never ignored
    // inputs (the base tx's defaults stand only when never asked).
    let outcome = crate::tx::tx_edit_set_version_typed(&tx_hex, version)?;
    let tx_hex = outcome_report_hex(&outcome);
    let outcome = crate::tx::tx_edit_set_locktime_typed(&tx_hex, locktime)?;
    Ok(outcome_report_hex(&outcome))
}

/// A checked sum of sat amounts; overflow is an error, never a wrap.
fn checked_sum(mut values: impl Iterator<Item = u64>) -> Result<u64, WasmError> {
    values.try_fold(0u64, |sum, value| {
        sum.checked_add(value)
            .ok_or_else(|| WasmError::msg("an amount sum overflowed"))
    })
}

/// One spend row of the balance snapshot: the outpoint and sequence
/// the unsigned transaction assembles from, plus the previous
/// output's exact value WHEN the row knows it. A loaded transaction
/// leaves every amount cell empty until the prevout fill or the user
/// completes it; the exact fee needs them all, the estimate does not
/// (the unsigned tx carries no amounts).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BalanceInput {
    pub previous_txid: String,
    pub previous_vout: u32,
    pub sequence: u32,
    /// The exact previous output value when known (the fee and the
    /// totals need it); absent while the row still misses its amount.
    pub value_sats: Option<u64>,
    /// The spent output's scriptPubKey, hex (the fill panel's data):
    /// the estimate basis reads each input's SIGNED spend weight from
    /// its class (the scriptsig or witness the real signing carries).
    pub script_pubkey_hex: String,
    /// The LOADED transaction's own spend weight for this input when
    /// the row is a loaded input: the scriptsig and witness bytes the
    /// serialization actually carries, with the witness marker+flag's
    /// 2 wu baked into the FIRST witness-carrying input's figure (so
    /// the sum is the loaded transaction's exact spend cost). This is
    /// a FACT, not a class guess: the estimate prefers it over the
    /// class canonical, so every input kind - P2SH, P2WSH, script-path
    /// taproot, grind witnesses - sizes exactly as the loaded
    /// transaction did.
    pub spend_weight_wu: Option<u64>,
}

/// The fee basis the snapshot runs at, chosen by the caller: it
/// selects WHICH figure is the TARGET for the remainder and the
/// suggestions. It never gates the actual-fee arithmetic (inputs
/// minus outputs computes whenever every prevout amount is known).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum FeeBasis {
    /// The draft is the loaded transaction with nothing the load set
    /// edited: the target is the draft's own actual fee (the signed
    /// tx's truth), so the remainder is balanced by construction.
    /// The caller carries the loaded transaction's OWN vsize (from
    /// its full serialization, witness and all): the skeleton the
    /// estimate basis reassembles has no scripts and no witness, so
    /// its size understates the real one and every rate figure over
    /// it would be wrong. The door downgrades to the estimate over
    /// any unknown input amount (an exact fee needs them all).
    Exact { actual_vsize: u64 },
    /// The target is the caller's fee rate over the unsigned
    /// transaction's size; the actual fee still renders beside it
    /// when they diverge.
    Estimated,
}

/// The fee figure behind the snapshot's remainder, tagged by its
/// basis so no consumer can render an estimate as a truth or the
/// reverse. The ACTUAL fee (inputs minus outputs) figures whenever
/// every prevout amount is known, regardless of provenance; the
/// estimate appears alone only while an amount is still unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "figure", rename_all = "snake_case")]
pub enum FeeFigure {
    /// The actual fee alone: inputs minus outputs, when it equals the
    /// target figure (the loaded transaction's own truth, or an
    /// estimate that happens to land on it).
    Exact { fee_sats: u64 },
    /// The actual fee AND the diverging target (the estimate at the
    /// selected rate): an edited draft paying differently from the
    /// chosen rate. Both render, each under its own label.
    ExactWithTarget { actual_sats: u64, target_sats: u64 },
    /// The rate estimate over the unsigned size. Shown alone while
    /// an amount is still unknown (no actual fee exists to show),
    /// and beside the deficit wording when the outputs already
    /// exceed the inputs: no fee exists there, but the estimate is
    /// still the target the reductions' give aims at, and it is
    /// always labeled estimated, never a fee.
    Estimated { fee_sats: u64 },
    /// No fee exists to name: the outputs already exceed the inputs
    /// AND the draft is at the exact basis, where no selected-rate
    /// target stands behind the reductions (the deficit wording
    /// names the gap).
    Absent,
}

/// One checklist row's state. The dash is the only honest icon for a
/// fact the draft does not determine yet; a passed check is never
/// rendered for an unknown fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum CheckState {
    Passed,
    Failed,
    NotYetKnown,
}

/// The transaction checks checklist: four fixed facts about the
/// draft, computed in the ONE snapshot the strip, the checklist, and
/// the suggestions panel all render from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransactionChecks {
    pub input_amounts_known: CheckState,
    /// Coverage references the TARGET fee basis (the estimate at the
    /// selected rate), never the actual: the payments plus the fee at
    /// the chosen rate must fit the inputs. A draft that balances at
    /// a lower actual fee still fails this row honestly.
    pub payments_and_fee_covered: CheckState,
    pub outputs_meet_dust_limits: CheckState,
    /// The actual fee sits within the excessive-fee guardrail (the
    /// factor of the selected-rate estimate below).
    pub fee_not_excessive: CheckState,
}

/// The suggestions panel's surface for this snapshot, typed so the
/// UI's render branches once, exhaustively, on the state itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "surface", rename_all = "snake_case")]
pub enum SuggestionSurface {
    /// The draft is over-assigned at this basis: one row per Address
    /// output (the panel's list), the route beneath the rows, and, at
    /// the estimate basis, the last output's end-state decision.
    Reduce {
        /// The total cuts needed at the chosen fee basis.
        shortfall_sats: u64,
        rows: Vec<OverAssignRow>,
        route: OverAssignRoute,
        last_output: Option<LastOutputAdjustment>,
    },
    /// The draft leaves sats unassigned at the user's rate: the
    /// mirror of Reduce. One row per amount-carrying output, each
    /// proposing to absorb the WHOLE remainder (the same remainder
    /// identity), landing the draft balanced at the selected rate.
    Assign {
        /// The unassigned sats the adjustment adds.
        remainder_sats: u64,
        rows: Vec<AssignRow>,
    },
    /// Balanced or unassigned at this basis: nothing needs reducing,
    /// the quiet line, the checklist remains.
    NoReductions,
    /// The snapshot cannot classify the draft yet (an input amount
    /// still unknown): no reduction surface at all, the checklist
    /// carries the state.
    NotKnown,
}

/// The balance strip's computed facts (the create page's remainder
/// line). All the money math runs here, over the engine crates (D-1-2);
/// the UI only renders the state it is given. ONE snapshot: the same
/// view renders the strip, the checklist, and the panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BalanceView {
    pub state: BalanceState,
    pub total_in_sats: u64,
    pub total_out_sats: u64,
    /// The fee figure behind the remainder, tagged by its basis (the
    /// actual truth, the actual plus the diverging target, the rate
    /// estimate, or nothing at all).
    pub fee: FeeFigure,
    pub vsize_unsigned: u64,
    /// The LOADED transaction's own effective fee rate (the actual
    /// fee over the actual size, on the milli basis; fixed-point, no
    /// floats), present exactly when the fee figure carries the
    /// transaction's real fee (the exact basis). The user inspecting
    /// a serialized transaction reads ITS rate here - never the
    /// selected editing rate beside it.
    pub effective_rate_milli: Option<u64>,
    /// The actual fee over the ESTIMATED signed size (the class
    /// canonicals' growth applied), on the same milli basis: present
    /// at the estimate basis when the real fee is known. The rate box
    /// adopts it on import -- an unsigned load's size is estimable
    /// without signatures (the UTXO's script class names the
    /// witness/scriptSig shape), and the estimate label on the strip
    /// says so; this is never the "effective" truth figure.
    pub estimated_effective_rate_milli: Option<u64>,
    /// The excessive-fee warning's sentence, present exactly when
    /// `checks.fee_not_excessive` is Failed (one computation, the
    /// engine's): the actual fee against the guardrail factor of the
    /// selected-rate estimate.
    pub excessive_fee_warning: Option<String>,
    pub checks: TransactionChecks,
    pub suggestion: SuggestionSurface,
}

/// The balance strip's state: the remainder inputs minus outputs minus
/// the fee figure, or the reason no computation was possible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BalanceState {
    /// The rows miss the details the computation needs.
    Unknown { reason: String },
    /// Every sat is assigned: at the exact basis always (the fee is
    /// the unassigned pool itself); at the estimate basis when the
    /// inputs minus outputs equals the estimated fee exactly.
    Balanced,
    /// A positive remainder no output claims. As drafted it is the
    /// fee; the UI offers to add it as change instead.
    Unassigned { sats: u64 },
    /// The outputs (plus the fee figure) exceed the inputs by more
    /// than the actual fee can absorb, while a fee still exists.
    OverAssigned { sats: u64 },
    /// The outputs exceed the inputs outright: no fee exists, and
    /// the honest wording names the gap (never a negative fee).
    Deficit { sats: u64 },
}

/// The balance snapshot's typed door: the rows' totals, the unsigned
/// size, the fee figures (the actual whenever every prevout amount
/// is known, plus the diverging target), the remainder's state, the
/// checklist's four facts, and the suggestions panel's surface --
/// all one call, so every rendered surface agrees. The rate arrives
/// on the milli basis (the strip renders at the held selection's
/// basis; the policy rate is the standing default). A draft whose
/// rows cannot assemble (a bad address or script hex) is an Unknown
/// state naming what to fix, never a refusal.
pub fn balance_view_typed(
    inputs: &[BalanceInput],
    outputs: &[OutputRow],
    profile_id: &str,
    fee_rate_milli_sat_per_vbyte: u64,
    basis: FeeBasis,
) -> Result<BalanceView, WasmError> {
    rate::validate_rate_milli(fee_rate_milli_sat_per_vbyte)?;
    let profile = crate::profile::parse_profile(profile_id)?;
    let all_known = inputs.iter().all(|row| row.value_sats.is_some());
    // The checklist's row three and the reduction surface need the
    // outputs' actual scripts, which only the assembled transaction
    // carries; both run over it below. The draft assembles without
    // the amounts (the unsigned tx carries none).
    let spends: Vec<DraftSpend> = inputs
        .iter()
        .map(|row| DraftSpend {
            previous_txid: row.previous_txid.clone(),
            previous_vout: row.previous_vout,
            sequence: row.sequence,
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
        })
        .collect();
    let not_known = || TransactionChecks {
        input_amounts_known: if all_known {
            CheckState::Passed
        } else {
            CheckState::NotYetKnown
        },
        payments_and_fee_covered: CheckState::NotYetKnown,
        outputs_meet_dust_limits: CheckState::NotYetKnown,
        fee_not_excessive: CheckState::NotYetKnown,
    };
    let unknown = |reason: &str,
                   fee: FeeFigure,
                   vsize_unsigned: u64,
                   checks: TransactionChecks,
                   suggestion: SuggestionSurface| {
        Ok(BalanceView {
            state: BalanceState::Unknown {
                reason: reason.into(),
            },
            total_in_sats: 0,
            total_out_sats: 0,
            fee,
            vsize_unsigned,
            effective_rate_milli: None,
            estimated_effective_rate_milli: None,
            excessive_fee_warning: None,
            checks,
            suggestion,
        })
    };
    // No inputs, nothing to spend from: the remainder is unknown, not
    // a computed zero (an empty draft's "remainder" is meaningless).
    if inputs.is_empty() {
        return unknown(
            "fill input details first",
            FeeFigure::Absent,
            0,
            not_known(),
            SuggestionSurface::NotKnown,
        );
    }
    let tx_hex = match assemble_draft_tx(&spends, outputs, 2, 0, profile) {
        Ok(tx_hex) => tx_hex,
        Err(_) => {
            return unknown(
                "check the input and output details",
                FeeFigure::Absent,
                0,
                not_known(),
                SuggestionSurface::NotKnown,
            );
        }
    };
    let decode = match anvil_core::decode_hex(&tx_hex) {
        Ok(decode) => decode,
        Err(_) => {
            return unknown(
                "check the input and output details",
                FeeFigure::Absent,
                0,
                not_known(),
                SuggestionSurface::NotKnown,
            );
        }
    };
    let vsize_unsigned = match basis {
        // The loaded transaction's own size is the truth (witness
        // and all); the reassembled skeleton's is the estimate -
        // grown by each input's SIGNED spend weight when the fill's
        // prevout scripts name the class (a P2PKH input really
        // carries a 107-byte scriptsig, a P2WPKH input a 108-byte
        // witness; the script-less skeleton understates all of it,
        // which read as a wrong fee on every edited real
        // transaction). Script-based spends keep the floor: the
        // redeem script's size is unknowable here.
        FeeBasis::Exact { actual_vsize } => actual_vsize,
        FeeBasis::Estimated => {
            // Each input's weight is independent. The loaded
            // transaction's own spend facts (the override) win: they
            // are facts, exact for every kind, and self-contained
            // (the mapping baked the marker+flag into the first
            // witness input's cost). The class canonicals come next
            // (they need the marker adding); the unknowable classes
            // keep the floor - partial knowledge beats none.
            let spent: u64 = inputs
                .iter()
                .map(|row| {
                    row.spend_weight_wu
                        .or_else(|| input_spend_weight_delta(&row.script_pubkey_hex))
                        .unwrap_or(0)
                })
                .sum();
            let class_only_segwit = inputs.iter().any(|row| {
                row.spend_weight_wu.is_none() && input_is_segwit(&row.script_pubkey_hex)
            });
            let marker = if class_only_segwit { 2 } else { 0 };
            let weight = decode.weight + spent + marker;
            weight.div_ceil(4)
        }
    };
    let tx = match crate::support::parse_tx_hex(&tx_hex) {
        Ok(tx) => tx,
        Err(_) => {
            return unknown(
                "check the input and output details",
                FeeFigure::Absent,
                vsize_unsigned,
                not_known(),
                SuggestionSurface::NotKnown,
            );
        }
    };
    // The checklist's dust row: the outputs as assembled, against the
    // engine's own standardness policy. The outputs are complete
    // whenever the assembly succeeded, so the fact is known here.
    let dust_ok = tx
        .output
        .iter()
        .all(|txout| match anvil_core::standardness_dust(txout) {
            anvil_core::DustCheck::NotDust => true,
            anvil_core::DustCheck::Dust {
                minimal_non_dust: _,
            } => false,
        });
    let checks_dust = if dust_ok {
        CheckState::Passed
    } else {
        CheckState::Failed
    };
    // An unknown input amount pins the whole snapshot: the exact fee
    // needs every amount, and so does the inputs' sum behind the
    // remainder. The fee estimate still computes (the unsigned tx
    // carries no amounts), and it is the figures line's label.
    if !all_known {
        let fee =
            rate::fee_sats_for(fee_rate_milli_sat_per_vbyte, vsize_unsigned).ok_or_else(|| {
                WasmError::msg("the entered amounts exceed what this tool can compute")
            })?;
        return unknown(
            "fill input details first",
            FeeFigure::Estimated { fee_sats: fee },
            vsize_unsigned,
            TransactionChecks {
                input_amounts_known: CheckState::NotYetKnown,
                payments_and_fee_covered: CheckState::NotYetKnown,
                outputs_meet_dust_limits: checks_dust,
                fee_not_excessive: CheckState::NotYetKnown,
            },
            SuggestionSurface::NotKnown,
        );
    }
    let total_in = checked_sum(inputs.iter().map(|row| {
        row.value_sats
            .expect("all amounts are known past the all_known gate")
    }))?;
    let total_out = checked_sum(outputs.iter().map(|row| row.value_sats))?;
    // The selected-rate estimate over the unsigned size: the TARGET
    // figure the coverage and excessive-fee rows reference, and the
    // target basis for a non-loaded draft's remainder.
    let estimated_fee = rate::fee_sats_for(fee_rate_milli_sat_per_vbyte, vsize_unsigned)
        .ok_or_else(|| WasmError::msg("the entered amounts exceed what this tool can compute"))?;
    // The ACTUAL fee is the inputs minus the outputs, computable
    // whenever every prevout amount is known; the loaded-original
    // match (provenance) never gates the arithmetic. The BASIS
    // chooses which figure is the TARGET for the remainder and the
    // suggestions: the loaded transaction's own truth, or the
    // estimate at the selected rate.
    let actual_fee = total_in.checked_sub(total_out);
    // The loaded transaction's own effective rate: the actual fee
    // over the actual size, on the fixed-point milli basis (the fee
    // and the vsize are the transaction's own truth, so the rate is
    // too). EXACTLY at the exact basis: the estimate basis's size is
    // a skeleton (no scripts, no witness), so a rate over it would
    // not be the transaction's own. The round-down to whole millis
    // loses at most a sub-milli remainder, and the canonical text
    // renders up to three decimals of the SAME figure the checks'
    // excessive row reads.
    let effective_rate_milli = match basis {
        FeeBasis::Exact { actual_vsize: _ } => actual_fee
            .map(|fee| fee * 1_000 / vsize_unsigned)
            .filter(|_| vsize_unsigned > 0),
        FeeBasis::Estimated => None,
    };
    // The estimate basis's own figure: the real fee over the grown
    // estimate (never rendered as the "effective" truth; the box's
    // adoption reads it on an unsigned load).
    let estimated_effective_rate_milli = match basis {
        FeeBasis::Exact { actual_vsize: _ } => None,
        FeeBasis::Estimated => actual_fee
            .map(|fee| fee * 1_000 / vsize_unsigned)
            .filter(|_| vsize_unsigned > 0),
    };
    let (fee, state, suggestion) = match actual_fee {
        None => {
            // The deficit: the outputs exceed the inputs outright, no
            // fee exists, and the wording names the gap (never a
            // negative fee), whatever the provenance. The figure is
            // the rate estimate, labeled estimated: it is the target
            // the rows' give aims at (the estimate basis adds it to
            // the gap), and it must never render as a fee. The exact
            // basis has no rate target behind the reductions, so the
            // figure is Absent there.
            let deficit_sats = total_out - total_in;
            let give_sats = match basis {
                FeeBasis::Exact { actual_vsize: _ } => deficit_sats,
                FeeBasis::Estimated => deficit_sats.saturating_add(estimated_fee),
            };
            let (rows, route) = reduction_rows_and_route(give_sats, &tx, outputs);
            // The last payment's end state rides the estimate basis
            // only (the exact basis has no rate target to fall short
            // of).
            let last_output = match basis {
                FeeBasis::Exact { actual_vsize: _ } => None,
                FeeBasis::Estimated => {
                    last_output_decision(&tx, outputs, total_in, fee_rate_milli_sat_per_vbyte)?
                }
            };
            (
                match basis {
                    FeeBasis::Exact { actual_vsize: _ } => FeeFigure::Absent,
                    FeeBasis::Estimated => FeeFigure::Estimated {
                        fee_sats: estimated_fee,
                    },
                },
                BalanceState::Deficit { sats: deficit_sats },
                SuggestionSurface::Reduce {
                    shortfall_sats: give_sats,
                    rows,
                    route,
                    last_output,
                },
            )
        }
        Some(actual_sats) => {
            // The TARGET is the user's selected rate's fee over this
            // transaction's own size - in both bases. The old read
            // (the target = the actual at the exact basis) erased the
            // user's editing rate from every loaded-transaction
            // figure: the target fee, the remainder, and the
            // suggestions never saw their rate at all.
            let target_sats = estimated_fee;
            let fee = if actual_sats == target_sats {
                FeeFigure::Exact {
                    fee_sats: actual_sats,
                }
            } else {
                FeeFigure::ExactWithTarget {
                    actual_sats,
                    target_sats,
                }
            };
            // The remainder against the target. At the exact basis
            // the target is the actual, so this is always balanced
            // (the loaded transaction's own truth); at the estimate
            // basis the chosen rate decides unassigned or short.
            let remaining = i64::try_from(total_in)
                .ok()
                .and_then(|in_sats| in_sats.checked_sub(i64::try_from(total_out).ok()?))
                .and_then(|net| net.checked_sub(i64::try_from(target_sats).ok()?));
            let Some(remaining) = remaining else {
                return Err(WasmError::msg(
                    "the entered amounts exceed what this tool can compute",
                ));
            };
            let state = if remaining > 0 {
                BalanceState::Unassigned {
                    sats: remaining.unsigned_abs(),
                }
            } else if remaining == 0 {
                BalanceState::Balanced
            } else {
                BalanceState::OverAssigned {
                    sats: remaining.unsigned_abs(),
                }
            };
            let suggestion = match &state {
                BalanceState::OverAssigned { sats } => {
                    let (rows, route) = reduction_rows_and_route(*sats, &tx, outputs);
                    SuggestionSurface::Reduce {
                        shortfall_sats: *sats,
                        rows,
                        route,
                        last_output: last_output_decision(
                            &tx,
                            outputs,
                            total_in,
                            fee_rate_milli_sat_per_vbyte,
                        )?,
                    }
                }
                BalanceState::Unassigned { sats } => SuggestionSurface::Assign {
                    remainder_sats: *sats,
                    rows: assign_rows(*sats, &tx, outputs),
                },
                BalanceState::Balanced => SuggestionSurface::NoReductions,
                BalanceState::Deficit { sats: _ } | BalanceState::Unknown { reason: _ } => {
                    SuggestionSurface::NotKnown
                }
            };
            (fee, state, suggestion)
        }
    };
    // The coverage row references the fee the draft TARGETS: at the
    // estimate basis that is the estimate at the selected rate; at
    // the exact basis the draft's own actual fee is the target (the
    // loaded truth). The payments plus that fee must fit the inputs;
    // both sides of a disagreement fail the row honestly (D-2-11).
    let coverage = coverage_state(basis, actual_fee, total_in, total_out, estimated_fee);
    // The excessive-fee row: the actual fee against the guardrail
    // factor of the selected-rate estimate. The warning sentence is
    // computed once here (the door owns the money math) and rides
    // the view beside the row's state.
    let (excessive_state, excessive_warning) = match actual_fee {
        Some(actual_sats) => {
            match excessive_fee_warning(actual_sats, estimated_fee, vsize_unsigned) {
                Some(warning) => (CheckState::Failed, Some(warning)),
                None => (CheckState::Passed, None),
            }
        }
        None => (CheckState::NotYetKnown, None),
    };
    Ok(BalanceView {
        state,
        total_in_sats: total_in,
        total_out_sats: total_out,
        fee,
        vsize_unsigned,
        effective_rate_milli,
        estimated_effective_rate_milli,
        excessive_fee_warning: excessive_warning,
        checks: TransactionChecks {
            input_amounts_known: CheckState::Passed,
            payments_and_fee_covered: coverage,
            outputs_meet_dust_limits: checks_dust,
            fee_not_excessive: excessive_state,
        },
        suggestion,
    })
}

/// The change editor's plan: whether the remainder can become a change
/// output at the estimated fee (including the new output's size), and
/// the numbers the editor shows. The confirm button's disabled state
/// and its reason come from this plan's own data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ChangePlan {
    /// The change output fits at the estimated fee.
    Addable {
        change_sats: u64,
        /// The remainder the strip showed BEFORE the change: inputs
        /// minus outputs minus the fee over the draft's own size (the
        /// round-14 finding: the reconciliation is visible).
        remainder_before_sats: u64,
        estimated_fee_sats: u64,
        /// What adding the change output adds to that fee: the
        /// enlarged fee minus the fee over the draft's own size.
        estimated_fee_delta_sats: u64,
        vsize_with_change: u64,
        fee_rate_milli: u64,
    },
    /// The remainder cannot cover the estimated fee including the new
    /// output's size.
    FeeExceedsRemainder {
        remainder_sats: u64,
        estimated_fee_sats: u64,
    },
    /// Change falls below the selected rate or the standard relay floor.
    Dust {
        change_sats: u64,
        minimal_non_dust_sats: u64,
    },
}

/// The change editor's typed door: builds the draft plus one Address
/// change output (the value does not change the size, so a stand-in
/// amount sizes the enlarged transaction exactly), estimates the fee at
/// the selected rate, and checks the resulting change for dust.
pub fn change_plan_typed(
    inputs: &[InputRow],
    outputs: &[OutputRow],
    change_address: &str,
    profile_id: &str,
    fee_rate_milli: u64,
) -> Result<ChangePlan, WasmError> {
    rate::validate_rate_milli(fee_rate_milli)?;
    let profile = crate::profile::parse_profile(profile_id)?;
    let args = BuildArgs {
        inputs: inputs.to_vec(),
        outputs: outputs.to_vec(),
        version: 2,
        locktime: 0,
        profile_id: profile_id.to_string(),
    };
    let base_hex = assemble_rows_tx(&args, profile)?;
    // The fee over the DRAFT's own size: the strip's "estimated fee so
    // far", and the base of the change's delta.
    let base = anvil_core::decode_hex(&base_hex).map_err(WasmError::rejected)?;
    let estimated_fee_before = rate::fee_sats_for(fee_rate_milli, widen(base.vsize))
        .ok_or_else(|| WasmError::msg("the entered amounts exceed what this tool can compute"))?;
    let change_script = output_script(
        &DestinationSpec::Address {
            address: change_address.trim().to_string(),
        },
        profile,
    )?;
    // The enlarged transaction's size: the output's 8-byte value field
    // is size-invariant, so any representable stand-in amount sizes it
    // exactly. The address decode above already validated the script.
    let stand_in = checked_sum(inputs.iter().map(|row| row.value_sats))?;
    let outcome = crate::tx::tx_edit_add_output_typed(
        &base_hex,
        stand_in,
        &change_script.as_bytes().as_hex().to_string(),
    )?;
    let enlarged_hex = outcome_report_hex(&outcome);
    let enlarged = anvil_core::decode_hex(&enlarged_hex).map_err(WasmError::rejected)?;
    let vsize_with_change = widen(enlarged.vsize);
    let estimated_fee = rate::fee_sats_for(fee_rate_milli, vsize_with_change)
        .ok_or_else(|| WasmError::msg("the entered amounts exceed what this tool can compute"))?;
    let total_out = checked_sum(outputs.iter().map(|row| row.value_sats))?;
    let remainder = checked_sum(inputs.iter().map(|row| row.value_sats))?
        .checked_sub(total_out)
        .ok_or_else(|| WasmError::msg("outputs exceed inputs: nothing is available for change"))?;
    let Some(change_sats) = remainder.checked_sub(estimated_fee) else {
        return Ok(ChangePlan::FeeExceedsRemainder {
            remainder_sats: remainder,
            estimated_fee_sats: estimated_fee,
        });
    };
    if change_sats > bitcoin::Amount::MAX.to_sat() {
        return Err(WasmError::msg(
            "the change amount exceeds the representable range",
        ));
    }
    // At 1 sat/vByte the engine's dust threshold gives the exact size
    // basis. Price it in millis without rounding the rate to sat/kwu.
    let dust_vbytes = change_script
        .minimal_non_dust_custom(bitcoin::FeeRate::from_sat_per_vb_u32(1))
        .to_sat();
    let selected_floor = rate::fee_sats_for(fee_rate_milli, dust_vbytes)
        .ok_or_else(|| WasmError::msg("the change dust threshold overflowed"))?;
    let minimal_non_dust_sats = selected_floor.max(plans::dust_floor_sats(&change_script));
    if change_sats < minimal_non_dust_sats {
        Ok(ChangePlan::Dust {
            change_sats,
            minimal_non_dust_sats,
        })
    } else {
        // The reconciliation numbers (the round-14 finding): the
        // remainder before the change (inputs minus outputs minus
        // the fee over the draft's size) and the change's fee
        // delta. The addable remainder covered even the enlarged
        // fee, so it covers the smaller base fee: both sums are
        // exact, no saturation can fire.
        let estimated_fee_delta_sats = estimated_fee.saturating_sub(estimated_fee_before);
        let remainder_before_sats = change_sats
            .checked_add(estimated_fee_delta_sats)
            .ok_or_else(|| WasmError::msg("the change reconciliation overflowed"))?;
        Ok(ChangePlan::Addable {
            change_sats,
            remainder_before_sats,
            estimated_fee_sats: estimated_fee,
            estimated_fee_delta_sats,
            vsize_with_change,
            fee_rate_milli,
        })
    }
}

/// The change editor's rendered texts for one plan: the money
/// sentences (the fee reconciliation line, the note, the confirm's
/// label) and the amount field's exact sats. One composer so the
/// tests pin the editor's exact words against the door's own plans;
/// the UI only stamps the fields (the selected rate is an estimate:
/// no live network fee recommendation is fetched).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeEditorTexts {
    /// The amount field's exact sats (`None` clears the field).
    pub amount_sats: Option<u64>,
    pub fee_line: String,
    pub note: String,
    pub confirm_label: String,
    pub confirm_enabled: bool,
}

/// The editor's texts for one plan: the sentences' single home (the
/// door's plan carries the figures, this carries the words).
pub fn change_editor_texts(plan: &ChangePlan) -> ChangeEditorTexts {
    match plan {
        ChangePlan::Addable {
            change_sats,
            remainder_before_sats,
            estimated_fee_sats,
            estimated_fee_delta_sats,
            vsize_with_change,
            fee_rate_milli,
        } => ChangeEditorTexts {
            amount_sats: Some(*change_sats),
            fee_line: format!(
                "Remainder before the change: {} sats. Estimated fee including the change output: {} sats at the selected rate of {} sats/vByte; a live network fee recommendation is not fetched ({} vbytes, estimated: the final signed size is larger). Adding change raises the estimated fee by {} sats.",
                grouped(*remainder_before_sats),
                grouped(*estimated_fee_sats),
                canonical_rate_text(*fee_rate_milli),
                vsize_with_change,
                grouped(*estimated_fee_delta_sats)
            ),
            note: "The change output joins the rows as a normal output you can edit; later edits never resize it. Anvil never infers the destination.".into(),
            confirm_label: format!("Add {} sats as change", grouped(*change_sats)),
            confirm_enabled: true,
        },
        ChangePlan::FeeExceedsRemainder {
            remainder_sats,
            estimated_fee_sats,
        } => ChangeEditorTexts {
            amount_sats: None,
            fee_line: format!(
                "Estimated fee including the change output: {} sats (estimated: the final signed size is larger).",
                grouped(*estimated_fee_sats)
            ),
            note: format!(
                "The remainder ({} sats) cannot cover the estimated fee including the new output ({} sats). Assign less to the payments or add funds.",
                grouped(*remainder_sats),
                grouped(*estimated_fee_sats)
            ),
            confirm_label: "Add as change".into(),
            confirm_enabled: false,
        },
        ChangePlan::Dust {
            change_sats,
            minimal_non_dust_sats,
        } => ChangeEditorTexts {
            amount_sats: Some(*change_sats),
            fee_line: String::new(),
            note: format!(
                "The calculated change ({} sats) would be dust under the selected profile's dust policy or at the selected rate (minimum {} sats). Assign the remainder to a payment or add funds.",
                grouped(*change_sats),
                grouped(*minimal_non_dust_sats)
            ),
            confirm_label: "Add as change".into(),
            confirm_enabled: false,
        },
    }
}

fn outcome_report_hex(outcome: &anvil_core::EditOutcome) -> String {
    tx_to_hex(&outcome.transaction)
}

/// The builder's input rows from the page's field vectors: seven
/// cells per row (txid, output index, sats, scriptPubKey hex,
/// scriptSig hex, witness items, sequence), trimmed; a short row or
/// a non-number is a refusal naming the cell's mistake (D-2-6).
/// The witness stack cell's items: hex items separated by commas.
/// shortcut: the comma form cannot EXPRESS an empty item inside the
/// stack (a real wallet's stack never carries one); an empty cell
/// between commas arrives here and the assemble step refuses it with
/// its position -- never a silent 0-byte element.
fn witness_cell_items(cell: &str) -> Vec<String> {
    if cell.trim().is_empty() {
        return Vec::new();
    }
    cell.split(',')
        .map(|item| item.trim().to_string())
        .collect()
}

pub fn parse_input_rows(rows: &[Vec<String>]) -> Result<Vec<InputRow>, WasmError> {
    rows.iter()
        .map(|fields| match fields.as_slice() {
            [txid, vout, sats, script, script_sig, witness, sequence] => {
                let vout = vout.trim().parse::<u32>().map_err(|_| {
                    WasmError::msg(format!(
                        "Output index must be a whole number, not {vout:?}."
                    ))
                })?;
                let sequence = sequence.trim().parse::<u32>().map_err(|_| {
                    WasmError::msg(format!(
                        "Sequence must be a whole number, not {sequence:?}."
                    ))
                })?;
                let sats = sats.trim().parse::<u64>().map_err(|_| {
                    WasmError::msg(format!(
                        "Input amount must be a whole number of satoshis, not {sats:?}."
                    ))
                })?;
                Ok(InputRow {
                    previous_txid: txid.trim().to_string(),
                    previous_vout: vout,
                    value_sats: sats,
                    script_pubkey_hex: script.trim().to_string(),
                    script_sig_hex: script_sig.trim().to_string(),
                    witness_items: witness_cell_items(witness),
                    sequence,
                })
            }
            _ => Err(WasmError::msg(
                "every input row needs all seven fields filled in.",
            )),
        })
        .collect()
}

/// The balance strip's input rows from the page's field vectors: the
/// outpoint and sequence always, the amount only when the cell
/// carries one (a loaded transaction's rows start with the amounts
/// empty). The prevout script is NOT read: the balance math never
/// sees it.
pub fn parse_balance_inputs(rows: &[Vec<String>]) -> Result<Vec<BalanceInput>, WasmError> {
    rows.iter()
        .map(|fields| match fields.as_slice() {
            [txid, vout, sats, script, _script_sig, _witness, sequence] => {
                let vout = vout.trim().parse::<u32>().map_err(|_| {
                    WasmError::msg(format!(
                        "Output index must be a whole number, not {vout:?}."
                    ))
                })?;
                let sequence = sequence.trim().parse::<u32>().map_err(|_| {
                    WasmError::msg(format!(
                        "Sequence must be a whole number, not {sequence:?}."
                    ))
                })?;
                let value_sats = match sats.trim() {
                    "" => None,
                    text => Some(text.parse::<u64>().map_err(|_| {
                        WasmError::msg(format!(
                            "Input amount must be a whole number of satoshis, not {text:?}."
                        ))
                    })?),
                };
                Ok(BalanceInput {
                    previous_txid: txid.trim().to_string(),
                    previous_vout: vout,
                    sequence,
                    value_sats,
                    script_pubkey_hex: script.trim().to_string(),
                    // The rows speak no override: the loaded-spend
                    // facts ride the outpoint mapping outside the
                    // parse.
                    spend_weight_wu: None,
                })
            }
            _ => Err(WasmError::msg(
                "every input row needs all seven fields filled in.",
            )),
        })
        .collect()
}

/// The multisig destination's grammar: the threshold first, then the
/// participant keys, whitespace separated ("2 <key> <key>").
fn parse_multisig_destination(destination: &str) -> Result<DestinationSpec, WasmError> {
    let mut parts = destination.split_whitespace();
    let required = parts.next().unwrap_or("");
    let pubkey_hexes: Vec<String> = parts.map(|key| key.trim().to_string()).collect();
    let required = required.parse().map_err(|_| {
        WasmError::msg(format!(
            "the multisig threshold must be a whole number, not {required:?}"
        ))
    })?;
    Ok(DestinationSpec::Multisig {
        required,
        pubkey_hexes,
    })
}

/// The builder's output rows from the page's field vectors: the type
/// select's value, the destination field, the amount. Every known
/// type parses its own destination form; an unknown type is an
/// honest refusal naming the mistake, never a silent guess.
pub fn parse_output_rows(rows: &[Vec<String>]) -> Result<Vec<OutputRow>, WasmError> {
    rows.iter()
        .map(|fields| match fields.as_slice() {
            [kind, destination, sats] => {
                let sats = sats.trim().parse::<u64>().map_err(|_| {
                    WasmError::msg(format!(
                        "Output amount must be a whole number of satoshis, not {sats:?}."
                    ))
                })?;
                let destination = match kind.trim() {
                    "Address" => DestinationSpec::Address {
                        address: destination.trim().to_string(),
                    },
                    "Raw script" => DestinationSpec::RawScript {
                        script_pubkey_hex: destination.trim().to_string(),
                    },
                    "Multisig" => parse_multisig_destination(destination)?,
                    "OP_RETURN" => DestinationSpec::OpReturn {
                        data_hex: destination.trim().to_string(),
                    },
                    other => {
                        return Err(WasmError::msg(format!(
                            "the output type must be Address, Raw script, Multisig, or OP_RETURN, not {other:?}."
                        )));
                    }
                };
                Ok(OutputRow {
                    value_sats: sats,
                    destination,
                })
            }
            _ => Err(WasmError::msg(
                "every output row needs its type, destination, and amount.",
            )),
        })
        .collect()
}

/// The over-assigned reduction surface's route: what renders BENEATH
/// the rows (one row per Address output, always present over an
/// over-assigned draft). Typed so the UI's render branches once,
/// exhaustively, on the route itself (no is-empty round-trips).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum OverAssignRoute {
    /// At least one row can give the full shortfall on its own: the
    /// rows alone are the surface, no plans area.
    Single,
    /// No single payment covers the shortfall: up to three combined
    /// plans, each covering the FULL shortfall in one atomic apply,
    /// render beneath the rows.
    Plans { plans: Vec<ReductionPlan> },
    /// Even reducing every eligible payment to its dust floor would
    /// leave `uncovered_sats` of the shortfall unpaid: another input
    /// is the only way out. The sentence renders beneath the rows.
    NeedsInput { uncovered_sats: u64 },
}

/// One Address output's row of the reduction list. A value edit
/// changes no size (the output's script and the value field's width
/// are fixed), so every proposal here re-balances the SAME draft:
/// the shortfall is one number, and each row subtracts it from its
/// own output. Non-Address outputs (OP_RETURN, raw script,
/// multisig) are never rows: data and script commitments do not
/// shrink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OverAssignRow {
    /// The output's zero-based position in the transaction (the
    /// builder row the entry edits).
    pub index: u64,
    pub current_sats: u64,
    /// The amount after the adjustment: `current_sats -
    /// shortfall_sats`. Subtracting the shortfall from output K IS
    /// setting K to `inputs - all other outputs - fee` (the remainder
    /// semantic): the identity is pinned by
    /// `the_proposed_amount_is_the_inputs_minus_everything_else` in
    /// this module's tests. `0` only where the identity's value is
    /// negative (the shortfall exceeds the payment itself):
    /// `adjustable` is false there and no UI renders the proposal.
    pub proposed_sats: u64,
    /// The amount the adjustment removes: `current_sats -
    /// proposed_sats` (what pressing Adjust subtracts from this
    /// output). The UI shows it explicitly beside the before/after.
    pub subtract_sats: u64,
    /// Whether the row can give the full shortfall and land at or
    /// above its own dust floor: the one case the UI renders an
    /// Adjust button for.
    pub adjustable: bool,
    /// The most the row CAN give while staying at or above its dust
    /// floor, clamped to `max(0, current_sats - floor)`: an output
    /// already at or below its floor (the clamp fires) gives nothing,
    /// which is its own honest line, distinct from a row that merely
    /// cannot cover the full shortfall.
    pub max_give_sats: u64,
}

/// The reduction rows and the route beneath them, behind an
/// over-assigned snapshot: the shortfall the rows close at this
/// basis, the assembled transaction (the outputs' own scripts, for
/// the dust floors), and the output rows. EVERY output is a
/// row (transaction order); when at least one row can take the whole
/// shortfall and stay spendable (at or above its dust floor) the
/// route is Single; when none can, the combined planner proposes
/// multi-payment plans; when even those cannot cover, the route
/// names the uncovered remainder.
fn reduction_rows_and_route(
    shortfall_sats: u64,
    tx: &Transaction,
    outputs: &[OutputRow],
) -> (Vec<OverAssignRow>, OverAssignRoute) {
    // Rows and transaction outputs align one to one (the build adds
    // one output per row, in row order). EVERY output gets a row (the
    // user's order: any output is removable from; the dust floor is
    // each script's own standardness floor, so raw scripts, multisig
    // and OP_RETURN all carry honest capacity math).
    let rows: Vec<OverAssignRow> = outputs
        .iter()
        .zip(&tx.output)
        .enumerate()
        .map(|(at, (row, txout))| {
            reduction_row(
                widen(at),
                row.value_sats,
                shortfall_sats,
                &txout.script_pubkey,
            )
        })
        .collect();
    let route = if rows.iter().any(|row| row.adjustable) {
        OverAssignRoute::Single
    } else {
        let eligible: Vec<plans::EligibleReduction> = outputs
            .iter()
            .zip(&tx.output)
            .enumerate()
            .filter_map(|(at, (row, txout))| {
                plans::eligible_capacity(widen(at), row.value_sats, &txout.script_pubkey)
            })
            .collect();
        match plans::plan_reductions(shortfall_sats, &eligible) {
            plans::ReductionOutcome::Plans(plans) => OverAssignRoute::Plans { plans },
            plans::ReductionOutcome::Insufficient { uncovered_sats } => {
                OverAssignRoute::NeedsInput { uncovered_sats }
            }
        }
    };
    (rows, route)
}

/// The last payment's end-state decision at the estimate basis: the
/// LAST Address output row and the removal's smaller fee at the
/// chosen rate (the size without that output). The rows carry the
/// adjustment story now, so the only end states left are the honest
/// one -- even without the last payment the rest plus the smaller
/// fee exceed the inputs -- and the no-payment note. The exact basis
/// never calls this: no fee estimate exists there.
fn last_output_decision(
    tx: &Transaction,
    outputs: &[OutputRow],
    total_in_sats: u64,
    fee_rate_milli_sat_per_vbyte: u64,
) -> Result<Option<LastOutputAdjustment>, WasmError> {
    // EVERY output is a candidate (the user's order: any output is
    // removable from); the LAST row's removal decision rides its own
    // script's dust floor.
    let last = outputs.iter().zip(&tx.output).enumerate().next_back();
    match last {
        None => Ok(Some(plans::LastOutputAdjustment::NoEligibleOutput)),
        Some((at, (_row, _txout))) => {
            // The removal's size: the transaction WITHOUT the last
            // output, serialized for real. Subtracting just the
            // output's own bytes would miss the output-count
            // CompactSize shrinking across the 253 boundary (253
            // outputs serialize the count in 3 bytes, 252 in 1).
            let mut without_last = tx.clone();
            without_last.output.pop();
            let vsize_without_last = widen(without_last.vsize());
            let fee_without_last =
                rate::fee_sats_for(fee_rate_milli_sat_per_vbyte, vsize_without_last).ok_or_else(
                    || WasmError::msg("the entered amounts exceed what this tool can compute"),
                )?;
            let sum_other = checked_sum(
                outputs
                    .iter()
                    .enumerate()
                    .filter(|(candidate_at, _row)| *candidate_at != at)
                    .map(|(_at, row)| row.value_sats),
            )?;
            Ok(plans::last_output_adjustment(plans::RemovalFacts {
                sum_inputs_sats: total_in_sats,
                sum_other_outputs_sats: sum_other,
                fee_without_last_sats: fee_without_last,
            }))
        }
    }
}

/// One output's assign proposal: the mirror of `OverAssignRow` for
/// an unassigned draft. The proposal ABSORBS the whole remainder
/// (the identity: the row K set to `inputs - all other outputs -
/// target fee`), so applying it balances the draft at the user's
/// rate. A raise never lands below the dust floor, so there is no
/// give-clamp; the OP_RETURN's row carries no amount (its value
/// must stay zero) and never appears here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssignRow {
    /// The output's zero-based position in the transaction (the
    /// builder row the entry edits).
    pub index: u64,
    pub current_sats: u64,
    /// The amount after the adjustment: `current_sats +
    /// remainder_sats`.
    pub proposed_sats: u64,
    /// The amount the adjustment adds: `proposed_sats -
    /// current_sats` (what pressing Adjust adds to this output).
    /// The UI shows it explicitly beside the before/after.
    pub add_sats: u64,
}

/// The assign rows behind an unassigned snapshot: one per
/// amount-carrying output, in transaction order. The remainder's
/// identity makes every row's proposal the balanced draft, so any
/// single Adjust lands it.
fn assign_rows(remainder_sats: u64, tx: &Transaction, outputs: &[OutputRow]) -> Vec<AssignRow> {
    outputs
        .iter()
        .zip(&tx.output)
        .enumerate()
        // The OP_RETURN's value must stay zero: a data output carries
        // no amount to raise, so it never proposes.
        .filter(|(_, (row, _))| row.value_sats > 0)
        .map(|(at, (row, _))| AssignRow {
            index: widen(at),
            current_sats: row.value_sats,
            proposed_sats: row.value_sats.saturating_add(remainder_sats),
            add_sats: remainder_sats,
        })
        .collect()
}

/// One output's reduction classified: the proposed amount is the
/// current minus the shortfall; it applies only when the arithmetic
/// holds AND the result stays at or above the dust floor (a dust or
/// zero result is not a spendable payment). The dust check is the
/// engine's own standardness policy over the output's unchanged
/// script -- the exact boundary sits at the script's
/// `minimal_non_dust` value.
fn reduction_row(
    index: u64,
    current_sats: u64,
    shortfall_sats: u64,
    script_pubkey: &ScriptBuf,
) -> OverAssignRow {
    // The row's floor: the engine's standardness policy over the
    // output's UNCHANGED script (the exact boundary sits at the
    // script's `minimal_non_dust` value).
    let floor = plans::dust_floor_sats(script_pubkey);
    // The removable capacity, clamped: an output already at or below
    // its own floor gives nothing (the honest already-dust line, not
    // a mere cannot-cover).
    let max_give_sats = current_sats.saturating_sub(floor);
    // The proposed amount is the identity's value: current minus
    // shortfall. A shortfall larger than the payment leaves the
    // identity negative, which no u64 carries: the clamp to 0 fires
    // only there, `adjustable` is false, and no UI renders the
    // proposal.
    let (proposed_sats, adjustable) = match current_sats.checked_sub(shortfall_sats) {
        // The floor IS the engine's `minimal_non_dust` for this
        // script, so "at or above the floor" is the dust policy's own
        // boundary (value >= minimal_non_dust is not dust).
        Some(proposed) => (proposed, proposed >= floor),
        None => (0, false),
    };
    OverAssignRow {
        index,
        current_sats,
        proposed_sats,
        subtract_sats: current_sats.saturating_sub(proposed_sats),
        adjustable,
        max_give_sats,
    }
}

/// The build as an inspection report (Card 4's result panel). The fee
/// figure carries both units; the size labels branch on the built
/// transaction's material state -- an unsigned build's size still
/// grows once signatures land, a material-carrying build's size is
/// the transaction's own (D-2-5's honesty).
pub fn build_report(view: &BuildView) -> InspectionReport {
    let rate_text = crate::support::fee_rate_hundredths_text(view.fee_sats, view.vsize)
        .unwrap_or_else(|| "unavailable".into());
    // The material sentence and the size labels: an unsigned build
    // keeps the estimate honesty (signing grows it); a build whose
    // inputs carry signature material states it -- its size is the
    // built bytes' own, and signatures riding a changed output set
    // no longer commit (the signer re-checks).
    let (material_sentence, size_label, rate_qualifier, size_evidence) = match &view.material {
        BuiltMaterial::Unsigned => (
            "The transaction is built and unsigned; the fee is exact because every input carried its value.".to_string(),
            "Estimated size (vbytes)",
            format!("{rate_text} sats/vByte, estimated size"),
            crate::support::UNSIGNED_SIZE_ESTIMATE.to_string(),
        ),
        // The Fee row's qualifier rides each state's honesty; the
        // unsigned form is pinned by the build e2e legs.
        BuiltMaterial::Signed => (
            "The transaction is built and every input carries signature material; if the outputs changed from what those signatures committed to, they no longer commit -- re-check in the signer before broadcasting.".to_string(),
            "Size (vbytes)",
            format!("{rate_text} sats/vByte"),
            "the built transaction's own size, signature material included".to_string(),
        ),
        BuiltMaterial::PartiallySigned { signed_inputs } => (
            format!(
                "The transaction is built and {} of {} inputs carry signature material; the unsigned inputs' signatures will grow the size, and if the outputs changed from what the carried signatures committed to, they no longer commit -- re-check in the signer.",
                crate::support::grouped(*signed_inputs),
                crate::support::grouped(view.input_count)
            ),
            "Size (vbytes)",
            format!("{rate_text} sats/vByte"),
            format!(
                "the built transaction's own size; {} of {} inputs carry signature material, and signing the rest grows it",
                crate::support::grouped(*signed_inputs),
                crate::support::grouped(view.input_count)
            ),
        ),
        BuiltMaterial::UnreadableMaterial { unreadable_inputs } => (
            format!(
                "The transaction is built and {} of {} inputs carry material the validity layer cannot read; the report makes no claim about them (check in the signer).",
                crate::support::grouped(*unreadable_inputs),
                crate::support::grouped(view.input_count)
            ),
            "Size (vbytes)",
            format!("{rate_text} sats/vByte"),
            "the built transaction's own size; some material could not be read".to_string(),
        ),
    };
    // The version-1 lock-time warning rides the verdict's conclusion
    // (D-2-5: the honest verdict names the trap beside the facts).
    let mut conclusion = material_sentence;
    if let Some(warning) = lock_time_version_warning(view.version, view.locktime) {
        conclusion.push(' ');
        conclusion.push_str(&warning);
    }
    InspectionReport {
        heading: "Built transaction".into(),
        badge: Badge::new(BadgeKind::Decoded, "Built"),
        rows: vec![
            // The hex itself lives in the report panel's copy textarea
            // below (the user's order: no duplicate hex row here).
            Row::text("TXID", view.txid.clone()),
            Row::number("Inputs", view.input_count),
            Row::number("Outputs", view.output_count),
            Row::sats("Total input", view.total_in_sats),
            Row::sats("Total output", view.total_out_sats),
            Row::text(
                "Fee",
                format!("{} sats ({})", crate::support::grouped(view.fee_sats), rate_qualifier),
            ),
            Row::number(size_label, view.vsize),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason: "The build applied pure edit operations to an empty base transaction, the same rules everywhere in Anvil.".into(),
            evidence: vec![format!(
                "fee {} sats at {} ({})",
                crate::support::grouped(view.fee_sats),
                rate_qualifier,
                size_evidence
            )],
            next_action: "Verify the transaction, then sign every input before broadcasting.".into(),
        },
    }
}

/// One loaded input row: the facts the load brings. A raw
/// transaction's serialization carries neither the previous outputs'
/// amounts nor their scriptPubKeys, so those two fields fill only
/// when the import knows them (a PSBT's UTXO maps) -- the UI leaves
/// them empty with their hints intact and the fee math names what is
/// missing (D-2-5). The scriptSig and witness fields carry the
/// loaded transaction's signature material (from the serialization,
/// or a PSBT's finalized maps) and the rebuild reproduces it;
/// empty cells build unsigned.
///
/// The ordering is the loaded-match's multiset key order, not a
/// semantic one: a row's content sorts so either side of the match
/// compares order-free.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct LoadInputRow {
    pub previous_txid: String,
    pub previous_vout: u32,
    pub sequence: u32,
    /// The loaded input's scriptSig, hex (its signature push when the
    /// transaction was signed through it).
    pub script_sig_hex: String,
    /// The loaded input's witness stack, one hex string per item.
    pub witness_items: Vec<String>,
    /// The spent output's exact value when the import knows it (a
    /// PSBT's UTXO maps carry it; a raw transaction never does).
    pub amount_sats: Option<u64>,
    /// The spent output's scriptPubKey, hex, when the import knows
    /// it (same boundary as the amount).
    pub script_pubkey_hex: String,
}

/// One loaded output row, already in the builder row's own forms: the
/// "Output type" select value and the "Destination" field value.
///
/// The ordering is the loaded-match's multiset key order, not a
/// semantic one: a row's content sorts so either side of the match
/// compares order-free.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct LoadOutputRow {
    pub value_sats: u64,
    /// One of the builder's select values: "Address", "Raw script",
    /// "Multisig" or "OP_RETURN".
    pub kind: String,
    /// The destination exactly as the builder's field expects it.
    pub destination: String,
}

/// A serialized transaction mapped into the builder's fields: the
/// load view behind the Create/Edit Transaction page's "Load from
/// transaction" control. From load on, those fields are the source of
/// truth (editable, rebuildable).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TxLoadView {
    pub txid: String,
    pub version: i32,
    pub locktime: u32,
    pub inputs: Vec<LoadInputRow>,
    pub outputs: Vec<LoadOutputRow>,
    /// The load evidence the page stores as its load state: the
    /// transaction's own serialized hex. The PSBT import's shape
    /// normalizes here -- every downstream fee-basis consumer (the
    /// exact basis's decode, the loaded spend weights, the prevout
    /// fill's pairing, persistence) decodes RAW transaction hex, so a
    /// PSBT import must land as one, or the filled UTXO cells compute
    /// an exact fee the basis refuses to claim.
    pub unsigned_tx_hex: String,
    /// The load's source PSBT, normalized to canonical base64 (empty
    /// for a raw-transaction load). The built transaction's PSBT
    /// export re-attaches this PSBT's per-input maps -- witness and
    /// redeem scripts, UTXOs, derivations, signatures -- so a
    /// Sparrow-style round trip returns THE PSBT edited, not a
    /// creator-form skeleton that drops every script the signer's
    /// tool supplied.
    pub source_psbt_base64: String,
}

/// The typed door behind "Load from transaction": decode through the
/// SAME engine seam the Verify page drives (`tx::tx_decode_typed`,
/// D-1-4), then map the decoded facts into builder rows. A typed
/// destination form ("Address", "Multisig", "OP_RETURN") is chosen
/// only where it rebuilds the output's exact scriptPubKey bytes; every
/// other output lands as a raw script, which is always exact.
pub fn tx_load_view_typed(tx_hex: &str, profile: ChainProfile) -> Result<TxLoadView, WasmError> {
    let report = crate::tx::tx_decode_typed(tx_hex)?;
    Ok(TxLoadView {
        txid: report.txid.to_string(),
        // The raw shape IS the load evidence the page stores.
        unsigned_tx_hex: tx_hex.trim().to_string(),
        // A raw load has no PSBT source for the export to carry.
        source_psbt_base64: String::new(),
        version: report.version.0,
        locktime: report.locktime.to_consensus_u32(),
        inputs: report
            .inputs
            .iter()
            .map(|input| LoadInputRow {
                previous_txid: input.previous_txid.to_string(),
                previous_vout: input.previous_vout,
                sequence: input.sequence,
                script_sig_hex: input.script_sig_hex.clone(),
                witness_items: input.witness_items.clone(),
                // A raw serialization carries neither UTXO fact.
                amount_sats: None,
                script_pubkey_hex: String::new(),
            })
            .collect(),
        outputs: report
            .outputs
            .iter()
            .map(|output| {
                let script = ScriptBuf::from_hex(&output.script_pubkey_hex)
                    .expect("the decode report's own scriptPubKey hex re-parses");
                let (kind, destination) =
                    load_destination(script.as_script(), output.script_class, profile);
                LoadOutputRow {
                    value_sats: output.value.to_sat(),
                    kind: kind.to_string(),
                    destination,
                }
            })
            .collect(),
    })
}

/// The load import's PSBT shape: base64 (Sparrow's default copy) or
/// wire hex. The PSBT's per-input maps supply what a serialization
/// cannot: the FINALIZED signature material (final_script_sig /
/// final_script_witness -- a signed export's signatures) applies to
/// the transaction and the load evidence normalizes to that
/// serialization, so the rows carry the material exactly as a
/// signed raw-hex load brings it; the UTXO maps also fill each
/// input's exact amount and prevout script, with the consistency
/// refusal when a map describes a different outpoint. Partial
/// material applies per input (the evidence is the transaction as
/// it stands). The derivation maps and any partial (unfinalized)
/// signatures stay in the PSBT; nothing signs here.
pub fn tx_load_view_from_psbt_typed(
    psbt_text: &str,
    profile: ChainProfile,
) -> Result<TxLoadView, WasmError> {
    let text = psbt_text.trim();
    let psbt = if text.starts_with("70736274ff") || text.starts_with("70736274FF") {
        anvil_psbt::parse_hex(text)
    } else {
        anvil_psbt::parse_base64(text)
    }
    .map_err(WasmError::rejected)?;
    // The signature material the PSBT FINALIZED into its per-input
    // maps (Sparrow's signed export) rides the view the same way a
    // signed raw-hex load brings it: the evidence normalizes to the
    // transaction WITH that material applied, so the rows carry the
    // witness stacks and the exact basis's decode, the spend
    // weights, the pairing, and persistence all read the transaction
    // as it stands, material included. Cropping the material here
    // rebuilt the transaction with empty witnesses. Partial material
    // applies per input: the evidence describes the transaction as
    // it stands, the same semantics a raw half-signed load has.
    let mut signed = psbt.unsigned_tx.clone();
    for (txin, input) in signed.input.iter_mut().zip(&psbt.inputs) {
        if let Some(script_sig) = &input.final_script_sig {
            txin.script_sig = script_sig.clone();
        }
        if let Some(witness) = &input.final_script_witness {
            txin.witness = witness.clone();
        }
    }
    let evidence_hex = crate::support::tx_to_hex(&signed);
    let mut view = tx_load_view_typed(&evidence_hex, profile)?;
    view.unsigned_tx_hex = evidence_hex;
    // The export's source: THIS parsed PSBT, canonicalized once here,
    // so the built transaction's PSBT export carries the original's
    // per-input maps instead of rebuilding a creator-form skeleton.
    view.source_psbt_base64 = anvil_psbt::to_base64(&psbt);
    for (index, input) in psbt.inputs.iter().enumerate() {
        let Some(row) = view.inputs.get_mut(index) else {
            break;
        };
        let mut utxo = input.witness_utxo.as_ref();
        if let Some(spent) = &input.non_witness_utxo {
            // The legacy map must describe THE outpoint the row
            // spends (the workbench's own refusal, mirrored): a
            // crafted or buggy PSBT must not fill the amount cells
            // with data for a different transaction -- the strip
            // would render that fee under the exact-truth "Fee:"
            // label. When both maps ride one input they must agree.
            let point = psbt
                .unsigned_tx
                .input
                .get(index)
                .map(|txin| txin.previous_output)
                .ok_or_else(|| {
                    WasmError::msg("The PSBT's input maps outrun its unsigned transaction.")
                })?;
            let spent_output = spent
                .output
                .get(
                    usize::try_from(point.vout)
                        .map_err(|_| WasmError::msg("the input's output index overflows"))?,
                )
                .ok_or_else(|| WasmError::msg("Previous output index out of range."))?;
            if spent.compute_txid() != point.txid || utxo.is_some_and(|other| other != spent_output)
            {
                return Err(WasmError::msg(
                    "Embedded previous outputs disagree with the transaction.",
                ));
            }
            utxo = Some(spent_output);
        }
        let Some(utxo) = utxo else { continue };
        row.amount_sats = Some(utxo.value.to_sat());
        row.script_pubkey_hex = utxo.script_pubkey.as_bytes().as_hex().to_string();
    }
    Ok(view)
}

/// Whether the draft's rows still hold exactly the loaded
/// transaction's content, POSITION-INSENSITIVE for the rows the
/// reorder arrows move. The inputs pair by identity: every draft
/// row's outpoint and sequence must pair with a loaded input's, so
/// the sides compare as sorted multisets of row content. The outputs
/// compare as a multiset of (value, kind, destination) rows: two
/// identical outputs are interchangeable, a reorder swaps positions
/// and never contents, and an edit of any loaded value breaks the
/// pairing. Version and locktime stay the caller's check (single
/// fields, no row order to lose).
pub fn draft_rows_match_loaded(
    draft_inputs: &[LoadInputRow],
    draft_outputs: &[LoadOutputRow],
    loaded: &TxLoadView,
) -> bool {
    let draft_keys: Vec<(&String, u32, u32, &String, &Vec<String>)> =
        draft_inputs.iter().map(input_pairing_key).collect();
    let loaded_keys: Vec<(&String, u32, u32, &String, &Vec<String>)> =
        loaded.inputs.iter().map(input_pairing_key).collect();
    draft_inputs.len() == loaded.inputs.len()
        && draft_outputs.len() == loaded.outputs.len()
        && multiset_equal(&draft_keys, &loaded_keys)
        && multiset_equal(draft_outputs, &loaded.outputs)
}

/// The input pairing's key: the fields a load actually set and an
/// edit can move. The UTXO columns (the amount, the prevout script)
/// are OUT on purpose: a raw-transaction load leaves them empty for
/// the user to fill, and a PSBT load's filled cells describe the
/// same spend the empty cells do.
fn input_pairing_key(row: &LoadInputRow) -> (&String, u32, u32, &String, &Vec<String>) {
    (
        &row.previous_txid,
        row.previous_vout,
        row.sequence,
        &row.script_sig_hex,
        &row.witness_items,
    )
}

/// Multiset equality by sort: the same rows on both sides in any
/// order. The row counts are a transaction's own (small), so two
/// sorts beat any counting scheme.
fn multiset_equal<T: Ord + Clone>(left: &[T], right: &[T]) -> bool {
    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort();
    right.sort();
    left == right
}

/// Whether the builder's fields still hold exactly the loaded
/// transaction: the loaded hex decodes under the profile, the
/// version and lock time field texts match the decode, and the rows'
/// field vectors parse to the loaded content (the content-keyed
/// match, order free). This is the exact fee basis's evidence: the
/// signed transaction's own in-minus-out truth only describes the
/// transaction it was loaded from, so any edit of any loaded value
/// (or any row that no longer parses) drops the match. `false` on an
/// absent load.
pub fn draft_is_loaded_unedited(
    load_hex: &str,
    profile: ChainProfile,
    version_text: &str,
    locktime_text: &str,
    input_rows: &[Vec<String>],
    output_rows: &[Vec<String>],
) -> bool {
    if load_hex.trim().is_empty() {
        return false;
    }
    let Ok(view) = tx_load_view_typed(load_hex, profile) else {
        return false;
    };
    if version_text != view.version.to_string() || locktime_text != view.locktime.to_string() {
        return false;
    }
    let draft_inputs: Option<Vec<LoadInputRow>> = input_rows
        .iter()
        .map(|fields| match fields.as_slice() {
            [txid, vout, _sats, _script, script_sig, witness, sequence] => Some(LoadInputRow {
                previous_txid: txid.trim().to_string(),
                previous_vout: vout.trim().parse().ok()?,
                sequence: sequence.trim().parse().ok()?,
                script_sig_hex: script_sig.trim().to_string(),
                witness_items: witness_cell_items(witness),
                // The pairing reads none of these.
                amount_sats: None,
                script_pubkey_hex: String::new(),
            }),
            _ => None,
        })
        .collect();
    let draft_outputs: Option<Vec<LoadOutputRow>> = output_rows
        .iter()
        .map(|fields| match fields.as_slice() {
            [kind, destination, sats] => Some(LoadOutputRow {
                value_sats: sats.trim().parse().ok()?,
                kind: kind.trim().to_string(),
                destination: destination.trim().to_string(),
            }),
            _ => None,
        })
        .collect();
    let (Some(draft_inputs), Some(draft_outputs)) = (draft_inputs, draft_outputs) else {
        return false;
    };
    draft_rows_match_loaded(&draft_inputs, &draft_outputs, &view)
}

/// Whether one input row still misses the prevout fill's targets:
/// the amount or the script cell empty (the two columns a fill
/// writes; the txid and vout are the outpoint the fill matches by).
/// A row without the seven builder cells has no target cells to
/// miss and reads complete -- the shape verdict the render always
/// gave a short row.
pub fn row_misses_fill_details(fields: &[String]) -> bool {
    match fields {
        [_txid, _vout, sats, script, _script_sig, _witness, _sequence] => {
            sats.trim().is_empty() || script.trim().is_empty()
        }
        _ => false,
    }
}

/// The fill bar's resting state over the input rows' field vectors:
/// completeness from the fill's own targets (`row_misses_fill_details`),
/// the state's message, and the polite count's text. One composer so
/// the bar and the fill agree on "complete" and the tests pin the
/// exact words; the UI only stamps the fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillBarState {
    Complete,
    Missing,
}

/// The fill bar's stamped fields for one rows snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillBarView {
    pub state: FillBarState,
    pub message: &'static str,
    pub count: String,
}

/// The bar's state, message, and count over the rows: complete only
/// when at least one row exists and none misses its details; the
/// count is empty with no rows (the message alone stands) and uses
/// the singular over one row.
pub fn fill_bar_view(rows: &[Vec<String>]) -> FillBarView {
    let total = rows.len();
    let missing = rows
        .iter()
        .filter(|fields| row_misses_fill_details(fields))
        .count();
    let (state, message) = if total > 0 && missing == 0 {
        (
            FillBarState::Complete,
            "All previous output details complete",
        )
    } else {
        (FillBarState::Missing, "Previous output details missing")
    };
    let complete = total - missing;
    let noun = if total == 1 { "input" } else { "inputs" };
    let count = if total == 0 {
        String::new()
    } else {
        format!("{complete} of {total} {noun} complete")
    };
    FillBarView {
        state,
        message,
        count,
    }
}

/// The builder's typed form for one decoded output: the typed kinds
/// only where a rebuild reproduces the script byte for byte, the raw
/// script otherwise. The address forms decode and re-encode exactly;
/// a bare P2PK, bare data, and nonstandard scripts have no address
/// form and stay raw.
fn load_destination(
    script: &bitcoin::Script,
    class: anvil_core::ScriptClass,
    profile: ChainProfile,
) -> (&'static str, String) {
    match class {
        anvil_core::ScriptClass::P2pkh
        | anvil_core::ScriptClass::P2sh
        | anvil_core::ScriptClass::P2wpkh
        | anvil_core::ScriptClass::P2wsh
        | anvil_core::ScriptClass::P2tr => {
            let address = crate::address::script_address(script, profile)
                .expect("a classified address form derives its address");
            ("Address", address.to_string())
        }
        anvil_core::ScriptClass::OpReturn => typed_op_return(script),
        anvil_core::ScriptClass::Multisig { m: _, n: _ } => typed_multisig(script),
        anvil_core::ScriptClass::P2pk
        | anvil_core::ScriptClass::BareData
        | anvil_core::ScriptClass::NonStandard => {
            ("Raw script", script.as_bytes().as_hex().to_string())
        }
    }
}

/// The OP_RETURN form when the script is exactly the builder's
/// OP_RETURN <data push> construction; the raw script otherwise.
fn typed_op_return(script: &bitcoin::Script) -> (&'static str, String) {
    let fallback = ("Raw script", script.as_bytes().as_hex().to_string());
    let Ok(items) = script.instructions().collect::<Result<Vec<_>, _>>() else {
        return fallback;
    };
    let [
        bitcoin::script::Instruction::Op(op),
        bitcoin::script::Instruction::PushBytes(data),
    ] = items.as_slice()
    else {
        return fallback;
    };
    if op.to_u8() != bitcoin::opcodes::all::OP_RETURN.to_u8() {
        return fallback;
    }
    let data = data.as_bytes();
    let Ok((rebuilt, _)) = anvil_core::op_return_output(data, Amount::ZERO) else {
        return fallback;
    };
    if rebuilt.script_pubkey.as_bytes() == script.as_bytes() {
        ("OP_RETURN", data.as_hex().to_string())
    } else {
        fallback
    }
}

/// The bare multisig form ("m k1 k2") when the script is exactly the
/// builder's OP_<m> <keys> OP_<n> OP_CHECKMULTISIG construction; the
/// raw script otherwise.
fn typed_multisig(script: &bitcoin::Script) -> (&'static str, String) {
    let fallback = ("Raw script", script.as_bytes().as_hex().to_string());
    let Ok(items) = script.instructions().collect::<Result<Vec<_>, _>>() else {
        return fallback;
    };
    // Shape: OP_<m>, the key pushes, OP_<n>, OP_CHECKMULTISIG.
    if items.len() < 4 {
        return fallback;
    }
    let Some(m) = items.first().and_then(op_small_int) else {
        return fallback;
    };
    let Some(n) = items.get(items.len() - 2).and_then(op_small_int) else {
        return fallback;
    };
    let checks_multisig = match items.last() {
        Some(bitcoin::script::Instruction::Op(op)) => {
            op.to_u8() == bitcoin::opcodes::all::OP_CHECKMULTISIG.to_u8()
        }
        Some(_) | None => false,
    };
    if !checks_multisig {
        return fallback;
    }
    let keys: Option<Vec<String>> = items[1..items.len() - 2]
        .iter()
        .map(|item| match item {
            bitcoin::script::Instruction::PushBytes(data) => {
                Some(data.as_bytes().as_hex().to_string())
            }
            _ => None,
        })
        .collect();
    let Some(keys) = keys else { return fallback };
    if keys.is_empty() || n != crate::support::widen(keys.len()) {
        return fallback;
    }
    // The rebuild through the builder's own constructor IS the
    // round-trip proof: only a byte-exact reproduction earns the
    // typed form, so rebuilding from the loaded fields reproduces
    // the loaded transaction's output exactly.
    let Ok(built) = multisig_script(m, &keys) else {
        return fallback;
    };
    if built.script.as_bytes() == script.as_bytes() {
        ("Multisig", format!("{m} {}", keys.join(" ")))
    } else {
        fallback
    }
}

/// The opcode's small-integer form: OP_0 and OP_1..=OP_16, the only
/// opcodes a builder-assembled multisig uses for m and n.
fn op_small_int(item: &bitcoin::script::Instruction) -> Option<u64> {
    let bitcoin::script::Instruction::Op(op) = item else {
        return None;
    };
    match op.to_u8() {
        0x00 => Some(0),
        0x51..=0x60 => Some(u64::from(op.to_u8() - 0x50)),
        _ => None,
    }
}

// --- prevout fill: the load feature's offline half -------------------------

/// One filled prevout: the input's position in the loaded transaction
/// plus the parent output's exact facts, and the outpoint strings the
/// builder's input rows show (the load path writes exactly this
/// Display form, so the UI can key each write to ITS row by matching
/// the row's txid and vout fields instead of trusting positions --
/// rows are editable, position is not the address).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrevoutFillRow {
    /// The filled input's zero-based position in the loaded transaction.
    pub index: u32,
    /// The input's previous transaction id, the exact string form the
    /// builder's input rows display (the txid's Display form).
    pub txid: String,
    /// The input's previous output index, as the decimal string the
    /// rows' number fields display.
    pub vout: String,
    /// The previous output's value, integer satoshis (D-1-5).
    pub value_sats: u64,
    /// The previous output's scriptPubKey, hex.
    pub script_hex: String,
    /// The spent script's classified type (the decode vocabulary), so
    /// the fill report names what the input's coins are locked by.
    pub script_class: anvil_core::ScriptClass,
}

/// The prevout fill's outcome view: which inputs a fill applies to,
/// and which stay empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrevoutFillReport {
    /// One entry per matched input, in input order.
    pub filled: Vec<PrevoutFillRow>,
    /// The input indexes no provided parent transaction contains.
    pub missing: Vec<u32>,
}

/// The prevout fill's refusals. No thiserror derive: the client
/// workspace's dependency set does not carry thiserror, so the
/// Display impl is written out in exactly the shape the derive makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrevoutFillRefusal {
    /// Two inputs claim the same parent output: each previous output
    /// fills exactly one input, and a claim of two is a double spend.
    DuplicatePrevout {
        /// The first input claiming the output.
        first: u32,
        /// The second input claiming it.
        second: u32,
        /// The shared previous transaction id.
        txid: String,
        /// The shared output index.
        vout: u32,
    },
}

impl std::fmt::Display for PrevoutFillRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrevoutFillRefusal::DuplicatePrevout {
                first,
                second,
                txid,
                vout,
            } => write!(
                f,
                // The builder's row cards show the raw zero-based
                // index (the shared row pattern's "Input N" stamp), so
                // the refusal names the rows the user sees.
                "Inputs {first} and {second} both spend {txid}:{vout}: one previous output fills only one input. Remove the duplicated input, then fill again."
            ),
        }
    }
}

impl std::error::Error for PrevoutFillRefusal {}

impl From<PrevoutFillRefusal> for WasmError {
    fn from(refusal: PrevoutFillRefusal) -> Self {
        // Exhaustive over the refusal enum: a new variant must decide
        // its own sentence here (D-2-6).
        match refusal {
            PrevoutFillRefusal::DuplicatePrevout {
                first: _,
                second: _,
                txid: _,
                vout: _,
            } => WasmError::msg(refusal.to_string()),
        }
    }
}

/// The typed door behind "Fill from pasted transactions": the loaded
/// transaction's inputs are matched, by (txid, vout), against every
/// provided parent transaction's outputs, through the SAME engine
/// parse path the tx capabilities drive (D-1-4). A serialized
/// transaction carries neither its inputs' amounts nor their
/// previous-output scripts; the parents carry exactly those facts.
///
/// Each input matches the first parent that contains its outpoint, in
/// the order the parents were provided. A parent output fills at most
/// one input: two inputs claiming the same outpoint are refused, so a
/// fill can never flatter a double spend.
pub fn tx_prevout_fill_typed(
    tx_hex: &str,
    parent_tx_hexes: &[String],
) -> Result<PrevoutFillReport, WasmError> {
    let tx = crate::support::parse_tx_hex(tx_hex)?;
    let mut parents: Vec<(String, Transaction)> = Vec::new();
    for (position, hex) in parent_tx_hexes.iter().enumerate() {
        let parent = crate::support::parse_tx_hex(hex).map_err(|error| {
            WasmError::msg(format!(
                "Parent transaction {} did not parse: {error}",
                position + 1
            ))
        })?;
        parents.push((parent.compute_txid().to_string(), parent));
    }
    let mut filled = Vec::new();
    let mut missing = Vec::new();
    // The outpoints already claimed, to the input that claimed them
    // first: a second claim is the refusal's exact case.
    let mut claimed: std::collections::HashMap<(String, u32), u32> =
        std::collections::HashMap::new();
    for (position, input) in tx.input.iter().enumerate() {
        let index = u32::try_from(position)
            .map_err(|_| WasmError::msg(format!("input {position} exceeds 32 bits")))?;
        let txid = input.previous_output.txid.to_string();
        let vout = input.previous_output.vout;
        let mut matched: Option<&bitcoin::TxOut> = None;
        for (parent_txid, parent) in &parents {
            if *parent_txid != txid {
                continue;
            }
            let output = crate::support::narrow(u64::from(vout))
                .ok()
                .and_then(|vout_index| parent.output.get(vout_index));
            if output.is_some() {
                matched = output;
                break;
            }
        }
        if let Some(output) = matched {
            let key = (txid.clone(), vout);
            if let Some(first) = claimed.get(&key) {
                return Err(PrevoutFillRefusal::DuplicatePrevout {
                    first: *first,
                    second: index,
                    txid,
                    vout,
                }
                .into());
            }
            claimed.insert(key, index);
            filled.push(PrevoutFillRow {
                index,
                txid: txid.clone(),
                vout: vout.to_string(),
                value_sats: output.value.to_sat(),
                script_hex: output.script_pubkey.as_bytes().as_hex().to_string(),
                script_class: anvil_core::classify(output.script_pubkey.as_script()),
            });
        } else {
            missing.push(index);
        }
    }
    Ok(PrevoutFillReport { filled, missing })
}

/// One failed fetch, reduced to the report-facing facts: the txid
/// that names the request and the classified cause's one user-facing
/// line. The explorer fetch maps its own failure types into this
/// shape, so the report machinery below stays one seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedFailure {
    pub txid: String,
    pub line: String,
}

/// The all-failed refusal's evidence lines, identical failure
/// sentences deduplicated (the round-23 finding): ONE line per
/// distinct failure sentence, in first-seen order. The same sentence
/// across several inputs collapses into one line naming the affected
/// count ("2 inputs: <sentence>."), so one endpoint's identical
/// verdicts read once instead of once per input; a sentence only one
/// input carries keeps the per-input form ("Input N: <sentence>.",
/// zero-based, the row cards' visible index). A failure whose txid no
/// input row names keeps its own txid line (unreachable through the
/// wired paths: the fetch list derives from the rows); those append
/// after the grouped lines.
pub fn collapsed_fetch_failure_lines(
    input_txids: &[String],
    failures: &[NamedFailure],
) -> Vec<String> {
    // First-seen order of each distinct sentence, with the zero-based
    // input indexes carrying it (the first row showing the txid).
    let mut groups: Vec<(&str, Vec<usize>)> = Vec::new();
    let mut unplaced: Vec<String> = Vec::new();
    for failure in failures {
        let input = input_txids.iter().position(|txid| *txid == failure.txid);
        match input {
            Some(number) => match groups.iter_mut().find(|(known, _)| *known == failure.line) {
                Some((_, numbers)) => numbers.push(number),
                None => groups.push((&failure.line, vec![number])),
            },
            None => unplaced.push(format!("Txid {}: {}.", failure.txid, failure.line)),
        }
    }
    let mut lines: Vec<String> = groups
        .into_iter()
        .map(|(sentence, numbers)| match numbers.as_slice() {
            [only] => format!("Input #{only}: {sentence}."),
            _ => format!("{} inputs: {sentence}.", numbers.len()),
        })
        .collect();
    lines.extend(unplaced);
    lines
}

/// The prevout fill as ONE compact inspection report (D-2-4/D-2-5):
/// heading, badge, a single labeled reference row, expandable
/// evidence, and the four verdict layers. No duplicated counts: the
/// conclusion carries this round's outcome (updated / already
/// matched / completeness) and the evidence names every input once,
/// so the report stays ~2 rows of visual height per input. Inputs
/// are named zero-based, matching the row cards' visible index.
///
/// `parents_provided` is the number of parents the fill ran against;
/// `applied` lists the input indexes the UI actually wrote because a
/// value or script DIFFERED; `already` lists the matched inputs whose
/// row carried the exact value and script (a re-paste: nothing
/// differed, nothing written -- never counted as an update);
/// `complete` is the rows' state at report time, one entry per input
/// in input order, true when the row carries BOTH its value and its
/// script -- a parent filled in an earlier round is complete, never
/// "still missing"; `input_txids` is each input row's transaction id
/// in row order, so a fetch failure names its input; `fetch_failures`
/// are the round's classified fetch failures in their report-facing
/// form (see `NamedFailure`), which MERGE into the failed input's one
/// evidence line (D-2-6: the cause named, no request URL, never a
/// second technical line about the same input).
/// The verdict claims a write only for an applied input: a matched
/// input that landed nowhere is "not filled", never "set".
pub fn prevout_fill_report(
    fill: &PrevoutFillReport,
    parents_provided: usize,
    applied: &[u32],
    already: &[u32],
    complete: &[bool],
    input_txids: &[String],
    fetch_failures: &[NamedFailure],
) -> InspectionReport {
    let total = complete.len();
    let complete_count = complete.iter().filter(|done| **done).count();
    let failed_fetches = fetch_failures.len();
    // The filled entries the UI could neither write nor match as
    // identical: matched by a parent, but no input row shows their
    // outpoint anymore.
    let unplaced: Vec<&PrevoutFillRow> = fill
        .filled
        .iter()
        .filter(|row| !applied.contains(&row.index) && !already.contains(&row.index))
        .collect();
    let (badge, conclusion, next_action) = if total == 0 {
        (
            Badge::new(BadgeKind::Unknown, "Nothing to fill"),
            "The loaded transaction has no inputs to fill.".into(),
            "Load a transaction with inputs, then fill again.".into(),
        )
    } else if applied.is_empty() && already.is_empty() && unplaced.is_empty() {
        match fetch_failures.is_empty() {
            true => (
                Badge::new(BadgeKind::Unknown, "Nothing matched"),
                "Nothing matched: no provided transaction contains a previous output these inputs spend.".into(),
                "Check the pasted transactions are the ones that paid these inputs, then fill again.".into(),
            ),
            false => (
                Badge::new(BadgeKind::Unknown, "Nothing matched"),
                format!(
                    "Nothing matched: no fetched transaction contains a previous output these inputs spend, and {failed_fetches} fetch(es) failed."
                ),
                "Check the endpoint and the pasted parents, then fill again.".into(),
            ),
        }
    } else if applied.is_empty() && already.is_empty() {
        (
            Badge::new(BadgeKind::Unknown, "Nothing was filled"),
            "Nothing was filled: the input rows no longer show the outpoints the parents matched."
                .into(),
            "Reload the transaction so the rows match it, then fill again.".into(),
        )
    } else {
        // This round's outcome and the rows' overall completeness are
        // different facts: an input completed in an earlier round
        // makes the second number larger without raising the first,
        // and a re-paste that matched identically is not an update.
        let badge = if complete_count == total {
            Badge::new(BadgeKind::Verified, "Complete")
        } else {
            Badge::new(BadgeKind::Unknown, "Partial")
        };
        let next_action = if complete_count == total {
            "Review the filled amounts before signing.".into()
        } else if fetch_failures.is_empty() {
            "Paste the missing parents, or fetch them from the explorer, then fill again."
                .to_string()
        } else {
            "Paste the parents the fetch missed, or check the endpoint, then fill again."
                .to_string()
        };
        // The subject sentence, composed from the categories present:
        // updates, identical re-matches, then the completeness count.
        let mut subject = String::new();
        if !applied.is_empty() {
            let noun = if applied.len() == 1 {
                "input"
            } else {
                "inputs"
            };
            subject.push_str(&format!("{} {noun} updated", applied.len()));
        }
        if !applied.is_empty() && !already.is_empty() {
            subject.push_str(" and ");
        }
        if !already.is_empty() {
            let noun = if already.len() == 1 {
                "input"
            } else {
                "inputs"
            };
            subject.push_str(&format!("{} {noun} already matched", already.len()));
        }
        subject.push_str(" this time. ");
        let complete_noun = if total == 1 { "input" } else { "inputs" };
        (
            badge,
            format!("{subject}{complete_count} of {total} {complete_noun} complete."),
            next_action,
        )
    };
    // The one labeled reference row: the parents the round ran
    // against (the only count the conclusion and the evidence do not
    // already state).
    let rows = vec![Row::number(
        "Parents provided",
        crate::support::widen(parents_provided),
    )];
    // One evidence line per input, in input order: this round's
    // writes, the re-pastes that matched identically, the matches no
    // row shows, then the parents still absent. Zero-based: the row
    // cards show their visible index ("Input N").
    let mut evidence: Vec<String> = fill
        .filled
        .iter()
        .map(|row| {
            if applied.contains(&row.index) {
                format!(
                    "Input #{}: Updated amount and previous output script ({}).",
                    row.index, row.script_class
                )
            } else if already.contains(&row.index) {
                format!(
                    "Input #{}: Already carried this amount and previous output script ({}).",
                    row.index, row.script_class
                )
            } else {
                format!(
                    "Input #{}: No input row shows its outpoint {}:{}.",
                    row.index, row.txid, row.vout
                )
            }
        })
        .collect();
    for index in &fill.missing {
        // The rows' own state decides the wording: a row that already
        // carries its value and script (an earlier round's fill) is
        // NOT "still missing" when this round's parents skip it. A
        // fetch failure for the row's txid MERGES into the line: one
        // evidence line per input, the cause's plain sentence, never
        // a second technical line repeating the request URL. A
        // position beyond the rows' list (a drifted draft) reads as
        // still missing: no complete row sits there.
        let position = usize::try_from(*index).ok();
        let row_complete = position.and_then(|at| complete.get(at)).copied();
        let fetch_failure = position
            .and_then(|at| input_txids.get(at))
            .map(|txid| txid.trim())
            .and_then(|txid| fetch_failures.iter().find(|failure| failure.txid == txid));
        match (row_complete, fetch_failure) {
            (Some(true), _) => evidence.push(format!(
                "Input #{}: Its row already carries its amount and previous output script.",
                index
            )),
            (_, Some(failure)) => evidence.push(format!("Input #{}: {}.", index, failure.line)),
            _ => evidence.push(format!(
                "Input #{}: Parent transaction was not among those provided.",
                index
            )),
        }
    }
    // A fetch failure no input names is still named itself (D-2-6):
    // the wired path's failed txids always belong to a missing input
    // (the fetch list derives from the input rows), so this is the
    // guard that keeps any future caller from dropping one silently.
    for failure in fetch_failures {
        let named = fill.missing.iter().any(|index| {
            usize::try_from(*index)
                .ok()
                .and_then(|at| input_txids.get(at))
                .is_some_and(|txid| txid.trim() == failure.txid)
        });
        if !named {
            evidence.push(format!(
                "Fetch for txid {} failed: {}.",
                failure.txid, failure.line
            ));
        }
    }
    InspectionReport {
        heading: "Prevout fill".into(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason: "Matched by transaction ID and output index.".into(),
            evidence,
            next_action,
        },
    }
}

/// The multisig as an inspection report (Card 3's result panel).
pub fn multisig_report(view: &MultisigView) -> InspectionReport {
    let mut key_rows: Vec<Row> = view
        .ordered_keys_hex
        .iter()
        .enumerate()
        .map(|(index, key)| Row::hex(format!("Ordered key {index}"), key.clone()))
        .collect();
    key_rows.push(Row::hex("Script (hex)", view.script_hex.clone()));
    key_rows.push(Row::asm("Script (asm)", view.script_asm.clone()));
    InspectionReport {
        heading: "Multisig address".into(),
        badge: Badge::new(
            BadgeKind::Decoded,
            format!("{} of {} threshold", view.threshold, view.key_count),
        ),
        rows: vec![
            Row::text("Payment should be made to this address:", view.address.clone()),
            Row::text("Script kind", view.script_kind.clone()),
            Row::number("Participants", view.key_count),
            Row::number("Required signatures", view.threshold),
        ],
        evidence: vec![EvidenceGroup::new("Script and keys", key_rows)],
        verdict: Verdict {
            conclusion: "The multisig address is derived from the ordered keys at the chosen threshold.".into(),
            reason: "Every participant must keep the ordered keys AND the redeem/witness script to recover funds sent here.".into(),
            evidence: vec![format!("{} of {} with {}", view.threshold, view.key_count, view.script_kind)],
            next_action: "Back up the script and every participant's key, then verify the address before paying it.".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash as _;
    use bitcoin::opcodes::all::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_PUSHBYTES_5};
    use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use rstest::rstest;
    use std::str::FromStr as _;

    /// The committed fixture's compressed pubkey (a public captured
    /// vector, no key of any wallet): a 1-of-1 bare multisig output.
    const KEY_1: &str = "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820";

    /// The build report's verdict names the version-1 lock-time trap:
    /// a version-1 build with a non-zero lock time carries the
    /// warning sentence in its conclusion; a version-2 build does
    /// not. One build path, both verdicts.
    #[test]
    fn the_build_verdict_warns_when_version_one_holds_a_lock_time() {
        let inputs = vec![InputRow {
            previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            previous_vout: 0,
            value_sats: 90_000,
            script_pubkey_hex: "51".to_string(),
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
            sequence: 0xFFFF_FFFF,
        }];
        let outputs = vec![OutputRow {
            value_sats: 89_000,
            destination: DestinationSpec::Address {
                address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
            },
        }];
        let build = |version: i32, locktime: u32| {
            let args = BuildArgs {
                inputs: inputs.clone(),
                outputs: outputs.clone(),
                version,
                locktime,
                profile_id: "Mainnet".to_string(),
            };
            build_report(&build_tx_typed(&args).expect("a buildable draft"))
        };
        let warned = build(1, 980_979);
        assert!(warned.verdict.conclusion.contains(
            "Version 1 does not use BIP 65 or BIP 68 semantics: a lock time needs version 2."
        ));
        let quiet = build(2, 980_979);
        assert!(!quiet.verdict.conclusion.contains("Version 1"));
    }

    /// A load view of a transaction the builder itself could have
    /// built: version and locktime round-trip, every input carries
    /// exactly the three facts a serialization holds (no amount, no
    /// prevout script), and each output lands in the builder's most
    /// precise exact form: the P2PKH as its address, the OP_RETURN and
    /// the bare multisig in their typed forms.
    #[test]
    fn load_view_maps_the_builder_round_trip() {
        let p2pkh = ScriptBuf::builder()
            .push_opcode(OP_DUP)
            .push_opcode(OP_HASH160)
            .push_slice(
                bitcoin::hashes::hash160::Hash::from_str(
                    "11223344556677889900aabbccddeeff00112233",
                )
                .expect("a 20-byte hash")
                .to_byte_array(),
            )
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let multisig = multisig_script(1, &[KEY_1.into()])
            .expect("a valid pubkey")
            .script;
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_height(900_000).expect("a valid height"),
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(
                        bitcoin::Txid::from_str(
                            "1111111111111111111111111111111111111111111111111111111111111111",
                        )
                        .expect("a txid"),
                        3,
                    ),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence(0xff_ff_ff_fd),
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint::new(
                        bitcoin::Txid::from_str(
                            "2222222222222222222222222222222222222222222222222222222222222222",
                        )
                        .expect("a txid"),
                        0,
                    ),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                },
            ],
            output: vec![
                TxOut {
                    value: Amount::from_sat(12_345),
                    script_pubkey: p2pkh,
                },
                TxOut {
                    value: Amount::from_sat(5_000),
                    script_pubkey: anvil_core::op_return_output(b"anvil", Amount::ZERO)
                        .expect("data under the limit")
                        .0
                        .script_pubkey,
                },
                TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: multisig,
                },
            ],
        };
        let view = tx_load_view_typed(&tx_to_hex(&tx), anvil_chain::ChainProfile::Mainnet)
            .expect("a well-formed tx loads");
        assert_eq!(view.version, 2);
        assert_eq!(view.locktime, 900_000);
        assert_eq!(view.inputs.len(), 2);
        assert_eq!(view.inputs[0].previous_vout, 3);
        assert_eq!(view.inputs[0].sequence, 0xff_ff_ff_fd);
        assert_eq!(
            view.inputs[0].previous_txid,
            "1111111111111111111111111111111111111111111111111111111111111111"
        );
        assert_eq!(view.outputs.len(), 3);
        assert_eq!(view.outputs[0].value_sats, 12_345);
        assert_eq!(view.outputs[0].kind, "Address");
        assert_eq!(
            view.outputs[0].destination,
            "12ZbTY9GatRU9Spumzw3MjqQw4wR7iQcNE"
        );
        assert_eq!(view.outputs[1].kind, "OP_RETURN");
        assert_eq!(view.outputs[1].destination, "616e76696c");
        assert_eq!(view.outputs[2].kind, "Multisig");
        assert_eq!(view.outputs[2].destination, format!("1 {KEY_1}"));
    }

    /// A non-minimal OP_RETURN push does not claim the typed form: it
    /// lands as a raw script, which rebuilds the bytes exactly.
    #[test]
    fn load_view_falls_back_to_raw_script_on_exotic_forms() {
        let exotic = ScriptBuf::builder()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .push_opcode(OP_PUSHBYTES_5)
            .push_slice(b"anvil")
            .into_script();
        let tx = Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: exotic,
            }],
        };
        let view = tx_load_view_typed(&tx_to_hex(&tx), anvil_chain::ChainProfile::Mainnet)
            .expect("a well-formed tx loads");
        assert_eq!(view.version, 1);
        assert_eq!(view.outputs[0].kind, "Raw script");
        assert_eq!(
            view.outputs[0].destination,
            tx.output[0].script_pubkey.as_bytes().as_hex().to_string()
        );
    }

    /// Every address-form output loads as its address, and the
    /// builder's own rebuild of that destination reproduces the
    /// scriptPubKey byte for byte: the load round-trips the exact
    /// lock, not a look-alike. The same script under another profile
    /// re-derives a different address (D-2-2).
    #[test]
    fn load_view_address_outputs_rebuild_their_script_bytes() {
        let script_hexes = [
            "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
            "a914010966776006953d5567439e5e39f86a0d273bee87",
            "001479091972186c449eb1ded22b78e40d009bdf0089",
            "0020ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
            "5120ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
        ];
        for script_hex in script_hexes {
            let script = ScriptBuf::from_hex(script_hex).expect("a fixed script vector");
            let tx = Transaction {
                version: bitcoin::transaction::Version::ONE,
                lock_time: LockTime::ZERO,
                input: vec![],
                output: vec![TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: script.clone(),
                }],
            };
            let view = tx_load_view_typed(&tx_to_hex(&tx), anvil_chain::ChainProfile::Mainnet)
                .expect("a well-formed tx loads");
            assert_eq!(view.outputs[0].kind, "Address", "{script_hex}");
            let destination = view.outputs[0].destination.clone();
            let rebuilt = output_script(
                &DestinationSpec::Address {
                    address: destination.clone(),
                },
                anvil_chain::ChainProfile::Mainnet,
            )
            .expect("the loaded address rebuilds");
            assert_eq!(rebuilt.as_bytes(), script.as_bytes(), "{script_hex}");

            let retestnet =
                tx_load_view_typed(&tx_to_hex(&tx), anvil_chain::ChainProfile::Testnet3)
                    .expect("a well-formed tx loads");
            assert_eq!(retestnet.outputs[0].kind, "Address");
            assert_ne!(
                retestnet.outputs[0].destination, destination,
                "{script_hex}: the address re-derives under the profile"
            );
        }
    }

    // --- the loaded draft's exact-basis match (content-keyed,
    // order-free) ------------------------------------------------------

    /// A complete loaded transaction the exact basis can run on: two
    /// distinct outpoints, two address outputs of 89,000 and 900 sats
    /// over a 90,000-sat input total, so the exact fee is 100 sats.
    fn loaded_two_output_view() -> TxLoadView {
        TxLoadView {
            txid: "3333333333333333333333333333333333333333333333333333333333333333".to_string(),
            unsigned_tx_hex: String::new(),
            source_psbt_base64: String::new(),
            version: 2,
            locktime: 0,
            inputs: vec![
                LoadInputRow {
                    previous_txid:
                        "1111111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                    previous_vout: 0,
                    sequence: 0xff_ff_ff_fe,
                    script_sig_hex: String::new(),
                    witness_items: Vec::new(),
                    amount_sats: None,
                    script_pubkey_hex: String::new(),
                },
                LoadInputRow {
                    previous_txid:
                        "2222222222222222222222222222222222222222222222222222222222222222"
                            .to_string(),
                    previous_vout: 1,
                    sequence: 0xff_ff_ff_fd,
                    script_sig_hex: String::new(),
                    witness_items: Vec::new(),
                    amount_sats: None,
                    script_pubkey_hex: String::new(),
                },
            ],
            outputs: vec![
                LoadOutputRow {
                    value_sats: 89_000,
                    kind: "Address".to_string(),
                    destination: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
                },
                LoadOutputRow {
                    value_sats: 900,
                    kind: "Address".to_string(),
                    destination: "12ZbTY9GatRU9Spumzw3MjqQw4wR7iQcNE".to_string(),
                },
            ],
        }
    }

    /// THE REORDER IS AMOUNT-NEUTRAL AT THE EXACT BASIS: swapping two
    /// rows' positions leaves every row's content intact, so the
    /// loaded match HOLDS -- outputs as a multiset, inputs pairing by
    /// outpoint identity -- and the reordered draft still balances at
    /// the loaded transaction's own exact fee (100 sats). The
    /// positional match this replaces fell off the exact basis on the
    /// swap and invented a false shortfall from the rate estimate.
    #[test]
    fn a_reorder_keeps_the_loaded_match_and_the_exact_fee() {
        let view = loaded_two_output_view();
        assert!(
            draft_rows_match_loaded(&view.inputs, &view.outputs, &view),
            "the untouched draft matches"
        );

        let mut swapped_outputs = view.outputs.clone();
        swapped_outputs.swap(0, 1);
        assert!(
            draft_rows_match_loaded(&view.inputs, &swapped_outputs, &view),
            "the output swap moves positions, not contents"
        );

        let mut swapped_inputs = view.inputs.clone();
        swapped_inputs.swap(0, 1);
        assert!(
            draft_rows_match_loaded(&swapped_inputs, &view.outputs, &view),
            "the input swap pairs by outpoint identity"
        );

        // The reordered draft's exact basis: the same rows through the
        // balance door at FeeBasis::Exact, balanced at the 100-sat fee.
        let balance_inputs = vec![
            BalanceInput {
                previous_txid: view.inputs[0].previous_txid.clone(),
                previous_vout: 0,
                sequence: 0xff_ff_ff_fe,
                value_sats: Some(50_000),
                script_pubkey_hex: String::new(),
                spend_weight_wu: None,
            },
            BalanceInput {
                previous_txid: view.inputs[1].previous_txid.clone(),
                previous_vout: 1,
                sequence: 0xff_ff_ff_fd,
                value_sats: Some(40_000),
                script_pubkey_hex: String::new(),
                spend_weight_wu: None,
            },
        ];
        let balance_outputs = vec![
            OutputRow {
                value_sats: 900,
                destination: DestinationSpec::Address {
                    address: "12ZbTY9GatRU9Spumzw3MjqQw4wR7iQcNE".to_string(),
                },
            },
            OutputRow {
                value_sats: 89_000,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
                },
            },
        ];
        let exact = balance_view_typed(
            &balance_inputs,
            &balance_outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact {
                actual_vsize: skeleton_vsize(&balance_inputs, &balance_outputs),
            },
        )
        .expect("the rows assemble");
        // The remainder reads the user's rate: 100 - 3x?? the input
        // minus the output minus the 3-sat target over the skeleton's
        // size - the planning figure, never pinned to zero.
        let target = fee_sats_for(DUST_POLICY_RATE_MILLI, exact.vsize_unsigned)
            .expect("the target computes");
        match &exact.state {
            BalanceState::Balanced => assert_eq!(target, 100),
            BalanceState::Unassigned { sats } => {
                assert_eq!(i128::from(*sats), 100 - i128::from(target))
            }
            BalanceState::OverAssigned { sats } => {
                assert_eq!(i128::from(*sats), i128::from(target) - 100)
            }
            other => panic!("unexpected state {other:?}"),
        }
        match &exact.fee {
            FeeFigure::Exact { fee_sats } => assert_eq!(*fee_sats, 100),
            FeeFigure::ExactWithTarget {
                actual_sats,
                target_sats,
            } => {
                assert_eq!(*actual_sats, 100);
                assert_eq!(*target_sats, target);
            }
            other => panic!("unexpected figure {other:?}"),
        }
    }

    /// Two IDENTICAL outputs are interchangeable: the multiset
    /// compare counts the rows, it does not order them, so either
    /// arrangement is the loaded transaction. The count itself still
    /// decides: one row fewer is not the loaded transaction.
    #[test]
    fn two_identical_outputs_match_in_either_order() {
        let mut view = loaded_two_output_view();
        view.outputs = vec![
            LoadOutputRow {
                value_sats: 500,
                kind: "Address".to_string(),
                destination: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
            },
            LoadOutputRow {
                value_sats: 500,
                kind: "Address".to_string(),
                destination: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
            },
        ];
        let mut draft = view.outputs.clone();
        draft.swap(0, 1);
        assert!(draft_rows_match_loaded(&view.inputs, &draft, &view));

        draft.pop();
        assert!(
            !draft_rows_match_loaded(&view.inputs, &draft, &view),
            "a missing row is not a reorder"
        );
    }

    /// An EDIT breaks the loaded match even when the rows were
    /// reordered first: the edited row's content no longer pairs with
    /// any loaded row. The value edit, the destination edit, the kind
    /// edit, and the sequence edit all fall to the estimate basis,
    /// honestly.
    #[test]
    fn an_edit_after_the_reorder_breaks_the_loaded_match() {
        let view = loaded_two_output_view();
        let mut draft_inputs = view.inputs.clone();
        draft_inputs.swap(0, 1);
        let mut draft_outputs = view.outputs.clone();
        draft_outputs.swap(0, 1);

        let mut value_edit = draft_outputs.clone();
        value_edit[1].value_sats = 901;
        assert!(
            !draft_rows_match_loaded(&draft_inputs, &value_edit, &view),
            "an edited amount is content the load never carried"
        );

        let mut destination_edit = draft_outputs.clone();
        destination_edit[1].destination = "1AnvilFixtureDestination0000000000".to_string();
        assert!(
            !draft_rows_match_loaded(&draft_inputs, &destination_edit, &view),
            "an edited destination is content the load never carried"
        );

        let mut kind_edit = draft_outputs.clone();
        kind_edit[1].kind = "Raw script".to_string();
        assert!(
            !draft_rows_match_loaded(&draft_inputs, &kind_edit, &view),
            "a re-typed row is content the load never carried"
        );

        let mut sequence_edit = draft_inputs.clone();
        sequence_edit[1].sequence = 0xff_ff_ff_ff;
        assert!(
            !draft_rows_match_loaded(&sequence_edit, &draft_outputs, &view),
            "an edited sequence stops its outpoint's pairing"
        );
    }

    /// A draft whose rows genuinely differ from the loaded
    /// transaction refuses the match at any order: the same total in
    /// a different split, a different row count, and an outpoint the
    /// load never spent all fail.
    #[test]
    fn genuinely_different_rows_refuse_the_exact_basis() {
        let view = loaded_two_output_view();
        let draft_inputs = view.inputs.clone();

        let different_split = vec![
            LoadOutputRow {
                value_sats: 88_000,
                kind: "Address".to_string(),
                destination: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
            },
            LoadOutputRow {
                value_sats: 1_900,
                kind: "Address".to_string(),
                destination: "12ZbTY9GatRU9Spumzw3MjqQw4wR7iQcNE".to_string(),
            },
        ];
        assert!(
            !draft_rows_match_loaded(&draft_inputs, &different_split, &view),
            "the same total in a different split is a different transaction"
        );

        let mut extra_row = view.outputs.clone();
        extra_row.push(LoadOutputRow {
            value_sats: 1,
            kind: "Address".to_string(),
            destination: "12ZbTY9GatRU9Spumzw3MjqQw4wR7iQcNE".to_string(),
        });
        assert!(
            !draft_rows_match_loaded(&draft_inputs, &extra_row, &view),
            "an extra output row is not a reorder"
        );

        let mut different_outpoint = draft_inputs.clone();
        different_outpoint[0].previous_vout = 7;
        assert!(
            !draft_rows_match_loaded(&different_outpoint, &view.outputs, &view),
            "an outpoint the load never spent refuses the match"
        );
    }

    // --- prevout fill (fixtures reuse the e2e driver's parent/child
    // pair's shape: a parent paying one OP_TRUE output, a child
    // spending it plus a stand-in outpoint) ----------------------------

    /// The fill fixtures' parent: version 2, one input (a stand-in
    /// outpoint), one output of 90,000 sats paying a bare OP_TRUE
    /// script -- the e2e driver's PARENT shape.
    fn fill_parent() -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    bitcoin::Txid::from_str(
                        "1111111111111111111111111111111111111111111111111111111111111111",
                    )
                    .expect("a txid"),
                    0,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xff_ff_ff_fd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::from_hex("51").expect("a one-byte script"),
            }],
        }
    }

    /// A stand-in txid no fixture parent contains (the driver's
    /// 0x22 pattern): the extra input's previous transaction.
    fn unrelated_txid() -> bitcoin::Txid {
        bitcoin::Txid::from_str("2222222222222222222222222222222222222222222222222222222222222222")
            .expect("a txid")
    }

    /// A child fixture spending the given prevouts in order.
    fn child_spending(outpoints: &[(bitcoin::Txid, u32)]) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: outpoints
                .iter()
                .map(|(txid, vout)| TxIn {
                    previous_output: OutPoint::new(*txid, *vout),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence(0xff_ff_ff_fd),
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(140_000),
                script_pubkey: ScriptBuf::from_hex("51").expect("a one-byte script"),
            }],
        }
    }

    /// The happy path: the child's first input is the parent's
    /// output 0 and fills its exact value and script; the extra
    /// input's parent was not provided, and the report says so in
    /// every layer (D-2-5).
    #[test]
    fn fill_applies_each_parent_output_to_its_input() {
        let parent = fill_parent();
        let child = child_spending(&[(parent.compute_txid(), 0), (unrelated_txid(), 0)]);
        let fill = tx_prevout_fill_typed(&tx_to_hex(&child), &[tx_to_hex(&parent)])
            .expect("the child's first input is the parent's output 0");
        assert_eq!(fill.filled.len(), 1);
        assert_eq!(fill.filled[0].index, 0);
        // The outpoint strings are exactly the form the builder's
        // input rows display: the load path writes the txid's Display
        // form and the vout's decimal form, and the fill returns the
        // same strings, so the UI can key each write to its row.
        assert_eq!(fill.filled[0].txid, parent.compute_txid().to_string());
        assert_eq!(fill.filled[0].vout, "0");
        assert_eq!(fill.filled[0].value_sats, 90_000);
        assert_eq!(fill.filled[0].script_hex, "51");
        // The spent script's honest type: a bare OP_TRUE output is not
        // any known form, and the fill names it instead of guessing.
        assert_eq!(
            fill.filled[0].script_class,
            anvil_core::ScriptClass::NonStandard
        );
        assert_eq!(fill.missing, vec![1]);
        let report = prevout_fill_report(&fill, 1, &[0], &[], &[true, false], &[], &[]);
        assert_eq!(report.badge.kind, BadgeKind::Unknown);
        assert_eq!(
            report.verdict.conclusion,
            "1 input updated this time. 1 of 2 inputs complete."
        );
        // The compact report: one labeled row (the only count the
        // conclusion and evidence do not already state).
        assert_eq!(report.rows.len(), 1);
        assert_eq!(
            report.verdict.evidence[0],
            "Input #0: Updated amount and previous output script (Nonstandard)."
        );
        assert_eq!(
            report.verdict.evidence[1],
            "Input #1: Parent transaction was not among those provided."
        );
        assert!(
            report
                .verdict
                .next_action
                .contains("Paste the missing parents")
        );
    }

    /// A full fill: every input matched, the badge verified, and the
    /// next action the review-before-signing one.
    #[test]
    fn fill_reports_a_full_fill_as_verified() {
        let parent = fill_parent();
        let child = child_spending(&[(parent.compute_txid(), 0)]);
        let fill = tx_prevout_fill_typed(&tx_to_hex(&child), &[tx_to_hex(&parent)])
            .expect("the child's only input is the parent's output 0");
        assert!(fill.missing.is_empty());
        let report = prevout_fill_report(&fill, 1, &[0], &[], &[true], &[], &[]);
        assert_eq!(report.badge.kind, BadgeKind::Verified);
        assert_eq!(
            report.verdict.conclusion,
            "1 input updated this time. 1 of 1 input complete."
        );
        assert_eq!(
            report.verdict.next_action,
            "Review the filled amounts before signing."
        );
    }

    /// No match: the loaded input's parent was not among those
    /// provided, nothing fills, and the verdict's layers say what to
    /// check.
    #[test]
    fn fill_reports_inputs_no_parent_contains() {
        let parent = fill_parent();
        let child = child_spending(&[(unrelated_txid(), 0)]);
        let fill = tx_prevout_fill_typed(&tx_to_hex(&child), &[tx_to_hex(&parent)])
            .expect("the loaded transaction and the parent both parse");
        assert!(fill.filled.is_empty());
        assert_eq!(fill.missing, vec![0]);
        let report = prevout_fill_report(&fill, 1, &[], &[], &[false], &[], &[]);
        assert_eq!(report.badge.kind, BadgeKind::Unknown);
        assert!(report.verdict.conclusion.starts_with("Nothing matched"));
        assert_eq!(
            report.verdict.evidence[0],
            "Input #0: Parent transaction was not among those provided."
        );
    }

    /// Duplicate outpoint refusal: two inputs claiming one parent
    /// output is a double spend, and the fill refuses it naming the
    /// inputs and the outpoint (D-2-6).
    #[test]
    fn fill_refuses_two_inputs_claiming_one_parent_output() {
        let parent = fill_parent();
        let txid = parent.compute_txid();
        let child = child_spending(&[(txid, 0), (txid, 0)]);
        let error = tx_prevout_fill_typed(&tx_to_hex(&child), &[tx_to_hex(&parent)])
            .expect_err("two inputs cannot fill one parent output");
        // Zero-based: the row cards show their visible index.
        assert!(error.detail.contains("Inputs 0 and 1 both spend"));
        assert!(error.detail.contains(&format!("{txid}:0")));
        assert!(error.detail.contains("Remove the duplicated input"));
    }

    /// A match the UI could not place (no row shows the outpoint
    /// anymore) is never claimed as written: the applied list is
    /// empty, so the verdict says nothing was filled and the evidence
    /// names the input's outpoint -- never an update.
    #[test]
    fn fill_report_names_a_match_no_row_shows_as_not_filled() {
        let parent = fill_parent();
        let child = child_spending(&[(parent.compute_txid(), 0), (unrelated_txid(), 0)]);
        let fill = tx_prevout_fill_typed(&tx_to_hex(&child), &[tx_to_hex(&parent)])
            .expect("the child's first input is the parent's output 0");
        // The UI matched input 0 but found no row carrying its
        // outpoint (a drifted or edited row), so it applied nothing.
        let report = prevout_fill_report(&fill, 1, &[], &[], &[false, false], &[], &[]);
        assert_eq!(report.badge.kind, BadgeKind::Unknown);
        assert_eq!(report.badge.label, "Nothing was filled");
        let txid = parent.compute_txid().to_string();
        assert_eq!(
            report.verdict.evidence[0],
            format!("Input #0: No input row shows its outpoint {txid}:0.")
        );
        assert_eq!(
            report.verdict.evidence[1],
            "Input #1: Parent transaction was not among those provided."
        );
        assert!(
            !report
                .verdict
                .evidence
                .iter()
                .any(|line| line.contains("Updated amount")),
            "no evidence line may claim a write that did not land"
        );
        assert!(
            report
                .verdict
                .next_action
                .contains("Reload the transaction")
        );
    }

    /// Malformed parents are refused, each naming its position in
    /// the paste order: non-hex, truncated, empty, and not-a-transaction.
    #[rstest]
    #[case("zz")]
    #[case("02")]
    #[case("")]
    #[case("00000000")]
    fn fill_refuses_a_malformed_parent(#[case] bad_parent: &str) {
        let parent = fill_parent();
        let child = child_spending(&[(parent.compute_txid(), 0)]);
        let error = tx_prevout_fill_typed(&tx_to_hex(&child), &[bad_parent.to_string()])
            .expect_err("a parent that does not parse is refused");
        assert!(
            error
                .detail
                .starts_with("Parent transaction 1 did not parse"),
            "the refusal names the parent's position: {}",
            error.detail
        );
    }

    /// A second parent for the two-round shapes: one input (the
    /// stand-in 0x22 outpoint), one output of 5,000 sats paying the
    /// same bare OP_TRUE script. The two-round CHILD spends THIS
    /// parent's real txid, so the fill can match it.
    fn fill_parent_b() -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(unrelated_txid(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xff_ff_ff_fd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: ScriptBuf::from_hex("51").expect("a one-byte script"),
            }],
        }
    }

    /// The three second-round paste shapes, covering all three
    /// outcome categories: re-pasting both parents (the first matches
    /// identically: one updated AND one already matched), only the
    /// second parent (one updated, one skipped-complete), and the
    /// same parent alone a second time (nothing differs: already
    /// matched, never "updated"). The report separates "updated this
    /// time" from overall completeness, and the input the FIRST round
    /// completed -- whose parent the second round may not provide --
    /// is never "still missing".
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SecondRound {
        /// Both parents again: the first input matches identically.
        RePasteBoth,
        /// Only the second parent; the first input's parent is absent.
        OnlySecond,
        /// The same parent alone, pasted twice.
        SameParentAgain,
    }

    #[rstest]
    #[case::re_paste_both(SecondRound::RePasteBoth)]
    #[case::only_second(SecondRound::OnlySecond)]
    #[case::same_parent_again(SecondRound::SameParentAgain)]
    fn two_pass_paste_separates_updated_from_complete(#[case] second_round: SecondRound) {
        let parent_a = fill_parent();
        let parent_b = fill_parent_b();
        let child = child_spending(&[(parent_a.compute_txid(), 0), (parent_b.compute_txid(), 0)]);
        let child_hex = tx_to_hex(&child);
        // Round 1: the first parent fills input 0 only.
        let first = tx_prevout_fill_typed(&child_hex, &[tx_to_hex(&parent_a)])
            .expect("the child's first input is the first parent's output 0");
        assert_eq!(first.filled.len(), 1);
        assert_eq!(first.missing, vec![1]);
        // The rows after the writes: input 0 complete, input 1 not.
        let first_report = prevout_fill_report(&first, 1, &[0], &[], &[true, false], &[], &[]);
        assert_eq!(
            first_report.verdict.conclusion,
            "1 input updated this time. 1 of 2 inputs complete."
        );
        // Round 2: the second parent arrives (or the first is pasted
        // again), and the rows' state decides the categories. A
        // re-matched input whose row carries the exact value and
        // script is ALREADY matched, not updated.
        let mut second_parents: Vec<String> = match second_round {
            SecondRound::RePasteBoth | SecondRound::SameParentAgain => {
                vec![tx_to_hex(&parent_a)]
            }
            SecondRound::OnlySecond => vec![tx_to_hex(&parent_b)],
        };
        if second_round == SecondRound::RePasteBoth {
            second_parents.push(tx_to_hex(&parent_b));
        }
        let second = tx_prevout_fill_typed(&child_hex, &second_parents)
            .expect("the second round's parents parse and match");
        // The rows' state at report time, and the report each shape
        // must read: the re-paste matches input 0 identically (already
        // matched, never an update); the absent-parent round skips a
        // row completed in round 1 (never "still missing"); the
        // same-parent-again round writes nothing at all and leaves
        // input 1 unfilled.
        let (applied, already, complete, expected): (Vec<u32>, Vec<u32>, Vec<bool>, _) =
            match second_round {
                SecondRound::RePasteBoth => (
                    vec![1],
                    vec![0],
                    vec![true, true],
                    ExpectedReport {
                        badge: BadgeKind::Verified,
                        conclusion: "1 input updated and 1 input already matched this time. 2 of 2 inputs complete."
                            .to_string(),
                        next_action: "Review the filled amounts before signing.".to_string(),
                        second_evidence: None,
                        still_missing_allowed: false,
                    },
                ),
                SecondRound::OnlySecond => (
                    vec![1],
                    vec![],
                    vec![true, true],
                    ExpectedReport {
                        badge: BadgeKind::Verified,
                        conclusion: "1 input updated this time. 2 of 2 inputs complete."
                            .to_string(),
                        next_action: "Review the filled amounts before signing.".to_string(),
                        second_evidence: Some(
                            "Input #0: Its row already carries its amount and previous output script."
                                .to_string(),
                        ),
                        still_missing_allowed: false,
                    },
                ),
                SecondRound::SameParentAgain => (
                    vec![],
                    vec![0],
                    vec![true, false],
                    ExpectedReport {
                        badge: BadgeKind::Unknown,
                        conclusion: "1 input already matched this time. 1 of 2 inputs complete."
                            .to_string(),
                        next_action:
                            "Paste the missing parents, or fetch them from the explorer, then fill again."
                                .to_string(),
                        second_evidence: None,
                        still_missing_allowed: true,
                    },
                ),
            };
        let second_report = prevout_fill_report(
            &second,
            second_parents.len(),
            &applied,
            &already,
            &complete,
            &[],
            &[],
        );
        assert_eq!(second_report.verdict.conclusion, expected.conclusion);
        assert_eq!(second_report.badge.kind, expected.badge);
        assert_eq!(second_report.verdict.next_action, expected.next_action);
        if let Some(expected) = expected.second_evidence {
            assert_eq!(second_report.verdict.evidence[1], expected);
        }
        // The already-matched input is never counted as an update, and
        // no input completed in an earlier round may read as still
        // missing (the same-parent-again round leaves input 1 genuinely
        // still missing, so its line is allowed there).
        assert_eq!(
            second_report
                .verdict
                .evidence
                .iter()
                .any(|line| line.contains("was not among those provided")),
            expected.still_missing_allowed
        );
    }

    /// The two-pass shape's per-case expectations (the struct keeps
    /// the rstest's assertions honest per case, not flattened).
    struct ExpectedReport {
        badge: BadgeKind,
        conclusion: String,
        next_action: String,
        second_evidence: Option<String>,
        still_missing_allowed: bool,
    }

    /// The same parent pasted twice into a one-input child: the
    /// second round writes NOTHING, and the verdict says "already
    /// matched" -- never "updated" (the counts stay honest on a
    /// re-paste).
    #[test]
    fn re_pasting_the_same_parent_is_already_matched_not_updated() {
        let parent = fill_parent();
        let child = child_spending(&[(parent.compute_txid(), 0)]);
        let child_hex = tx_to_hex(&child);
        let first = tx_prevout_fill_typed(&child_hex, &[tx_to_hex(&parent)])
            .expect("the child's input is the parent's output 0");
        assert_eq!(first.filled.len(), 1);
        // Round 2: the identical parent matches the row it filled.
        let second = tx_prevout_fill_typed(&child_hex, &[tx_to_hex(&parent)])
            .expect("the same parent matches again");
        // The UI classifies input 0 as already matched (the row
        // carried the exact value and script), so nothing is applied.
        let report = prevout_fill_report(&second, 1, &[], &[0], &[true], &[], &[]);
        assert_eq!(report.badge.kind, BadgeKind::Verified);
        assert_eq!(
            report.verdict.conclusion,
            "1 input already matched this time. 1 of 1 input complete."
        );
        assert_eq!(
            report.verdict.evidence[0],
            "Input #0: Already carried this amount and previous output script (Nonstandard)."
        );
    }

    /// The paste-then-fetch shape: round 1 pastes the first parent,
    /// round 2 fetches the remaining parents (one arrives; the
    /// request for the stand-in outpoint 404s and is named). The
    /// failed fetch MERGES into its input's one evidence line (the
    /// status named, no URL, no second technical line), the
    /// completeness counts the rows (2 of 3), and the input completed
    /// in round 1 is never "still missing".
    #[test]
    fn paste_then_fetch_separates_updated_from_complete() {
        let parent_a = fill_parent();
        let parent_b = fill_parent_b();
        let child = child_spending(&[
            (parent_a.compute_txid(), 0),
            (parent_b.compute_txid(), 0),
            (unrelated_txid(), 0),
        ]);
        let child_hex = tx_to_hex(&child);
        // Round 1 (paste): the first parent fills input 0 only.
        let first = tx_prevout_fill_typed(&child_hex, &[tx_to_hex(&parent_a)])
            .expect("the child's first input is the first parent's output 0");
        assert_eq!(first.filled.len(), 1);
        // Round 2 (fetch): the requests go to the unresolved rows'
        // txids; the fetched parent fills input 1, the stand-in's
        // request fails and is named.
        let input_txids = [
            parent_a.compute_txid().to_string(),
            parent_b.compute_txid().to_string(),
            unrelated_txid().to_string(),
        ];
        let failures = [NamedFailure {
            txid: unrelated_txid().to_string(),
            line: crate::explorer::FailureCause::NotFound.line(),
        }];
        let second = tx_prevout_fill_typed(&child_hex, &[tx_to_hex(&parent_b)])
            .expect("the fetched parent's output matches the child's second input");
        assert_eq!(second.filled.len(), 1);
        assert_eq!(second.filled[0].index, 1);
        assert_eq!(second.missing, vec![0, 2]);
        // The rows after the writes: inputs 0 and 1 complete.
        let report = prevout_fill_report(
            &second,
            1,
            &[1],
            &[],
            &[true, true, false],
            &input_txids,
            &failures,
        );
        assert_eq!(
            report.verdict.conclusion,
            "1 input updated this time. 2 of 3 inputs complete."
        );
        assert_eq!(report.badge.kind, BadgeKind::Unknown);
        assert_eq!(
            report.verdict.evidence[0],
            "Input #1: Updated amount and previous output script (Nonstandard)."
        );
        assert_eq!(
            report.verdict.evidence[1],
            "Input #0: Its row already carries its amount and previous output script."
        );
        // The 404 is ONE line on the input whose parent it was: the
        // status named, no request URL, no second technical line
        // repeating the txid, no "still missing" beside it.
        assert_eq!(report.verdict.evidence.len(), 3);
        assert_eq!(
            report.verdict.evidence[2],
            "Input #2: Parent transaction not found by this explorer (HTTP 404)."
        );
        assert!(
            !report
                .verdict
                .evidence
                .iter()
                .any(|line| line.contains("explorer fetch") || line.contains("http"))
        );
        assert_eq!(
            report.verdict.next_action,
            "Paste the parents the fetch missed, or check the endpoint, then fill again."
        );
    }

    /// A fetch failure no input names (not reachable through the
    /// wired path: the fetch list derives from the input rows) is
    /// still named itself, never silently dropped (D-2-6).
    #[test]
    fn a_fetch_failure_no_input_names_gets_its_own_line() {
        let parent = fill_parent();
        let child = child_spending(&[(parent.compute_txid(), 0)]);
        let fill = tx_prevout_fill_typed(&tx_to_hex(&child), &[tx_to_hex(&parent)])
            .expect("the child's input is the parent's output 0");
        assert!(fill.missing.is_empty());
        let failures = [NamedFailure {
            txid: unrelated_txid().to_string(),
            line: crate::explorer::FailureCause::Http(500).line(),
        }];
        let report = prevout_fill_report(&fill, 1, &[0], &[], &[true], &[], &failures);
        assert_eq!(
            report.verdict.evidence.last(),
            Some(&format!(
                "Fetch for txid {} failed: Parent transaction not fetched: the explorer answered HTTP 500.",
                unrelated_txid()
            ))
        );
    }

    /// The all-failed refusal's collapse (the round-23 finding):
    /// inputs failing with the SAME failure sentence share ONE
    /// evidence line naming the affected count, in the cause's own
    /// plain words -- the unreachable-endpoint verdict's repetition is pinned
    /// dead here, at the seam the page's verdict renders.
    #[test]
    fn identical_failure_sentences_collapse_to_one_count_naming_line() {
        let txids = ["aa".to_string(), "bb".to_string()];
        let line = crate::explorer::FailureCause::Unreachable.line();
        let failures = [
            NamedFailure {
                txid: "aa".into(),
                line: line.clone(),
            },
            NamedFailure {
                txid: "bb".into(),
                line: line.clone(),
            },
        ];
        assert_eq!(
            collapsed_fetch_failure_lines(&txids, &failures),
            vec![format!("2 inputs: {line}.")]
        );
    }

    /// A sentence only one input carries keeps the per-input form,
    /// distinct sentences keep first-seen order, and the grouped and
    /// lone forms mix in one verdict.
    #[test]
    fn distinct_failure_sentences_keep_their_per_input_lines() {
        let txids = ["aa".to_string(), "bb".to_string(), "cc".to_string()];
        let unreachable = crate::explorer::FailureCause::Unreachable.line();
        let not_found = crate::explorer::FailureCause::NotFound.line();
        let failures = [
            NamedFailure {
                txid: "bb".into(),
                line: not_found.clone(),
            },
            NamedFailure {
                txid: "aa".into(),
                line: unreachable.clone(),
            },
            NamedFailure {
                txid: "cc".into(),
                line: unreachable.clone(),
            },
        ];
        assert_eq!(
            collapsed_fetch_failure_lines(&txids, &failures),
            vec![
                format!("Input #1: {not_found}."),
                format!("2 inputs: {unreachable}."),
            ]
        );
    }

    /// A failure no input row names keeps its own txid line (the
    /// pre-existing fallback), appended after the grouped lines.
    #[test]
    fn a_failure_no_row_names_keeps_its_own_line() {
        let txids = ["aa".to_string()];
        let failures = [NamedFailure {
            txid: "ff".into(),
            line: crate::explorer::FailureCause::Http(500).line(),
        }];
        assert_eq!(
            collapsed_fetch_failure_lines(&txids, &failures),
            vec![format!(
                "Txid ff: {}.",
                crate::explorer::FailureCause::Http(500).line()
            )]
        );
    }

    /// One input row spending a stand-in outpoint for 90,000 sats, and
    /// one Address output: the smallest complete draft the balance
    /// doors reason about. The address is a committed mainnet P2PKH
    /// vector's form, decoded through the same seam the build uses.
    fn one_to_one_draft(in_sats: u64, out_sats: u64) -> (Vec<InputRow>, Vec<OutputRow>) {
        (
            vec![InputRow {
                previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
                previous_vout: 0,
                value_sats: in_sats,
                script_pubkey_hex: "51".into(),
                script_sig_hex: String::new(),
                witness_items: Vec::new(),
                sequence: 0xff_ff_ff_ff,
            }],
            vec![OutputRow {
                value_sats: out_sats,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                },
            }],
        )
    }

    /// The same smallest draft on the balance snapshot's own input
    /// shape: the outpoint plus the KNOWN amount (no prevout script:
    /// the balance math never reads one).
    fn one_to_one_balance(in_sats: u64, out_sats: u64) -> (Vec<BalanceInput>, Vec<OutputRow>) {
        (
            vec![BalanceInput {
                previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
                previous_vout: 0,
                sequence: 0xff_ff_ff_ff,
                value_sats: Some(in_sats),
                script_pubkey_hex: String::new(),
                spend_weight_wu: None,
            }],
            vec![OutputRow {
                value_sats: out_sats,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                },
            }],
        )
    }

    /// Strips the draft's first input amount (the load's own empty
    /// cell): the state the missing-prevout scenario holds.
    fn with_amount_stripped(mut inputs: Vec<BalanceInput>) -> Vec<BalanceInput> {
        inputs[0].value_sats = None;
        inputs
    }

    /// The skeleton vsize of a draft's rows: what the estimate basis
    /// reads (the reassembled transaction without scripts or
    /// witness). The Exact-basis tests carry it as the loaded
    /// transaction's stand-in size so the door's use of the carried
    /// figure is what the assertions pin.
    fn skeleton_vsize(inputs: &[BalanceInput], outputs: &[OutputRow]) -> u64 {
        let spends: Vec<DraftSpend> = inputs
            .iter()
            .map(|row| DraftSpend {
                previous_txid: row.previous_txid.clone(),
                previous_vout: row.previous_vout,
                sequence: row.sequence,
                script_sig_hex: String::new(),
                witness_items: Vec::new(),
            })
            .collect();
        let tx_hex = assemble_draft_tx(
            &spends,
            outputs,
            2,
            0,
            crate::profile::parse_profile("Mainnet").expect("the mainnet profile parses"),
        )
        .expect("the draft assembles");
        u64::try_from(
            anvil_core::decode_hex(&tx_hex)
                .expect("the skeleton decodes")
                .vsize,
        )
        .expect("the vsize fits in u64")
    }

    #[test]
    fn an_empty_draft_reads_unknown_not_a_computed_zero() {
        let view = balance_view_typed(
            &[],
            &[],
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the empty draft is a state");
        match view.state {
            BalanceState::Unknown { reason } => {
                assert!(reason.contains("fill input details"));
            }
            other => panic!("expected unknown, got {other:?}"),
        }
    }

    /// The balance state at the estimate basis: in 90,000, out
    /// 89,000, the target fee is the dust-policy rate over the
    /// unsigned size, and the remainder is what no output claims. A
    /// positive remainder PASSES coverage (coverage is not balance).
    /// The actual fee (1,000) renders beside the diverging target.
    #[test]
    fn the_balance_view_states_the_remainder_honestly() {
        let (inputs, outputs) = one_to_one_balance(90_000, 89_000);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        let fee = DUST_POLICY_SAT_PER_VBYTE * view.vsize_unsigned;
        assert_eq!(
            view.fee,
            FeeFigure::ExactWithTarget {
                actual_sats: 1_000,
                target_sats: fee
            }
        );
        assert_eq!(view.total_in_sats, 90_000);
        assert_eq!(view.total_out_sats, 89_000);
        match view.state {
            BalanceState::Unassigned { sats } => {
                assert_eq!(sats, 90_000 - 89_000 - fee);
            }
            other => panic!("expected unassigned, got {other:?}"),
        }
        assert_eq!(view.checks.input_amounts_known, CheckState::Passed);
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Passed);
    }

    #[test]
    fn a_draft_spending_every_sat_plus_the_fee_reads_balanced() {
        let (_, outputs) = one_to_one_balance(90_000, 89_000);
        let view = balance_view_typed(
            &one_to_one_balance(90_000, 0).0,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        let fee = match view.fee {
            FeeFigure::ExactWithTarget {
                actual_sats: _,
                target_sats,
            } => target_sats,
            other => panic!("expected the actual-plus-target figure, got {other:?}"),
        };
        let (inputs, outputs) = one_to_one_balance(90_000, 90_000 - fee);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        assert_eq!(view.state, BalanceState::Balanced);
        // The actual equals the target here: the single "Fee:" figure
        // carries both, no divergence line.
        assert_eq!(view.fee, FeeFigure::Exact { fee_sats: fee });
    }

    /// The outputs beyond the inputs read the DEFICIT: no fee exists
    /// (the arithmetic inputs minus outputs is negative), the state
    /// names the outright gap, the figure stays the estimate (never
    /// a negative fee, never rendered as "Fee:"), and the give aims
    /// at the target (the deficit plus the rate fee at the estimate
    /// basis).
    #[test]
    fn an_over_assigned_draft_names_its_deficit() {
        let (inputs, outputs) = one_to_one_balance(90_000, 90_500);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the rows assemble (no over-spend refusal here)");
        assert_eq!(view.fee, FeeFigure::Estimated { fee_sats: 3 * 85 });
        match view.state {
            BalanceState::Deficit { sats } => {
                assert_eq!(sats, 500);
            }
            other => panic!("expected the deficit, got {other:?}"),
        }
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Failed);
    }

    /// The deficit at the EXACT basis: no rate target stands behind
    /// the reductions, so the figure is Absent and the give is the
    /// loaded truth's own gap.
    #[test]
    fn the_exact_basis_deficit_names_no_fee_figure() {
        let (inputs, outputs) = one_to_one_balance(90_000, 90_500);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact {
                actual_vsize: skeleton_vsize(&inputs, &outputs),
            },
        )
        .expect("the rows assemble");
        assert_eq!(view.fee, FeeFigure::Absent);
        match view.state {
            BalanceState::Deficit { sats } => {
                assert_eq!(sats, 500);
            }
            other => panic!("expected the deficit, got {other:?}"),
        }
    }

    /// THE EXACT-FEE BASIS: the loaded transaction with every input
    /// amount known computes its fee as sum(inputs) - sum(outputs),
    /// the signed transaction's own truth, so a valid signed tx can
    /// never read over-assigned from the rate estimate alone. The
    /// remainder is zero by construction and the strip's fee figure
    /// is the exact one.
    #[test]
    fn a_complete_loaded_tx_balances_at_the_exact_fee_of_inputs_minus_outputs() {
        let (inputs, outputs) = one_to_one_balance(90_000, 89_000);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact {
                actual_vsize: skeleton_vsize(&inputs, &outputs),
            },
        )
        .expect("the rows assemble");
        // The remainder: the user's 3-sat target over the size, never
        // pinned to zero by the actual.
        let target =
            fee_sats_for(DUST_POLICY_RATE_MILLI, view.vsize_unsigned).expect("the target computes");
        match &view.state {
            BalanceState::Balanced => assert_eq!(target, 1_000),
            BalanceState::Unassigned { sats } => {
                assert_eq!(i128::from(*sats), 1_000 - i128::from(target))
            }
            BalanceState::OverAssigned { sats } => {
                assert_eq!(i128::from(*sats), i128::from(target) - 1_000)
            }
            other => panic!("unexpected state {other:?}"),
        }
        match &view.fee {
            FeeFigure::Exact { fee_sats } => assert_eq!(*fee_sats, 1_000),
            FeeFigure::ExactWithTarget {
                actual_sats,
                target_sats,
            } => {
                assert_eq!(*actual_sats, 1_000);
                assert_eq!(*target_sats, target);
            }
            other => panic!("unexpected figure {other:?}"),
        }
        assert_eq!(view.checks.input_amounts_known, CheckState::Passed);
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Passed);
        assert_eq!(view.checks.outputs_meet_dust_limits, CheckState::Passed);
        // The surface rides the state: the unassigned remainder
        // proposes the assign rows, the balanced draft needs nothing.
        match &view.state {
            BalanceState::Balanced => {
                assert_eq!(view.suggestion, SuggestionSurface::NoReductions);
            }
            BalanceState::Unassigned { sats } => match &view.suggestion {
                SuggestionSurface::Assign {
                    remainder_sats,
                    rows,
                } => {
                    assert_eq!(remainder_sats, sats);
                    assert_eq!(rows.len(), 1, "the single payment is a row");
                    let row = &rows[0];
                    assert_eq!(row.index, 0);
                    assert_eq!(row.current_sats, 89_000);
                    assert_eq!(
                        i128::from(row.proposed_sats),
                        i128::from(row.current_sats) + i128::from(*sats)
                    );
                    assert_eq!(row.add_sats, *sats);
                }
                other => panic!("unexpected surface {other:?}"),
            },
            other => panic!("unexpected state {other:?}"),
        }
    }

    /// The exact basis with one prevout amount stripped: the estimate
    /// basis takes over (the fee figure is the rate estimate), the
    /// remainder reads unknown, and the checklist's first row is the
    /// neutral dash, never a green check for an unknown fact.
    #[test]
    fn one_stripped_prevout_amount_moves_the_snapshot_to_the_estimate_basis() {
        let (inputs, outputs) = one_to_one_balance(90_000, 89_000);
        let actual_vsize = skeleton_vsize(&inputs, &outputs);
        let stripped = with_amount_stripped(inputs);
        let view = balance_view_typed(
            &stripped,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact { actual_vsize },
        )
        .expect("the stripped draft is a state, not a refusal");
        match view.state {
            BalanceState::Unknown { reason } => {
                assert!(reason.contains("fill input details"));
            }
            other => panic!("expected unknown, got {other:?}"),
        }
        match view.fee {
            FeeFigure::Estimated { fee_sats } => {
                assert_eq!(fee_sats, DUST_POLICY_SAT_PER_VBYTE * view.vsize_unsigned);
            }
            other => panic!("expected the estimate figure, got {other:?}"),
        }
        assert_eq!(view.checks.input_amounts_known, CheckState::NotYetKnown);
        assert_eq!(
            view.checks.payments_and_fee_covered,
            CheckState::NotYetKnown
        );
        assert_eq!(view.suggestion, SuggestionSurface::NotKnown);
    }

    /// The exact basis's deficit verdict is only possible when the
    /// outputs already exceed the inputs (a genuinely broken loaded
    /// tx): the state names the full gap and no fee exists to name.
    #[test]
    fn the_exact_basis_reads_over_assigned_only_when_outputs_exceed_inputs() {
        let (inputs, outputs) = one_to_one_balance(90_000, 90_100);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact {
                actual_vsize: skeleton_vsize(&inputs, &outputs),
            },
        )
        .expect("the rows assemble");
        assert_eq!(view.state, BalanceState::Deficit { sats: 100 });
        assert_eq!(view.fee, FeeFigure::Absent);
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Failed);
        match &view.suggestion {
            SuggestionSurface::Reduce {
                shortfall_sats: _,
                rows: _,
                route,
                last_output,
            } => {
                assert!(matches!(route, OverAssignRoute::Single));
                assert_eq!(*last_output, None, "no end-state card at the exact basis");
            }
            other => panic!("expected the reduce surface, got {other:?}"),
        }
    }

    /// THE DECOUPLED ACTUAL FEE: an edited draft (the estimate basis)
    /// with every prevout amount known still carries its ACTUAL fee
    /// (inputs minus outputs) - the estimate never replaces it. The
    /// target rides beside it when they diverge.
    #[test]
    fn an_edited_loaded_tx_keeps_the_actual_fee() {
        let (inputs, outputs) = one_to_one_balance(90_000, 60_000);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        // The actual fee is 30,000; the estimate over the 85 vB draft
        // is 255. The figure names BOTH, the actual first.
        assert_eq!(
            view.fee,
            FeeFigure::ExactWithTarget {
                actual_sats: 30_000,
                target_sats: 255
            }
        );
        assert_eq!(view.state, BalanceState::Unassigned { sats: 29_745 });
        assert_eq!(view.checks.fee_not_excessive, CheckState::Failed);
        assert!(view.excessive_fee_warning.is_some());
    }

    /// The same arithmetic at the exact basis: the loaded match's
    /// target IS the actual, so the single "Fee:" figure carries it
    /// and no divergence line renders.
    #[test]
    fn the_loaded_match_collapses_the_figures_to_the_actual() {
        let (inputs, outputs) = one_to_one_balance(90_000, 60_000);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact {
                actual_vsize: skeleton_vsize(&inputs, &outputs),
            },
        )
        .expect("the rows assemble");
        // The user's rate rides beside the actual: the 255-sat target
        // at the policy 3 over the transaction's own size, and the
        // remainder as the planning figure against it.
        let target =
            fee_sats_for(DUST_POLICY_RATE_MILLI, view.vsize_unsigned).expect("the target computes");
        match &view.fee {
            FeeFigure::ExactWithTarget {
                actual_sats,
                target_sats,
            } => {
                assert_eq!(*actual_sats, 30_000);
                assert_eq!(*target_sats, target);
            }
            other => panic!("unexpected figure {other:?}"),
        }
        match &view.state {
            BalanceState::Balanced => assert_eq!(target, 30_000),
            BalanceState::Unassigned { sats } => {
                assert_eq!(i128::from(*sats), 30_000 - i128::from(target))
            }
            BalanceState::OverAssigned { sats } => {
                assert_eq!(i128::from(*sats), i128::from(target) - 30_000)
            }
            other => panic!("unexpected state {other:?}"),
        }
        assert_eq!(view.checks.fee_not_excessive, CheckState::Failed);
    }

    /// The excessive-fee guardrail: the threshold is the factor times
    /// the selected-rate estimate, and the sentence names the fee,
    /// the size, and the effective rate. Just under the threshold
    /// passes; one sat above fails.
    #[rstest]
    #[case(2_550, false)]
    #[case(2_551, true)]
    fn the_excessive_fee_threshold_is_the_factor_times_the_estimate(
        #[case] actual_sats: u64,
        #[case] want_excessive: bool,
    ) {
        // The 85 vB draft at the policy rate: the estimate is 255, so
        // the guardrail factor puts the bar at 2,550.
        let warning = excessive_fee_warning(actual_sats, 255, 85);
        assert_eq!(warning.is_some(), want_excessive);
        if let Some(warning) = warning {
            assert_eq!(
                warning,
                format!(
                    "The fee looks excessive: {} sats for 85 vB ({}) - check the amounts.",
                    crate::support::grouped(actual_sats),
                    rate::canonical_rate_text(
                        u64::try_from(
                            u128::from(actual_sats) * u128::from(rate::MILLI_PER_SAT_PER_VBYTE)
                                / 85
                        )
                        .expect("the effective rate fits")
                    )
                )
            );
        }
    }

    /// The coverage row references the TARGET fee of the BASIS: at
    /// the exact basis the transaction's OWN fee (a loaded
    /// transaction covers its own fee by construction - the selected
    /// rate is an editing choice, and the old estimate-based check
    /// red-flagged valid loaded transactions paying below it), at
    /// the estimate basis the fee at the selected rate (a draft
    /// balancing at a fee BELOW the chosen rate fails the row
    /// honestly there: the payments plus the fee at the chosen rate
    /// do not fit).
    #[test]
    fn the_coverage_row_references_the_basis_target_fee() {
        // in 90,000, out 89,910: the actual fee is 90 sats, below the
        // 255-sat estimate at the policy rate over the 85 vB draft.
        let (inputs, outputs) = one_to_one_balance(90_000, 89_910);
        let exact = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact {
                actual_vsize: skeleton_vsize(&inputs, &outputs),
            },
        )
        .expect("the rows assemble");
        // The remainder at the exact basis reads the user's rate: the
        // 90-sat actual against the 3-sat target over the size = the
        // over-assignment the target does not spend.
        match &exact.state {
            BalanceState::OverAssigned { sats } => {
                let target = fee_sats_for(DUST_POLICY_RATE_MILLI, exact.vsize_unsigned)
                    .expect("the target computes");
                assert_eq!(i128::from(*sats), i128::from(target) - i128::from(90));
            }
            other => panic!("unexpected state {other:?}"),
        }
        // The loaded transaction's own truth: its payments cover its
        // own 90-sat fee exactly.
        assert_eq!(exact.checks.payments_and_fee_covered, CheckState::Passed);
        // The same rows at the estimate basis: the row honestly
        // fails at the selected rate (the payments plus the 255-sat
        // estimate exceed the inputs).
        let estimated = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        assert_eq!(
            estimated.checks.payments_and_fee_covered,
            CheckState::Failed
        );
    }

    /// The strip's door at a CHOSEN basis: the target computes at
    /// the rate the caller holds, not the policy rate. The
    /// apply-at-custom-rate defect's draft (one input of 90,000
    /// sats, two P2PKH payments of 70,000 + 20,333: 119 vB): before
    /// the adjustment the outputs exceed the inputs outright (the
    /// deficit 333, the give 345 at 0.1 / 690 at policy); after the
    /// door's 19,988-sat remainder lands, the same draft reads
    /// BALANCED at 0.1 (the actual IS the target) while it stays
    /// over-assigned by 345 at policy -- both exact, so the strip's
    /// rendered basis is the caller's choice, never a hardcoded
    /// policy figure.
    #[test]
    fn the_balance_view_computes_at_the_chosen_fee_basis() {
        let inputs = vec![BalanceInput {
            previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            previous_vout: 0,
            sequence: 0xff_ff_ff_ff,
            value_sats: Some(90_000),
            script_pubkey_hex: String::new(),
            spend_weight_wu: None,
        }];
        let draft = |last_out_sats: u64| {
            vec![
                OutputRow {
                    value_sats: 70_000,
                    destination: DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                    },
                },
                OutputRow {
                    value_sats: last_out_sats,
                    destination: DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                    },
                },
            ]
        };
        let balance_at = |rate_milli: u64, outputs: Vec<OutputRow>| {
            balance_view_typed(
                &inputs.clone(),
                &outputs,
                "Mainnet",
                rate_milli,
                FeeBasis::Estimated,
            )
            .expect("the rows assemble")
        };
        // Before the adjustment the outputs exceed the inputs: the
        // DEFICIT names the outright gap, the figure stays the
        // estimate (never a negative fee, never "Fee:"), and the
        // rows' give aims at the target (deficit + fee).
        let at_chosen = balance_at(100, draft(20_333));
        assert_eq!(at_chosen.state, BalanceState::Deficit { sats: 333 });
        assert_eq!(at_chosen.fee, FeeFigure::Estimated { fee_sats: 12 });
        let at_policy = balance_at(DUST_POLICY_RATE_MILLI, draft(20_333));
        assert_eq!(at_policy.state, BalanceState::Deficit { sats: 333 });
        assert_eq!(at_policy.fee, FeeFigure::Estimated { fee_sats: 357 });
        // After the door's remainder lands (90,000 - 70,000 - 12):
        // balanced at the chosen basis (the actual IS the target),
        // still short of the policy target.
        let at_chosen = balance_at(100, draft(19_988));
        assert_eq!(at_chosen.fee, FeeFigure::Exact { fee_sats: 12 });
        assert_eq!(at_chosen.state, BalanceState::Balanced);
        let at_policy = balance_at(DUST_POLICY_RATE_MILLI, draft(19_988));
        assert_eq!(
            at_policy.fee,
            FeeFigure::ExactWithTarget {
                actual_sats: 12,
                target_sats: 357
            }
        );
        assert_eq!(at_policy.state, BalanceState::OverAssigned { sats: 345 });
    }

    #[test]
    fn a_draft_that_cannot_assemble_is_an_unknown_state() {
        let (mut inputs, outputs) = one_to_one_balance(90_000, 89_000);
        // A txid no transaction can name: the assembly refuses, and the
        // strip reads that as an unknown remainder, never a fabricated
        // number.
        inputs[0].previous_txid = "not-a-txid".into();
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("an unbuildable draft is a state, not an error");
        assert!(matches!(view.state, BalanceState::Unknown { .. }));
    }

    #[test]
    fn selected_rate_leaves_only_dust() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_000);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            5_000,
        )
        .unwrap();
        let texts = change_editor_texts(&plan);
        assert!(!texts.confirm_enabled);
        assert_eq!(
            plan,
            ChangePlan::Dust {
                change_sats: 405,
                minimal_non_dust_sats: 910
            }
        );
        assert_eq!(texts.amount_sats, Some(405));
        assert!(texts.note.contains("405 sats) would be dust"));
    }

    #[test]
    fn the_change_plan_addable_case_names_the_fee_including_the_output() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_000);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect("the address decodes");
        match plan {
            ChangePlan::Addable {
                change_sats,
                remainder_before_sats,
                estimated_fee_sats,
                estimated_fee_delta_sats,
                vsize_with_change,
                fee_rate_milli,
            } => {
                assert_eq!(fee_rate_milli, DUST_POLICY_RATE_MILLI);
                assert!(
                    vsize_with_change > {
                        let (balance_in, balance_out) = one_to_one_balance(90_000, 89_000);
                        balance_view_typed(
                            &balance_in,
                            &balance_out,
                            "Mainnet",
                            DUST_POLICY_RATE_MILLI,
                            FeeBasis::Estimated,
                        )
                        .expect("assembles")
                        .vsize_unsigned
                    }
                );
                assert_eq!(change_sats, 90_000 - 89_000 - estimated_fee_sats);
                assert_eq!(
                    estimated_fee_sats,
                    DUST_POLICY_SAT_PER_VBYTE * vsize_with_change
                );
                // The strip's own reconciliation: the remainder before
                // the change is the draft's in-minus-out minus the fee
                // over the draft's size, and the delta is the fee the
                // change output adds.
                let fee_before = DUST_POLICY_SAT_PER_VBYTE * {
                    let (balance_in, balance_out) = one_to_one_balance(90_000, 89_000);
                    balance_view_typed(
                        &balance_in,
                        &balance_out,
                        "Mainnet",
                        DUST_POLICY_RATE_MILLI,
                        FeeBasis::Estimated,
                    )
                    .expect("assembles")
                    .vsize_unsigned
                };
                assert_eq!(remainder_before_sats, 90_000 - 89_000 - fee_before);
                assert_eq!(estimated_fee_delta_sats, estimated_fee_sats - fee_before);
                assert_eq!(
                    remainder_before_sats - estimated_fee_delta_sats,
                    change_sats,
                    "before + delta = fee including change reconciles"
                );
                assert!(change_sats > 0);
            }
            other => panic!("expected addable, got {other:?}"),
        }
    }

    #[test]
    fn a_remainder_below_the_fee_refuses_the_change_without_an_error() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_950);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect("the address decodes");
        match plan {
            ChangePlan::FeeExceedsRemainder {
                remainder_sats,
                estimated_fee_sats,
            } => {
                assert_eq!(remainder_sats, 50);
                assert!(estimated_fee_sats > remainder_sats);
            }
            other => panic!("expected fee-exceeds-remainder, got {other:?}"),
        }
    }

    #[test]
    fn a_dusty_change_amount_is_classified_dust() {
        // A remainder above the estimated fee but far below the P2PKH
        // dust threshold (546 sats): the change would be dust.
        let (inputs, outputs) = one_to_one_draft(90_000, 89_550);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect("the address decodes");
        match plan {
            ChangePlan::Dust {
                change_sats,
                minimal_non_dust_sats,
            } => {
                assert_eq!(change_sats, 450 - DUST_POLICY_SAT_PER_VBYTE * 119);
                assert!(change_sats > 0);
                assert!(change_sats < minimal_non_dust_sats);
            }
            other => panic!("expected dust, got {other:?}"),
        }
    }

    #[test]
    fn a_change_address_off_the_selected_profile_is_refused() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_000);
        // A testnet address under the Mainnet profile: the decode must
        // refuse, never silently pay a foreign address.
        let error = change_plan_typed(
            &inputs,
            &outputs,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect_err("a foreign-profile address is refused");
        assert!(error.detail.contains("address"));
    }

    // --- over-assigned suggestions: the panel's math (the shortfall
    // is one number; each Address output is one alternative) --------

    /// The suggestions draft: the one-to-one fixture's input, plus
    /// any outputs. The address is the same committed mainnet P2PKH
    /// vector's form the balance fixtures use.
    fn suggestion_outputs(values: &[u64]) -> Vec<OutputRow> {
        values
            .iter()
            .map(|value_sats| OutputRow {
                value_sats: *value_sats,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                },
            })
            .collect()
    }

    fn suggestion_draft(in_sats: u64, out_values: &[u64]) -> (Vec<BalanceInput>, Vec<OutputRow>) {
        let (inputs, _) = one_to_one_balance(in_sats, 0);
        (inputs, suggestion_outputs(out_values))
    }

    /// The CompactSize boundary: removing output 253 shrinks the
    /// serialized output COUNT from 3 bytes to 1, and the removal's
    /// fee reads the transaction WITHOUT the output for real (its
    /// own vsize), so the smaller fee is exact: the reviewer's
    /// scenario (one input, 252 small payments + the final one at
    /// the cap rate) leaves NO shortfall after the removal (a buggy
    /// subtraction of only the output's bytes overstated the fee by
    /// 6 sats and showed a phantom 6-sat shortfall).
    #[test]
    fn the_last_output_removal_reads_the_real_size_across_the_compact_size_boundary() {
        let mut values = vec![1_000u64; 252];
        values.push(30_000);
        let (inputs, outputs) = suggestion_draft(277_857, &values);
        let view = balance_view_typed(&inputs, &outputs, "Mainnet", 3_000, FeeBasis::Estimated)
            .expect("the draft assembles");
        let SuggestionSurface::Reduce {
            last_output,
            shortfall_sats: _,
            rows: _,
            route: _,
        } = &view.suggestion
        else {
            panic!("expected the reduce surface, got {:?}", view.suggestion);
        };
        // The removal covers everything exactly: no end-state card
        // (the buggy path showed PaymentsExceedInputs { 6 }).
        assert_eq!(*last_output, None);
    }

    /// The suggestion tests' seam over the folded snapshot: the door
    /// at the estimate basis, the state's shortfall and the Reduce
    /// surface's rows, route, and end-state destructured (the drafts
    /// here are all over-assigned).
    #[allow(clippy::type_complexity)]
    fn over_assign_surface(
        inputs: &[BalanceInput],
        outputs: &[OutputRow],
        rate_milli: u64,
    ) -> (
        u64,
        Vec<OverAssignRow>,
        OverAssignRoute,
        Option<LastOutputAdjustment>,
        BalanceView,
    ) {
        let view = balance_view_typed(inputs, outputs, "Mainnet", rate_milli, FeeBasis::Estimated)
            .expect("the draft is over-assigned at this basis");
        let (give, rows, route, last_output) = match &view.suggestion {
            SuggestionSurface::Reduce {
                shortfall_sats,
                rows,
                route,
                last_output,
            } => (
                *shortfall_sats,
                rows.clone(),
                route.clone(),
                last_output.clone(),
            ),
            SuggestionSurface::Assign {
                remainder_sats: _,
                rows: _,
            }
            | SuggestionSurface::NoReductions
            | SuggestionSurface::NotKnown => {
                panic!("expected the reduce surface")
            }
        };
        (give, rows, route, last_output, view)
    }

    /// The door's numbers on a single-output over-assigned draft: the
    /// give is the outputs plus the fee above the inputs, the row's
    /// proposal subtracts it exactly, the recomputed fee/size are the
    /// draft's own (a value edit changes no size), and the route is
    /// the rows-alone surface. The fee figure carries the ACTUAL
    /// (inputs minus outputs, 200) beside the diverging target (255).
    #[test]
    fn a_single_payment_that_can_cover_the_shortfall_gets_one_adjustable_row() {
        let (inputs, outputs) = suggestion_draft(90_000, &[89_800]);
        let (shortfall, rows, route, _, view) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        let fee = DUST_POLICY_SAT_PER_VBYTE * view.vsize_unsigned;
        assert_eq!(
            view.fee,
            FeeFigure::ExactWithTarget {
                actual_sats: 200,
                target_sats: fee
            }
        );
        assert_eq!(shortfall, 89_800 + fee - 90_000);
        assert_eq!(route, OverAssignRoute::Single, "the row alone covers");
        let [row] = &rows[..] else {
            panic!("expected exactly one Address row, got {rows:?}");
        };
        assert_eq!(row.index, 0);
        assert_eq!(row.current_sats, 89_800);
        assert_eq!(row.proposed_sats, 89_800 - shortfall);
        assert!(row.adjustable, "a real proposal stays above dust");
        assert_eq!(row.max_give_sats, 89_800 - fixture_floor());
    }

    /// The fixture address's dust floor through the engine (the
    /// provenance law: the engine's own value, never a hand
    /// constant).
    fn minimal_p2pkh_floor() -> u64 {
        ScriptBuf::from_hex("76a91411223344556677889900aabbccddeeff0011223388")
            .expect("a 25-byte P2PKH script")
            .minimal_non_dust()
            .to_sat()
    }

    /// The exact-dust boundary: a proposal landing EXACTLY at the
    /// script's minimal non-dust value still applies (the engine's
    /// policy: value >= minimal_non_dust is not dust); one sat below
    /// is refused. The expectations derive from the engine's own
    /// `minimal_non_dust` (the provenance law), not a hand constant.
    #[test]
    fn the_dust_boundary_sits_at_the_scripts_minimal_non_dust_value() {
        let minimal = minimal_p2pkh_floor();
        let script = ScriptBuf::from_hex("76a91411223344556677889900aabbccddeeff0011223388")
            .expect("a 25-byte P2PKH script");
        // At the floor: applies.
        let row = reduction_row(0, minimal + 1_000, 1_000, &script);
        assert_eq!(row.proposed_sats, minimal);
        assert!(row.adjustable);
        // One sat below the floor: the honest cannot-give line (the
        // payment still has something to give, just not enough).
        let row = reduction_row(0, minimal + 999, 1_000, &script);
        assert_eq!(row.current_sats, minimal + 999);
        assert!(!row.adjustable);
        assert_eq!(row.max_give_sats, 999);
        // The shortfall exactly equal to the amount: the result is
        // zero, which is dust (never a valid payment).
        let row = reduction_row(0, 1_000, 1_000, &script);
        assert!(!row.adjustable);
        // The shortfall above the amount: the identity's value is
        // negative, the proposal clamps to 0 and never renders, and
        // the max-give clamp holds.
        let row = reduction_row(0, 500, 1_000, &script);
        assert_eq!(row.proposed_sats, 0);
        assert!(!row.adjustable);
        assert!(row.max_give_sats < 500);
    }

    /// An output already at or below its own dust floor is its own
    /// honest case, distinct from a merely cannot-cover: its
    /// max-give clamps to 0 (it can give NOTHING), while a larger
    /// payment that cannot cover the whole shortfall still names a
    /// positive maximum. Both are non-adjustable; the UI's two lines
    /// branch on exactly this.
    #[test]
    fn an_already_dust_output_clamps_to_zero_max_give_distinct_from_cannot_cover() {
        let script = ScriptBuf::from_hex("76a91411223344556677889900aabbccddeeff0011223388")
            .expect("a 25-byte P2PKH script");
        let minimal = minimal_p2pkh_floor();
        // At the floor: nothing to give.
        let row = reduction_row(0, minimal, 1, &script);
        assert!(!row.adjustable);
        assert_eq!(row.max_give_sats, 0);
        // Below the floor: the same clamp.
        let row = reduction_row(0, minimal - 1, 1, &script);
        assert!(!row.adjustable);
        assert_eq!(row.max_give_sats, 0);
        // Above the floor but short of the shortfall: a positive
        // maximum, the honest "at most N sats" figure.
        let row = reduction_row(0, minimal + 400, 1_000, &script);
        assert!(!row.adjustable);
        assert_eq!(row.max_give_sats, 400);
    }

    /// The identity the whole reduction surface stands on: subtracting
    /// the shortfall from output K IS setting K to
    /// `inputs - all other outputs - fee`.
    ///
    /// Algebra: `proposed_K = current_K - shortfall` and
    /// `shortfall = (sum of outputs + fee) - inputs`, so
    /// `proposed_K = current_K - sum(outputs) - fee + inputs`
    /// `= inputs - (sum(outputs) - current_K) - fee`
    /// `= inputs - all other outputs - fee`.
    /// The test proves it numerically on the door's own view: the
    /// row's proposal for the LAST payment equals the inputs minus
    /// the other payments minus the door's own fee figure, exactly.
    #[test]
    fn the_proposed_amount_is_the_inputs_minus_everything_else() {
        let outputs = suggestion_outputs(&[80_000, 15_000]);
        let (inputs, _) = one_to_one_balance(90_000, 0);
        let (shortfall, rows, _, _, view) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        // The draft's outputs exceed its inputs, so the state is the
        // deficit and the rate fee rides the give: fee = give minus
        // the outright gap.
        let deficit = match view.state {
            BalanceState::Deficit { sats } => sats,
            other => panic!("expected the deficit, got {other:?}"),
        };
        let fee = shortfall - deficit;
        let last = rows.last().expect("the Address row exists");
        // The shortfall form: current minus shortfall...
        assert_eq!(shortfall, 80_000 + 15_000 + fee - 90_000);
        assert_eq!(last.proposed_sats, 15_000 - shortfall);
        // ...is the remainder form: inputs minus the others minus the
        // fee. One number, two readings.
        assert_eq!(last.proposed_sats, 90_000 - 80_000 - fee);
    }

    /// Multiple outputs: EVERY output is its own row (the same
    /// shortfall subtracted from each), transaction order is kept,
    /// and no kind is skipped (the user's order: the OP_RETURN and
    /// the raw script carry rows like the Address payments; their
    /// dust floors come from their own scripts).
    #[test]
    fn every_output_is_one_row_in_transaction_order() {
        let mut outputs = suggestion_outputs(&[60_000, 45_000]);
        outputs.push(OutputRow {
            value_sats: 0,
            destination: DestinationSpec::OpReturn {
                data_hex: "616e76696c".into(),
            },
        });
        outputs.push(OutputRow {
            value_sats: 3_000,
            destination: DestinationSpec::RawScript {
                script_pubkey_hex: "51".into(),
            },
        });
        let (inputs, _) = one_to_one_balance(90_000, 0);
        let (shortfall, rows, route, _, _) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        assert_eq!(rows.len(), 4, "every output, no kind skipped");
        assert_eq!(route, OverAssignRoute::Single);
        for (position, row) in rows.iter().enumerate() {
            assert_eq!(
                row.index,
                u64::try_from(position).expect("the row count fits"),
                "transaction order"
            );
        }
        assert_eq!(rows[0].current_sats, 60_000);
        assert_eq!(rows[1].current_sats, 45_000);
        assert_eq!(rows[2].current_sats, 0);
        assert_eq!(rows[3].current_sats, 3_000);
        // The zero-value OP_RETURN has nothing to give; the raw
        // script gives up to its own floor.
        assert!(!rows[2].adjustable && rows[2].max_give_sats == 0);
        assert_eq!(rows[0].proposed_sats, 60_000 - shortfall);
        assert_eq!(rows[1].proposed_sats, 45_000 - shortfall);
        // The explicit subtraction figure: what Adjust removes.
        assert_eq!(rows[0].subtract_sats, shortfall);
        assert_eq!(
            rows[3].current_sats - rows[3].proposed_sats,
            rows[3].subtract_sats
        );
        assert!(rows[0].adjustable && rows[1].adjustable);
    }

    /// The fixture address's script, decoded through the same seam
    /// the build uses (the provenance law: the engine's own value,
    /// never a hand constant).
    fn fixture_script_pubkey() -> ScriptBuf {
        let profile = crate::profile::parse_profile("Mainnet").expect("the shipped profile");
        anvil_keys::address::decode_address("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", profile)
            .expect("the fixture address decodes")
            .to_address()
            .script_pubkey()
    }

    /// The fixture address's script's own dust floor.
    fn fixture_floor() -> u64 {
        fixture_script_pubkey().minimal_non_dust().to_sat()
    }

    /// The fixture output's serialized size: the figure the removal
    /// decision reads (the size drop when the last output leaves).
    /// The value field is a fixed 8 bytes whatever the amount, so
    /// the zero-value encoding carries the size.
    fn fixture_output_vbytes() -> u64 {
        widen(
            bitcoin::consensus::serialize(&bitcoin::TxOut {
                value: Amount::ZERO,
                script_pubkey: fixture_script_pubkey(),
            })
            .len(),
        )
    }

    /// The combined-plans case: no single payment covers the
    /// shortfall (each alone would fall below dust), but the two
    /// together do. The door proposes ranked plans whose reductions
    /// each sum to exactly the shortfall, computed against each
    /// output's actual script floor (the fixture address's
    /// minimal-non-dust value, per the provenance law).
    #[test]
    fn the_door_proposes_combined_plans_when_no_single_payment_covers() {
        let minimal = fixture_floor();
        let outputs = suggestion_outputs(&[50_000, 40_000]);
        let (inputs, _) = one_to_one_balance(10_000, 0);
        let (shortfall, rows, route, _, _) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        let capacity_first = 50_000 - minimal;
        let capacity_second = 40_000 - minimal;
        assert!(capacity_first < shortfall, "no single payment covers");
        assert!(capacity_second < shortfall, "no single payment covers");
        // Every row is present and every row is honest: no single one
        // can give the full shortfall (that is the plans state's own
        // premise).
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| !row.adjustable));
        let OverAssignRoute::Plans { plans } = &route else {
            panic!("expected the combined-plans route, got {route:?}");
        };
        assert_eq!(plans.len(), 2, "one plan per starting payment");
        // The rank: the plan whose largest single cut is smaller
        // wins. Starting at the second output gives it the full
        // {capacity_second} cut while the first tops up; starting at
        // the first gives it the larger {capacity_first} cut.
        let cuts_of = |plan: &ReductionPlan| -> Vec<u64> {
            plan.steps
                .iter()
                .map(|step| step.current_sats - step.proposed_sats)
                .collect()
        };
        let max_cut =
            |plan: &ReductionPlan| -> u64 { *cuts_of(plan).iter().max().expect("steps exist") };
        assert!(max_cut(&plans[0]) <= max_cut(&plans[1]));
        for plan in plans {
            // Every plan covers the FULL shortfall and never drops a
            // payment below the dust floor.
            let total: u64 = plan
                .steps
                .iter()
                .map(|step| step.current_sats - step.proposed_sats)
                .sum();
            assert_eq!(total, shortfall);
            for step in &plan.steps {
                assert!(step.proposed_sats >= minimal);
            }
        }
        // The two plans are the two starting points' exact steps.
        let steps: Vec<Vec<(u64, u64)>> = plans
            .iter()
            .map(|plan| {
                plan.steps
                    .iter()
                    .map(|step| (step.index, step.proposed_sats))
                    .collect()
            })
            .collect();
        assert!(steps.contains(&vec![
            (0, 50_000 - capacity_first),
            (1, 40_000 - (shortfall - capacity_first))
        ]));
        assert!(steps.contains(&vec![
            (0, 50_000 - (shortfall - capacity_second)),
            (1, 40_000 - capacity_second)
        ]));
    }

    /// The insufficient case: even reducing every eligible payment
    /// to its dust floor cannot cover the shortfall, so the door
    /// names the uncovered remainder (what another input must
    /// supply) instead of proposing plans. The last payment (the
    /// 200-sat output, already below the floor) is dust-bound at
    /// exactly 0: it can give nothing.
    #[test]
    fn the_door_names_the_add_input_state_when_capacity_cannot_cover() {
        let minimal = fixture_floor();
        // 100 sats of inputs against 900 + fee of outputs: the only
        // capacity is the first payment's 700 - floor; the second
        // payment is already below the floor.
        let outputs = suggestion_outputs(&[700, 200]);
        let (inputs, _) = one_to_one_balance(100, 0);
        let (shortfall, rows, route, last_output, view) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        assert!(shortfall > 700);
        assert_eq!(rows.len(), 2, "one row per Address output, always");
        assert!(rows.iter().all(|row| !row.adjustable));
        let OverAssignRoute::NeedsInput { uncovered_sats } = &route else {
            panic!("expected the add-input route, got {route:?}");
        };
        assert_eq!(*uncovered_sats, shortfall - (700 - minimal));
        // The last output's decision: the remainder is negative (the
        // first payment plus the fee already exceed the input), and
        // the removal still leaves a shortfall (the payments alone
        // plus the smaller fee exceed the 100-sat input): the honest
        // end, the uncovered figure from the door's own figures.
        let fee_without_last =
            DUST_POLICY_SAT_PER_VBYTE * (view.vsize_unsigned - fixture_output_vbytes());
        assert_eq!(
            last_output,
            Some(plans::LastOutputAdjustment::PaymentsExceedInputs {
                uncovered_sats: 700 + fee_without_last - 100
            })
        );
    }

    /// The dust remainder whose removal balances: the input is
    /// exactly the surviving payment plus the SMALLER fee, so the
    /// change output is dust and dropping it lands the draft at
    /// zero. The one-press removal card is gone (every output is
    /// directly adjustable now), so the door carries NO end-state
    /// card here: the last row's own honest line is the story.
    #[test]
    fn the_balancing_removal_is_no_end_state_card() {
        let outputs = suggestion_outputs(&[80_000, 1_000]);
        let (inputs, _) = one_to_one_balance(80_255, 0);
        let (shortfall, rows, _, last_output, view) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        // The premises, pinned from the view's own figures: the
        // shortfall at the chosen basis, and the input being exactly
        // the surviving payment plus the removal's smaller fee.
        let fee = DUST_POLICY_SAT_PER_VBYTE * view.vsize_unsigned;
        let fee_without_last =
            DUST_POLICY_SAT_PER_VBYTE * (view.vsize_unsigned - fixture_output_vbytes());
        assert_eq!(shortfall, 80_000 + 1_000 + fee - 80_255);
        assert_eq!(80_255, 80_000 + fee_without_last);
        // The last row cannot give (its proposal is the negative
        // remainder), and the door names no end state.
        let last = rows.last().expect("the Address row exists");
        assert!(!last.adjustable);
        assert_eq!(last_output, None);
    }

    /// A draft whose ONLY output is an OP_RETURN (never an Address
    /// payment) still lands on the Single route: EVERY output is a
    /// row (the user's order), and the data output's own dust floor
    /// is zero (provably unspendable), so it carries the whole
    /// shortfall alone.
    #[test]
    fn a_data_only_draft_still_rows_its_output_and_balances_on_one_row() {
        let outputs = vec![OutputRow {
            value_sats: 89_990,
            destination: DestinationSpec::OpReturn {
                data_hex: "616e76696c".into(),
            },
        }];
        let (inputs, _) = one_to_one_balance(90_000, 0);
        let (shortfall, rows, route, last_output, _) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        assert_eq!(route, OverAssignRoute::Single);
        assert_eq!(rows.len(), 1, "every output is a row");
        let row = &rows[0];
        assert_eq!(row.index, 0);
        assert!(row.adjustable, "the data output's floor is zero");
        assert_eq!(row.max_give_sats, 89_990);
        assert_eq!(row.current_sats - row.proposed_sats, shortfall);
        assert_eq!(last_output, None);
    }

    /// A balanced draft reads the quiet no-reductions surface;
    /// an unassigned one reads the ASSIGN surface (the mirror of
    /// the reductions): one row per amount-carrying output, each
    /// proposing to absorb the whole remainder at the selected
    /// rate. The balanced case spends the input minus the door's
    /// own estimated fee (the figure read from the first view).
    #[test]

    fn a_balanced_draft_reads_no_reductions_and_an_unassigned_one_the_assign_surface() {
        let (inputs, outputs) = suggestion_draft(90_000, &[70_000]);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the draft assembles");
        assert!(matches!(view.state, BalanceState::Unassigned { .. }));
        // The unassigned draft proposes the assign rows: the one
        // payment absorbs the whole remainder.
        match &view.suggestion {
            SuggestionSurface::Assign {
                remainder_sats,
                rows,
            } => {
                assert_eq!(rows.len(), 1, "the single payment is a row");
                let row = &rows[0];
                assert_eq!(row.index, 0);
                assert_eq!(row.current_sats, 70_000);
                assert_eq!(
                    i128::from(row.proposed_sats),
                    i128::from(row.current_sats) + i128::from(*remainder_sats)
                );
            }
            other => panic!("expected the assign surface, got {other:?}"),
        }
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Passed);
        // The target fee drives the remainder: the actual (inputs
        // minus outputs, 20,000) renders beside it when they diverge.
        let fee = match view.fee {
            FeeFigure::ExactWithTarget {
                actual_sats: _,
                target_sats,
            } => target_sats,
            other => panic!("expected the actual-plus-target figure, got {other:?}"),
        };
        let (inputs, outputs) = suggestion_draft(90_000, &[90_000 - fee]);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the draft assembles");
        assert_eq!(view.state, BalanceState::Balanced);
        assert_eq!(view.suggestion, SuggestionSurface::NoReductions);
    }

    /// The PSBT wrap: the built hex wraps into a Base64 PSBT that
    /// parses back and decodes to the same transaction (the BIP 174
    /// creator form: the maps empty, the tx global only).
    #[test]
    fn unsigned_tx_wraps_into_a_parsing_psbt() {
        let (_, outputs) = suggestion_draft(90_000, &[70_000, 19_000]);
        let inputs = vec![InputRow {
            previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            previous_vout: 0,
            value_sats: 90_000,
            script_pubkey_hex: "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac".to_string(),
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
            sequence: 4294967295,
        }];
        let view = build_tx_typed(&BuildArgs {
            inputs,
            outputs,
            version: 2,
            locktime: 0,
            profile_id: "Mainnet".to_string(),
        })
        .expect("the draft builds");
        let psbt = unsigned_tx_psbt_base64(&view.unsigned_tx_hex).expect("the psbt wraps");
        let parsed = anvil_psbt::parse_base64(&psbt).expect("the psbt parses");
        let round_hex = bitcoin::consensus::serialize(&parsed.unsigned_tx).to_lower_hex_string();
        assert_eq!(round_hex, view.unsigned_tx_hex);
    }

    /// The per-row footprints: an input row's 41-byte skeleton =
    /// 164 wu = 41 vB; a P2PKH output row = 34 bytes = 136 wu = 34
    /// vB; a P2PKH output's spend cost rides the same varint rule at
    /// the bigger scripts (a 300-byte script adds the 3-byte
    /// prefix); and a segwit input's witness weight rides its class
    /// canonical.
    #[test]
    fn row_footprints_carry_their_own_bytes() {
        let (inputs, outputs) = suggestion_draft(90_000, &[70_000, 19_000]);
        assert_eq!(input_row_weight_wu(&inputs[0]), 164);
        assert_eq!(
            output_row_weight_wu(
                &outputs[0],
                crate::profile::parse_profile("Mainnet").expect("the mainnet profile parses")
            ),
            Some(136)
        );
    }

    /// The section split: each side's size carries its own rows'
    /// footprint exactly (the script-less rows = the whole bytes: 1
    /// input of 41 bytes = 164 wu = 41 vB, 2 P2PKH outputs of 34
    /// bytes = 272 wu = 68 vB), and the sections plus the 10-vB
    /// base reconcile with the whole skeleton's vsize.
    #[test]
    fn section_vbytes_split_the_skeleton_by_side() {
        let (inputs, outputs) = suggestion_draft(90_000, &[70_000, 19_000]);
        let (in_vb, out_vb) = section_vbytes(
            &inputs,
            &outputs,
            crate::profile::parse_profile("Mainnet").expect("the mainnet profile parses"),
        )
        .expect("the sections compute");
        assert_eq!(in_vb, 41, "one 41-byte input = 164 wu exactly");
        assert_eq!(out_vb, 68, "two 34-byte P2PKH outputs = 272 wu exactly");
        // The reconciliation: the sections + the 10-vB base = the
        // skeleton's own vsize.
        let skeleton = skeleton_vsize(&inputs, &outputs);
        assert_eq!(in_vb + out_vb, skeleton - 10);
    }

    /// The assign rows' identity: each proposal sets its row to
    /// `inputs - all other outputs - target fee` (the remainder
    /// semantic), so applying any single row balances the draft;
    /// and the OP_RETURN's zero-value row never proposes (a data
    /// output carries no amount to raise).
    #[test]
    fn assign_rows_propose_the_balanced_amount_and_skip_the_data_output() {
        let outputs = vec![
            OutputRow {
                value_sats: 70_000,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                },
            },
            OutputRow {
                value_sats: 0,
                destination: DestinationSpec::OpReturn {
                    data_hex: "48656c6c6f".into(),
                },
            },
            OutputRow {
                value_sats: 19_000,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                },
            },
        ];
        let (inputs, _) = one_to_one_balance(90_000, 0);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the draft assembles");
        let (remainder_sats, rows) = match (&view.state, &view.suggestion) {
            (
                BalanceState::Unassigned { sats },
                SuggestionSurface::Assign {
                    remainder_sats: _,
                    rows,
                },
            ) => (*sats, rows),
            other => panic!("expected the unassigned assign surface, got {other:?}"),
        };
        // The data output never proposes; the two payments do.
        assert_eq!(rows.len(), 2, "the OP_RETURN is not a row");
        assert_eq!(rows[0].index, 0);
        assert_eq!(rows[0].current_sats, 70_000);
        assert_eq!(rows[1].index, 2);
        assert_eq!(rows[1].current_sats, 19_000);
        // The identity: the proposal = the inputs - the other output
        // - the target fee, which is the current plus the remainder.
        let target = match view.fee {
            FeeFigure::ExactWithTarget {
                actual_sats: _,
                target_sats,
            } => target_sats,
            other => panic!("expected the actual-plus-target figure, got {other:?}"),
        };
        for row in rows.iter() {
            let others: u64 = outputs
                .iter()
                .enumerate()
                .filter(|(other_at, _)| *other_at != row.index as usize)
                .map(|(_, output)| output.value_sats)
                .sum();
            let identity = i128::from(90_000u64) - i128::from(others) - i128::from(target);
            assert_eq!(i128::from(row.proposed_sats), identity);
            assert_eq!(row.add_sats, remainder_sats);
        }
    }

    /// A draft that cannot assemble (a bad txid) reads the unknown
    /// state with no suggestion surface and no figures, never a
    /// fabricated view.
    #[test]
    fn an_unassemblable_draft_reads_unknown_without_a_suggestion_surface() {
        let (mut inputs, outputs) = suggestion_draft(90_000, &[70_000]);
        inputs[0].previous_txid = "not-a-txid".into();
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("an unbuildable draft is a state, not an error");
        assert!(matches!(view.state, BalanceState::Unknown { .. }));
        assert_eq!(view.fee, FeeFigure::Absent);
        assert_eq!(view.suggestion, SuggestionSurface::NotKnown);
        assert_eq!(
            view.checks.outputs_meet_dust_limits,
            CheckState::NotYetKnown
        );
    }

    /// The secp256k1 generator point (the repo's standard key
    /// fixture): a 1-of-1 multisig output over it scripts 37 bytes,
    /// which sizes the rate-table draft to exactly 97 vbytes.
    fn generator_pubkey_hex() -> String {
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()
    }

    /// The rate-table fixture shape: one input of 10,000 sats against
    /// one 1-of-1 multisig payment of 29,854 sats. The payment exceeds
    /// the input by 19,854 sats, and the draft's unsigned size is 97
    /// vbytes, so the shortfall at rate r is 19,854 + 97 r exactly.
    fn rate_table_draft() -> (Vec<BalanceInput>, Vec<OutputRow>) {
        let (inputs, _) = one_to_one_balance(10_000, 0);
        let outputs = vec![OutputRow {
            value_sats: 29_854,
            destination: DestinationSpec::Multisig {
                required: 1,
                pubkey_hexes: vec![generator_pubkey_hex()],
            },
        }];
        (inputs, outputs)
    }

    /// The linear table on the fixture shape: the chosen rate moves
    /// the give linearly (deficit 19,854 + fee ceil(r x 97)), exact
    /// to the sat; the rates arrive on the milli basis:
    /// 1,000 -> 97/19,951, 3,000 -> 291/20,145, 5,000 -> 485/20,339,
    /// 10,000 -> 970/20,824.
    #[rstest]
    #[case(1_000, 97, 19_951)]
    #[case(3_000, 291, 20_145)]
    #[case(5_000, 485, 20_339)]
    #[case(10_000, 970, 20_824)]
    fn the_rate_table_moves_fee_and_shortfall_linearly(
        #[case] rate_milli: u64,
        #[case] want_fee: u64,
        #[case] want_shortfall: u64,
    ) {
        let (inputs, outputs) = rate_table_draft();
        let (shortfall, _, _, _, view) = over_assign_surface(&inputs, &outputs, rate_milli);
        // The draft's outputs exceed its inputs, so the state is the
        // deficit, the figure stays the estimate (the target the
        // give aims at), and the give carries the rate: deficit
        // 19,854 plus fee ceil(r x 97).
        assert_eq!(view.fee, FeeFigure::Estimated { fee_sats: want_fee });
        assert_eq!(view.state, BalanceState::Deficit { sats: 19_854 });
        assert_eq!(view.vsize_unsigned, 97);
        assert_eq!(shortfall, 19_854 + want_fee);
        assert_eq!(shortfall, want_shortfall);
    }

    /// The disappearance boundary, exact on the fixture shape: the
    /// payment of 97 sats against inputs of 194 and 195 makes the
    /// shortfall at rate 1 hit exactly 0 and -1, the SAME no-reductions
    /// route (a zero and a negative shortfall are both vanished); the
    /// door's figures stay the fee and size at rate 1.
    #[rstest]
    #[case(194)]
    #[case(195)]
    fn the_shortfall_disappears_at_the_low_rate_boundary(#[case] input_sats: u64) {
        let outputs = vec![OutputRow {
            value_sats: 97,
            destination: DestinationSpec::Multisig {
                required: 1,
                pubkey_hexes: vec![generator_pubkey_hex()],
            },
        }];
        let (inputs, _) = one_to_one_balance(input_sats, 0);
        // The premise: over-assigned at the policy rate (the strip's
        // state that opens the panel).
        let (policy_shortfall, _, policy_route, _, _) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        assert_eq!(
            policy_route,
            OverAssignRoute::NeedsInput {
                uncovered_sats: policy_shortfall
            }
        );
        let view = balance_view_typed(&inputs, &outputs, "Mainnet", 1_000, FeeBasis::Estimated)
            .expect("rate 1 is inside the bounds");
        // The ACTUAL fee is known (inputs minus outputs) and the rate
        // target (97) either lands on it or below it: the actual
        // renders, with the target beside it only when they diverge.
        if input_sats == 194 {
            assert_eq!(view.fee, FeeFigure::Exact { fee_sats: 97 });
        } else {
            assert_eq!(
                view.fee,
                FeeFigure::ExactWithTarget {
                    actual_sats: 98,
                    target_sats: 97
                }
            );
        }
        assert_eq!(view.vsize_unsigned, 97);
        // The surface rides the state: the balanced draft needs
        // nothing; the unassigned one proposes the assign rows.
        match &view.state {
            BalanceState::Balanced => {
                assert_eq!(view.suggestion, SuggestionSurface::NoReductions);
            }
            BalanceState::Unassigned { sats } => match &view.suggestion {
                SuggestionSurface::Assign {
                    remainder_sats,
                    rows,
                } => {
                    assert_eq!(remainder_sats, sats);
                    assert_eq!(rows.len(), 1, "the single payment is a row");
                    assert_eq!(rows[0].index, 0);
                }
                other => panic!("unexpected surface {other:?}"),
            },
            other => panic!("unexpected state {other:?}"),
        }
        assert!(
            matches!(view.state, BalanceState::Balanced)
                || matches!(view.state, BalanceState::Unassigned { .. }),
            "a zero and a negative shortfall are both vanished"
        );
    }

    /// One sat above the boundary: the shortfall at rate 1 is exactly
    /// 1, the draft still needs reducing (the add-input state, the
    /// uncovered remainder naming the sat).
    #[test]
    fn one_sat_above_the_boundary_still_needs_reducing() {
        let outputs = vec![OutputRow {
            value_sats: 97,
            destination: DestinationSpec::Multisig {
                required: 1,
                pubkey_hexes: vec![generator_pubkey_hex()],
            },
        }];
        let (inputs, _) = one_to_one_balance(193, 0);
        let (shortfall, _, route, _, _) = over_assign_surface(&inputs, &outputs, 1_000);
        assert_eq!(shortfall, 1);
        assert_eq!(route, OverAssignRoute::NeedsInput { uncovered_sats: 1 });
    }

    /// The invalidation rule at the arithmetic's level: plans are
    /// proposals at a rate, and a plan generated at one rate is
    /// never among the plans the door proposes at another (the
    /// proposals move with the fee basis). The UI's re-derive on a
    /// rate change therefore can never leave a stale plan applicable.
    #[test]
    fn a_plan_from_one_rate_is_never_proposed_at_another() {
        let (inputs, outputs) = suggestion_draft(10_000, &[50_000, 40_000]);
        let (_, _, at_three_route, _, at_three) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        let (_, _, at_ten_route, _, at_ten) = over_assign_surface(&inputs, &outputs, 10_000);
        let shortfall_of = |view: &BalanceView, rate_milli: u64| match &view.state {
            // The give: the state's over-assigned figure, or the
            // deficit plus the rate fee (the plan draft's outputs
            // exceed its inputs, so the fee rides no figure).
            BalanceState::OverAssigned { sats } => *sats,
            BalanceState::Deficit { sats } => sats.saturating_add(
                rate::fee_sats_for(rate_milli, view.vsize_unsigned).expect("the rate fee computes"),
            ),
            other => panic!("expected over-assigned or deficit, got {other:?}"),
        };
        let OverAssignRoute::Plans { plans: plans_three } = &at_three_route else {
            panic!("expected plans at the policy rate, got {at_three_route:?}");
        };
        let OverAssignRoute::Plans { plans: plans_ten } = &at_ten_route else {
            panic!("expected plans at rate 10, got {at_ten_route:?}");
        };
        assert!(shortfall_of(&at_three, DUST_POLICY_RATE_MILLI) < shortfall_of(&at_ten, 10_000));
        for plan_three in plans_three {
            assert!(
                !plans_ten.iter().any(|plan_ten| plan_ten == plan_three),
                "a plan from rate 3 survived at rate 10: {plan_three:?}"
            );
        }
    }

    /// The door validates the chosen rate itself: zero and above the
    /// cap refuse with the shared bounds sentence, the cap's edge
    /// still computes.
    #[rstest]
    #[case(0)]
    #[case(1_000_001)]
    fn the_door_refuses_a_rate_outside_its_bounds(#[case] rate_milli: u64) {
        let (inputs, outputs) = rate_table_draft();
        let error = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            rate_milli,
            FeeBasis::Estimated,
        )
        .expect_err("the rate is outside the bounds");
        assert_eq!(error.detail, rate_bounds_message());
    }

    #[test]
    fn the_door_accepts_the_custom_cap_edge() {
        let (inputs, outputs) = rate_table_draft();
        let view = balance_view_typed(&inputs, &outputs, "Mainnet", 1_000_000, FeeBasis::Estimated)
            .expect("the cap edge is a valid rate");
        // The cap edge's fee (1,000 x 97) rides the deficit's give,
        // not a fee figure: the outputs exceed the inputs outright.
        assert_eq!(view.state, BalanceState::Deficit { sats: 19_854 });
        let (give, _, route, _, _) = over_assign_surface(&inputs, &outputs, 1_000_000);
        assert_eq!(give, 19_854 + 97_000);
        // The lone output is a multisig script: EVERY output is a
        // row (the user's order), so it gives up to its own dust
        // floor first, and the add-input state names only the
        // uncovered residue.
        let OverAssignRoute::NeedsInput { uncovered_sats } = &route else {
            panic!("expected the add-input route, got {route:?}");
        };
        assert_eq!(*uncovered_sats, 87_582);
        let (_, rows, _, _, _) = over_assign_surface(&inputs, &outputs, 1_000_000);
        let given = give - uncovered_sats;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].max_give_sats, given);
    }

    // --- the UI's moved money logic: the pure verdicts the pages
    // stamp (the over-spend offender, the fill bar, the row parsers,
    // the loaded-unedited evidence, the threshold refusal, the plan
    // card's strings, the change editor's sentences) -----------------

    /// One input row's five field cells, as the rows layer reports
    /// them.
    fn row_fields(txid: &str, vout: &str, sats: &str, script: &str, sequence: &str) -> Vec<String> {
        vec![
            txid.into(),
            vout.into(),
            sats.into(),
            script.into(),
            String::new(),
            String::new(),
            sequence.into(),
        ]
    }

    /// The over-spend verdict on a balanced draft: none (the build
    /// proceeds; no focus, no refusal).
    #[test]
    fn a_balanced_draft_names_no_over_spend_offender() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_000);
        assert_eq!(over_spend_offender(&inputs, &outputs), None);
        let (inputs, outputs) = one_to_one_draft(90_000, 90_000);
        assert_eq!(over_spend_offender(&inputs, &outputs), None);
    }

    /// The over-spend verdict on an over-assigned draft: the FIRST
    /// row whose running total passes the inputs is the offender,
    /// and the shortfall is the outputs' excess over the inputs.
    #[rstest]
    #[case(vec![95_000, 5_000, 10_000], 0, 20_000)]
    #[case(vec![70_000, 25_000, 10_000], 1, 15_000)]
    #[case(vec![70_000, 20_000, 15_000], 2, 15_000)]
    fn the_over_spend_offender_is_the_first_crossing_row(
        #[case] out_values: Vec<u64>,
        #[case] want_index: usize,
        #[case] want_shortfall: u64,
    ) {
        let (inputs, _) = one_to_one_draft(90_000, 0);
        let outputs: Vec<OutputRow> = out_values
            .iter()
            .map(|value_sats| OutputRow {
                value_sats: *value_sats,
                destination: DestinationSpec::Address {
                    address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                },
            })
            .collect();
        assert_eq!(
            over_spend_offender(&inputs, &outputs),
            Some((want_index, want_shortfall))
        );
    }

    /// The fill bar's state over the rows: complete only when at
    /// least one row exists and none misses its amount or script;
    /// the count names the filled share, the singular over one row,
    /// empty with no rows.
    #[rstest]
    #[case::no_rows(vec![], FillBarState::Missing, "", "Previous output details missing")]
    #[case::one_missing(
        vec![row_fields("1111", "0", "", "", "4294967295")],
        FillBarState::Missing,
        "0 of 1 input complete",
        "Previous output details missing"
    )]
    #[case::one_complete(
        vec![row_fields("1111", "0", "90000", "51", "4294967295")],
        FillBarState::Complete,
        "1 of 1 input complete",
        "All previous output details complete"
    )]
    #[case::two_of_three(
        vec![
            row_fields("1111", "0", "90000", "51", "4294967295"),
            row_fields("2222", "1", "", "", "4294967295"),
            row_fields("3333", "0", "90000", "51", "4294967295")
        ],
        FillBarState::Missing,
        "2 of 3 inputs complete",
        "Previous output details missing"
    )]
    fn the_fill_bar_view_states_the_rows(
        #[case] rows: Vec<Vec<String>>,
        #[case] want_state: FillBarState,
        #[case] want_count: &str,
        #[case] want_message: &str,
    ) {
        let view = fill_bar_view(&rows);
        assert_eq!(view.state, want_state);
        assert_eq!(view.count, want_count);
        assert_eq!(view.message, want_message);
    }

    /// A short row has no fill-target cells and reads complete (the
    /// shape verdict the render always gave it).
    #[test]
    fn a_short_row_reads_complete_to_the_fill_bar() {
        let rows = vec![vec!["1111".into(), "0".into()]];
        assert_eq!(fill_bar_view(&rows).state, FillBarState::Complete);
    }

    /// The Multisig Address page's door against the captured Coinbin
    /// vectors (demo/fixtures/address-multisig/, Coinbin's own outputs
    /// captured at cda4559): the P2SH address, the redeem script hex,
    /// and the entered key order reproduce exactly. The sort flag on
    /// reversed entries re-derives the SAME captured address; the
    /// reversed entries without the sort change the script and the
    /// address. The P2WSH kind over the 2-of-2 keys computes the
    /// bech32 address cross-checked with an independent Python
    /// reference (hashlib RIPEMD-160/SHA-256 plus the BIP 173
    /// reference encoder, verified against the published BIP 173
    /// vector); the bare kind refuses honestly (no address exists).
    #[test]
    fn the_multisig_address_door_pins_the_captured_vectors() {
        for file in ["multisig-2of2.json", "multisig-2of3.json"] {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../demo/fixtures/address-multisig/"
            );
            let raw = std::fs::read_to_string(format!("{path}{file}"))
                .unwrap_or_else(|error| panic!("{path}{file} is readable: {error}"));
            let fixture: serde_json::Value =
                serde_json::from_str(&raw).expect("the captured multisig parses");
            let keys: Vec<String> = serde_json::from_value(fixture["input"]["pubkeys_hex"].clone())
                .expect("the captured keys parse");
            let required = fixture["input"]["required"]
                .as_u64()
                .expect("the captured threshold");
            let view = multisig_address_typed(&MultisigArgs {
                required,
                pubkey_hexes: keys.clone(),
                sort_keys: false,
                script_kind: MultisigScriptKind::P2sh,
                profile_id: "Mainnet".into(),
            })
            .unwrap_or_else(|error| panic!("{file}: the captured multisig builds: {error}"));
            assert_eq!(
                view.address,
                fixture["expected"]["address"]
                    .as_str()
                    .expect("the captured address"),
                "{file}: the captured P2SH address"
            );
            assert_eq!(
                view.script_hex,
                fixture["expected"]["redeemScript"]
                    .as_str()
                    .expect("the captured redeem script"),
                "{file}: the captured redeem script"
            );
            assert_eq!(view.ordered_keys_hex, keys, "{file}: entered order kept");
            assert_eq!(view.threshold, required);
            assert_eq!(
                view.key_count,
                u64::try_from(keys.len()).expect("the count fits")
            );
        }

        // The sort flag: reversed entries sort back to the captured
        // composition (the same address), unsorted keeps the reversed
        // order (a different script, a different address).
        let reversed = vec![
            "027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c".to_string(),
            "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820".to_string(),
        ];
        let sorted_view = multisig_address_typed(&MultisigArgs {
            required: 2,
            pubkey_hexes: reversed.clone(),
            sort_keys: true,
            script_kind: MultisigScriptKind::P2sh,
            profile_id: "Mainnet".into(),
        })
        .expect("the sorted multisig builds");
        assert_eq!(
            sorted_view.address, "3BmAkSM3NTNd7K6ABAoL9pM3TKidLknhRV",
            "sorting the reversed entries re-derives the captured address"
        );
        assert_eq!(sorted_view.ordered_keys_hex[0], reversed[1]);
        let reversed_view = multisig_address_typed(&MultisigArgs {
            required: 2,
            pubkey_hexes: reversed,
            sort_keys: false,
            script_kind: MultisigScriptKind::P2sh,
            profile_id: "Mainnet".into(),
        })
        .expect("the reversed multisig builds");
        assert_ne!(reversed_view.address, sorted_view.address);
        assert_eq!(
            reversed_view.ordered_keys_hex[0],
            "027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c"
        );

        // The P2WSH kind over the same 2-of-2 script: the address is
        // the independent Python reference's own output.
        let p2wsh = multisig_address_typed(&MultisigArgs {
            required: 2,
            pubkey_hexes: vec![
                "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820".into(),
                "027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c".into(),
            ],
            sort_keys: false,
            script_kind: MultisigScriptKind::P2wsh,
            profile_id: "Mainnet".into(),
        })
        .expect("the P2WSH multisig builds");
        assert_eq!(p2wsh.script_kind, "p2wsh");
        assert_eq!(
            p2wsh.address,
            "bc1qc7vmnp0euv63xx00znsjq4d9gg7crfvprttlvlg3gttplaqrxxasgmm5en"
        );

        // The bare kind has no address: the honest refusal.
        let bare = multisig_address_typed(&MultisigArgs {
            required: 1,
            pubkey_hexes: vec![KEY_1.into()],
            sort_keys: false,
            script_kind: MultisigScriptKind::Bare,
            profile_id: "Mainnet".into(),
        });
        let error = bare.expect_err("a bare multisig has no address");
        assert!(error.detail.contains("no address"), "{}", error.detail);
    }

    /// The builder composes every destination form into the built
    /// bytes: one draft holding an Address, an OP_RETURN, a raw
    /// script, and a bare-multisig output builds a version-2,
    /// locktime-carrying transaction whose decoded outputs reproduce
    /// each form's exact scriptPubKey bytes and value in order. The
    /// multisig output's bytes are the captured Coinbin redeem script
    /// (the same keys the address fixture pins).
    #[test]
    fn the_builder_composes_every_destination_form_into_the_built_bytes() {
        let args = BuildArgs {
            inputs: vec![InputRow {
                previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
                previous_vout: 0,
                value_sats: 90_000,
                script_pubkey_hex: "51".to_string(),
                script_sig_hex: String::new(),
                witness_items: Vec::new(),
                sequence: 0xFFFF_FFFF,
            }],
            outputs: vec![
                OutputRow {
                    value_sats: 87_000,
                    destination: DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
                    },
                },
                OutputRow {
                    value_sats: 0,
                    destination: DestinationSpec::OpReturn {
                        data_hex: "616e76696c".to_string(),
                    },
                },
                OutputRow {
                    value_sats: 1_200,
                    destination: DestinationSpec::RawScript {
                        script_pubkey_hex: "51".to_string(),
                    },
                },
                OutputRow {
                    value_sats: 0,
                    destination: DestinationSpec::Multisig {
                        required: 2,
                        pubkey_hexes: vec![
                            "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820"
                                .to_string(),
                            "027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c"
                                .to_string(),
                        ],
                    },
                },
            ],
            version: 2,
            locktime: 87,
            profile_id: "Mainnet".to_string(),
        };
        let view = build_tx_typed(&args).expect("the four-form draft builds");
        let decoded = anvil_core::decode_hex(&view.unsigned_tx_hex).expect("the built hex decodes");
        assert_eq!(decoded.version.0, 2, "the version the page's field set");
        assert_eq!(
            decoded.locktime.to_consensus_u32(),
            87,
            "the lock time the page's field set"
        );
        assert_eq!(decoded.inputs.len(), 1);
        assert_eq!(decoded.outputs.len(), 4);
        let values: Vec<u64> = decoded
            .outputs
            .iter()
            .map(|output| output.value.to_sat())
            .collect();
        assert_eq!(values, vec![87_000, 0, 1_200, 0]);
        assert_eq!(
            decoded.outputs[0].script_pubkey_hex,
            "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
            "the address form's P2PKH scriptPubKey (1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH's hash160)"
        );
        assert_eq!(
            decoded.outputs[1].script_pubkey_hex, "6a05616e76696c",
            "the OP_RETURN form's minimally pushed payload"
        );
        assert_eq!(
            decoded.outputs[2].script_pubkey_hex, "51",
            "the raw script form's exact bytes"
        );
        assert_eq!(
            decoded.outputs[3].script_pubkey_hex,
            "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae",
            "the multisig form's captured redeem script"
        );
    }

    /// The output rows' parse: every known type builds its own
    /// destination form, the multisig destination reads
    /// "<threshold> <keys...>", and the fields trim.
    #[test]
    fn the_output_row_parser_builds_each_destination_form() {
        let rows = vec![
            vec!["Address".into(), " 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH ".into(), "900".into()],
            vec!["Raw script".into(), " 51 ".into(), "800".into()],
            vec![
                "Multisig".into(),
                "2  023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820 0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352 ".into(),
                "700".into(),
            ],
            vec!["OP_RETURN".into(), " 616e76696c ".into(), "0".into()],
        ];
        let parsed = parse_output_rows(&rows).expect("the four known types parse");
        assert_eq!(
            parsed[0].destination,
            DestinationSpec::Address {
                address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into()
            }
        );
        assert_eq!(
            parsed[1].destination,
            DestinationSpec::RawScript {
                script_pubkey_hex: "51".into()
            }
        );
        assert_eq!(
            parsed[2].destination,
            DestinationSpec::Multisig {
                required: 2,
                pubkey_hexes: vec![
                    "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820".into(),
                    "0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352".into(),
                ]
            }
        );
        assert_eq!(
            parsed[3].destination,
            DestinationSpec::OpReturn {
                data_hex: "616e76696c".into()
            }
        );
    }

    /// The moved honesty verdict: an unknown output type is a refusal
    /// naming the mistake and the four known types, never a silent
    /// any-unknown-to-Address guess.
    #[rstest]
    #[case("")]
    #[case("address")]
    #[case("Pay to script")]
    fn an_unknown_output_type_is_an_honest_refusal(#[case] kind: &str) {
        let rows = vec![vec![
            kind.into(),
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
            "900".into(),
        ]];
        let error = parse_output_rows(&rows).expect_err("an unknown type refuses");
        assert_eq!(
            error.detail,
            format!(
                "the output type must be Address, Raw script, Multisig, or OP_RETURN, not {kind:?}."
            )
        );
    }

    /// The multisig destination's grammar refusals: a threshold that
    /// is not a whole number (including an empty destination) refuses
    /// naming the text.
    #[rstest]
    #[case("")]
    #[case("two keys here")]
    fn a_multisig_threshold_that_is_not_a_whole_number_refuses(#[case] destination: &str) {
        let rows = vec![vec!["Multisig".into(), destination.into(), "900".into()]];
        let error = parse_output_rows(&rows).expect_err("the grammar refuses");
        assert!(
            error
                .detail
                .contains("the multisig threshold must be a whole number")
        );
    }

    /// The input rows' parse: the seven cells trim into the typed row;
    /// a short row and a non-number refuse with the cell's mistake.
    #[test]
    fn the_input_row_parser_trims_the_seven_cells_and_refuses_the_rest() {
        let rows = vec![vec![
            " 1111111111111111111111111111111111111111111111111111111111111111 ".into(),
            " 0 ".into(),
            " 90_000_no ".into(),
            " 51 ".into(),
            String::new(),
            String::new(),
            " 4294967295 ".into(),
        ]];
        let error = parse_input_rows(&rows).expect_err("a non-number amount refuses");
        assert!(
            error
                .detail
                .contains("Input amount must be a whole number of satoshis")
        );
        let rows = vec![vec!["1111".into(), "0".into(), "90000".into(), "51".into()]];
        let error = parse_input_rows(&rows).expect_err("a short row refuses");
        assert_eq!(
            error.detail,
            "every input row needs all seven fields filled in."
        );
        let parsed = parse_input_rows(&[vec![
            " 1111111111111111111111111111111111111111111111111111111111111111 ".into(),
            " 3 ".into(),
            " 90000 ".into(),
            " 51 ".into(),
            " 47304402 ".into(),
            " 02 , 03 ".into(),
            " 4294967295 ".into(),
        ]])
        .expect("seven trimmed cells parse");
        assert_eq!(parsed[0].previous_vout, 3);
        assert_eq!(parsed[0].value_sats, 90_000);
        assert_eq!(parsed[0].script_pubkey_hex, "51");
        assert_eq!(parsed[0].script_sig_hex, "47304402");
        assert_eq!(parsed[0].witness_items, vec!["02", "03"]);
        assert_eq!(parsed[0].sequence, 0xff_ff_ff_ff);
        // An empty witness cell is the unsigned stack, not one empty item.
        let unsigned = parse_input_rows(&[vec![
            "1111".into(),
            "0".into(),
            "90000".into(),
            "51".into(),
            String::new(),
            String::new(),
            "4294967295".into(),
        ]])
        .expect("the unsigned row parses");
        assert!(unsigned[0].witness_items.is_empty());
        assert!(unsigned[0].script_sig_hex.is_empty());
    }

    /// The user's Sparrow flow, PSBT shape: the load field accepts the
    /// PSBT (base64) alongside the raw hex, the rows fill their amount
    /// and prevout-script cells from the PSBT's UTXO maps, and the
    /// loaded-unedited pairing ignores those two cells (the user's
    /// fill of a raw-loaded row describes the same spend).
    #[test]
    fn the_psbt_load_fills_the_utxo_columns_the_raw_hex_cannot() {
        // BIP 174's creator test vector: input 0 carries a
        // non-witness UTXO (a legacy spend), input 1 a witness UTXO.
        const BIP174_PSBT: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";
        let view = tx_load_view_from_psbt_typed(
            BIP174_PSBT,
            crate::profile::parse_profile("Mainnet").expect("the mainnet profile parses"),
        )
        .expect("the PSBT loads");
        assert_eq!(view.inputs.len(), 1, "the vector's single input loads");
        for (index, row) in view.inputs.iter().enumerate() {
            assert!(
                row.amount_sats.is_some(),
                "input {index}: the PSBT's UTXO map supplies the amount"
            );
            assert!(
                !row.script_pubkey_hex.is_empty(),
                "input {index}: the PSBT's UTXO map supplies the prevout script"
            );
        }
        // The wire-hex shape loads the same view.
        let wire_hex =
            anvil_psbt::to_hex(&anvil_psbt::parse_base64(BIP174_PSBT).expect("the vector parses"));
        let from_hex = tx_load_view_from_psbt_typed(
            &wire_hex,
            crate::profile::parse_profile("Mainnet").expect("the mainnet profile parses"),
        )
        .expect("the wire-hex PSBT loads");
        assert_eq!(view, from_hex, "both PSBT encodings load identically");
        // The load evidence the page stores normalizes to the unsigned
        // transaction's own hex: every fee-basis consumer reads the
        // load box as raw transaction hex, so the stored value must be
        // decodable by the SAME door the raw shape uses -- and the
        // normalized view must pair with the PSBT-loaded rows (the
        // UTXO columns are out of the key).
        let normalized = tx_load_view_typed(
            &view.unsigned_tx_hex,
            crate::profile::parse_profile("Mainnet").expect("the mainnet profile parses"),
        )
        .expect("the stored load evidence decodes as a raw transaction");
        assert_eq!(
            normalized.txid, view.txid,
            "the stored evidence is the same transaction"
        );
        // The pairing: the draft rows carry different UTXO cells (the
        // user's fill of a raw-loaded row) and still pair with the
        // loaded row -- the UTXO columns are out of the key.
        let draft_row = LoadInputRow {
            previous_txid: view.inputs[0].previous_txid.clone(),
            previous_vout: view.inputs[0].previous_vout,
            sequence: view.inputs[0].sequence,
            script_sig_hex: view.inputs[0].script_sig_hex.clone(),
            witness_items: view.inputs[0].witness_items.clone(),
            amount_sats: Some(1_000_000),
            script_pubkey_hex: "51".into(),
        };
        let outputs: Vec<LoadOutputRow> = view
            .outputs
            .iter()
            .map(|output| LoadOutputRow {
                kind: output.kind.clone(),
                destination: output.destination.clone(),
                value_sats: output.value_sats,
            })
            .collect();
        assert!(
            draft_rows_match_loaded(std::slice::from_ref(&draft_row), &outputs, &view),
            "the pairing ignores the UTXO columns: the user's fill is not an edit"
        );
        // Editing the signature material DOES break the pairing.
        let edited = LoadInputRow {
            witness_items: vec!["deadbeef".into()],
            ..draft_row.clone()
        };
        assert!(
            !draft_rows_match_loaded(std::slice::from_ref(&edited), &outputs, &view),
            "an edited witness cell is an edit: the exact basis must fall back"
        );
    }

    /// The user's Sparrow flow end to end: a SIGNED segwit transaction
    /// loads, its signature material lands in the builder rows, and the
    /// The user's Sparrow flow, engine side: a SIGNED PSBT's export
    /// carries the signatures in the per-input maps
    /// (final_script_witness), NOT in the unsigned transaction's
    /// serialization. The load must carry that material into the
    /// rows AND normalize the load evidence to the signed
    /// serialization -- cropping it rebuilt the transaction with
    /// empty witnesses.
    #[test]
    fn the_signed_psbt_load_carries_the_finalized_material_and_normalizes_the_evidence() {
        use bitcoin::amount::Amount;
        use bitcoin::consensus::Decodable as _;
        // The signed BIP 143 native-P2WPKH example (the official
        // vector; its prevout is 6 000 000 sats at the example's
        // P2WPKH script).
        const SIGNED: &str = "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000";
        let signed_tx = bitcoin::Transaction::consensus_decode(&mut std::io::Cursor::new(
            <Vec<u8> as bitcoin::hex::FromHex>::from_hex(SIGNED).expect("vector hex"),
        ))
        .expect("the vector parses");
        let prevout_witness = signed_tx.input[0].witness.clone();
        // The PSBT's global map carries the UNSIGNED transaction: the
        // same transaction with the material stripped.
        let mut unsigned = signed_tx.clone();
        for txin in &mut unsigned.input {
            txin.script_sig = Default::default();
            txin.witness = bitcoin::Witness::default();
        }
        let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(unsigned)
            .expect("the stripped transaction builds a PSBT");
        psbt.inputs[0].witness_utxo = Some(bitcoin::TxOut {
            value: Amount::from_sat(6_000_000),
            script_pubkey: bitcoin::ScriptBuf::from_hex(
                "001479091972186c449eb1ded22b78e40d009bdf0089",
            )
            .expect("the example's prevout script"),
        });
        psbt.inputs[0].final_script_witness = Some(prevout_witness.clone());
        let psbt_text = psbt.serialize_hex();
        let view = tx_load_view_from_psbt_typed(&psbt_text, anvil_chain::ChainProfile::Mainnet)
            .expect("the signed PSBT loads");
        assert_eq!(
            view.inputs[0].witness_items,
            prevout_witness
                .iter()
                .map(|item| item.as_hex().to_string())
                .collect::<Vec<_>>(),
            "the finalized witness stack rides the row"
        );
        // The load evidence normalizes to the SIGNED serialization:
        // every consumer (the exact basis's decode, the spend
        // weights, the pairing, persistence) reads the transaction as
        // it stands, material included -- and the UTXO data the
        // serialization cannot carry still fills the amount cells.
        let evidence =
            tx_load_view_typed(&view.unsigned_tx_hex, anvil_chain::ChainProfile::Mainnet)
                .expect("the stored evidence decodes as a raw transaction");
        assert_eq!(
            evidence.inputs[0].witness_items, view.inputs[0].witness_items,
            "the evidence is the signed serialization"
        );
        assert_eq!(evidence.txid, view.txid, "the same transaction");
        assert_eq!(
            view.inputs[0].amount_sats,
            Some(6_000_000),
            "the PSBT's UTXO map still supplies the amount"
        );
    }

    /// rebuild reproduces every input byte-exactly (the scriptSig and
    /// the witness stack included), so the per-signature verdicts have
    /// the real material to judge.
    #[test]
    fn a_signed_load_keeps_the_signature_material_through_a_rebuild() {
        // The BIP 143 native-P2WPKH example's SIGNED serialization
        // (the official vector; pinned verbatim in
        // anvil-core's edit/sighash fixtures).
        let hex = "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000";
        let view = tx_load_view_typed(hex, anvil_chain::ChainProfile::Mainnet)
            .expect("a signed transaction loads");
        let loaded = view.inputs[0].clone();
        assert!(
            !loaded.witness_items.is_empty(),
            "the loaded input carries its witness stack"
        );
        // The row cells the load writes (the page's own layout: the
        // material columns between the prevout script and the sequence;
        // the amount and prevout script stay empty, as the
        // serialization holds neither).
        // The amount column is the one cell the serialization cannot
        // supply (the official vector's prevout value, 6 000 000 sats,
        // as the user's fill panel would provide it).
        let row = vec![
            loaded.previous_txid.clone(),
            loaded.previous_vout.to_string(),
            "6000000".to_string(),
            String::new(),
            loaded.script_sig_hex.clone(),
            loaded.witness_items.join(","),
            loaded.sequence.to_string(),
        ];
        let rows = parse_input_rows(&[row]).expect("the loaded row parses");
        assert_eq!(
            rows[0].witness_items, loaded.witness_items,
            "the witness cell round trips item for item"
        );
        // The build door's own assembly carries the material in.
        let tx_hex = assemble_rows_tx(
            &BuildArgs {
                inputs: rows,
                outputs: vec![OutputRow {
                    value_sats: 5_900_000,
                    destination: DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
                    },
                }],
                version: view.version,
                locktime: view.locktime,
                profile_id: "Mainnet".to_string(),
            },
            anvil_chain::ChainProfile::Mainnet,
        )
        .expect("the draft rebuilds");
        let rebuilt = crate::support::parse_tx_hex(&tx_hex).expect("the rebuild decodes");
        let original = crate::support::parse_tx_hex(hex).expect("the load hex decodes");
        // The outpoints and the signature material survive; the outputs
        // are the builder's own (the load's fee-theft checks own them).
        assert_eq!(
            rebuilt.input[0].previous_output, original.input[0].previous_output,
            "the outpoint survives"
        );
        assert_eq!(
            rebuilt.input[0].script_sig, original.input[0].script_sig,
            "the scriptSig survives"
        );
        assert_eq!(
            rebuilt.input[0].witness, original.input[0].witness,
            "the witness stack survives byte for byte"
        );
        assert_eq!(
            rebuilt.input[0].sequence, original.input[0].sequence,
            "the sequence survives"
        );
    }

    /// THE USER'S FLOW: load a Sparrow-signed transaction, add an
    /// OP_RETURN output, export. The witness stack must survive.
    #[test]
    fn repro_sparrow_op_return_flow_keeps_witness() {
        let hex = "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000";
        let view = tx_load_view_typed(hex, anvil_chain::ChainProfile::Mainnet).unwrap();
        let row = vec![
            view.inputs[0].previous_txid.clone(),
            view.inputs[0].previous_vout.to_string(),
            "6000000".to_string(),
            String::new(),
            view.inputs[0].script_sig_hex.clone(),
            view.inputs[0].witness_items.join(","),
            view.inputs[0].sequence.to_string(),
        ];
        let rows = parse_input_rows(&[row]).unwrap();
        let args = BuildArgs {
            inputs: rows,
            outputs: vec![
                OutputRow {
                    value_sats: 5_900_000,
                    destination: DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string(),
                    },
                },
                OutputRow {
                    value_sats: 0,
                    destination: DestinationSpec::OpReturn {
                        data_hex: "deadbeef".to_string(),
                    },
                },
            ],
            version: view.version,
            locktime: view.locktime,
            profile_id: "Mainnet".to_string(),
        };
        let built = build_tx_typed(&args).unwrap();
        let original = crate::support::parse_tx_hex(hex).unwrap();
        let rebuilt = crate::support::parse_tx_hex(&built.unsigned_tx_hex).unwrap();
        assert_eq!(
            rebuilt.input[0].witness, original.input[0].witness,
            "witness survives OP_RETURN add"
        );
        assert!(
            !rebuilt.input[0].witness.to_vec().is_empty(),
            "witness non-empty"
        );
    }

    /// The balance strip's input parse: the amount is optional (a
    /// loaded row's empty cell reads none), a junk amount refuses.
    #[test]
    fn the_balance_input_parse_reads_the_amount_only_when_present() {
        let empty = parse_balance_inputs(&[vec![
            "1111".into(),
            "0".into(),
            "".into(),
            "".into(),
            "".into(),
            "".into(),
            "4294967295".into(),
        ]])
        .expect("an empty amount is the loaded state");
        assert_eq!(empty[0].value_sats, None);
        let filled = parse_balance_inputs(&[vec![
            "1111".into(),
            "0".into(),
            " 90000 ".into(),
            "".into(),
            "".into(),
            "".into(),
            "4294967295".into(),
        ]])
        .expect("an amount parses");
        assert_eq!(filled[0].value_sats, Some(90_000));
        let junk = parse_balance_inputs(&[vec![
            "1111".into(),
            "0".into(),
            "x".into(),
            "".into(),
            "".into(),
            "".into(),
            "4294967295".into(),
        ]])
        .expect_err("a junk amount refuses");
        assert!(
            junk.detail
                .contains("Input amount must be a whole number of satoshis")
        );
    }

    /// The loaded-unedited evidence over a REAL load: the rows built
    /// from the load view (the amounts and scripts the load starts
    /// empty) match; an edited amount, an edited version text, or a
    /// row that no longer parses each break the match.
    #[test]
    fn the_loaded_unedited_evidence_tracks_the_loaded_transaction() {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_height(900_000).expect("a valid height"),
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    bitcoin::Txid::from_str(
                        "1111111111111111111111111111111111111111111111111111111111111111",
                    )
                    .expect("a txid"),
                    3,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xff_ff_ff_fd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(12_345),
                script_pubkey: ScriptBuf::new_p2pkh(
                    &bitcoin::hashes::hash160::Hash::from_str(
                        "11223344556677889900aabbccddeeff00112233",
                    )
                    .expect("a 20-byte hash")
                    .into(),
                ),
            }],
        };
        let view = tx_load_view_typed(&tx_to_hex(&tx), anvil_chain::ChainProfile::Mainnet)
            .expect("a well-formed tx loads");
        let input_rows = |sats: &str, script: &str| {
            vec![vec![
                view.inputs[0].previous_txid.clone(),
                "3".into(),
                sats.into(),
                script.into(),
                view.inputs[0].script_sig_hex.clone(),
                view.inputs[0].witness_items.join(","),
                "4294967293".into(),
            ]]
        };
        let output_rows = vec![vec![
            view.outputs[0].kind.clone(),
            view.outputs[0].destination.clone(),
            "12345".into(),
        ]];
        // The load-fresh draft: the fields the LOAD set, the fill's
        // cells still empty.
        assert!(draft_is_loaded_unedited(
            &tx_to_hex(&tx),
            anvil_chain::ChainProfile::Mainnet,
            "2",
            "900000",
            &input_rows("", ""),
            &output_rows,
        ));
        // An edited output amount breaks the match.
        let edited_outputs = vec![vec![
            view.outputs[0].kind.clone(),
            view.outputs[0].destination.clone(),
            "12346".into(),
        ]];
        assert!(!draft_is_loaded_unedited(
            &tx_to_hex(&tx),
            anvil_chain::ChainProfile::Mainnet,
            "2",
            "900000",
            &input_rows("", ""),
            &edited_outputs,
        ));
        // An edited version field text breaks the match.
        assert!(!draft_is_loaded_unedited(
            &tx_to_hex(&tx),
            anvil_chain::ChainProfile::Mainnet,
            "1",
            "900000",
            &input_rows("", ""),
            &output_rows,
        ));
        // A row that no longer parses cannot state the content.
        assert!(!draft_is_loaded_unedited(
            &tx_to_hex(&tx),
            anvil_chain::ChainProfile::Mainnet,
            "2",
            "900000",
            &input_rows("", ""),
            &[vec![
                "Address".into(),
                "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into()
            ]],
        ));
        // An absent load never matches.
        assert!(!draft_is_loaded_unedited(
            "",
            anvil_chain::ChainProfile::Mainnet,
            "2",
            "900000",
            &input_rows("", ""),
            &output_rows,
        ));
    }

    /// The threshold refusal: the no-keys case outranks the
    /// threshold's, an impossible threshold names both figures, a
    /// holdable threshold is none.
    #[rstest]
    #[case(2, 0, Some(ThresholdRefusal::NoKeys))]
    #[case(0, 0, Some(ThresholdRefusal::NoKeys))]
    #[case(5, 3, Some(ThresholdRefusal::Impossible { required: 5, key_count: 3 }))]
    #[case(0, 3, Some(ThresholdRefusal::Impossible { required: 0, key_count: 3 }))]
    #[case(3, 3, None)]
    #[case(1, 16, None)]
    fn the_threshold_refusal_names_the_mistake(
        #[case] required: u64,
        #[case] key_count: usize,
        #[case] want: Option<ThresholdRefusal>,
    ) {
        assert_eq!(threshold_refusal_typed(required, key_count), want);
    }

    /// The refusal sentences, exact: the no-keys line and the
    /// impossible line with both figures.
    #[test]
    fn the_threshold_refusal_sentences_are_exact() {
        assert_eq!(
            ThresholdRefusal::NoKeys.detail(),
            "a multisig needs at least one participant key"
        );
        assert_eq!(
            ThresholdRefusal::Impossible {
                required: 4,
                key_count: 2
            }
            .detail(),
            "4 signatures cannot be required from 2 keys. Lower the threshold or add a key."
        );
    }

    /// The plan card's exact strings over the combined-plans fixture
    /// (one 10,000-sat input, two P2PKH payments of 50,000 and
    /// 40,000 at the policy rate: shortfall 80,357): both plans'
    /// every step cut, the title, the total, and the Apply label.
    /// The figures are the door's own proposals (pinned by the
    /// combined-plans test above); the words are the card's.
    #[test]
    fn the_plan_card_strings_are_pinned_over_the_combined_plans_fixture() {
        let (inputs, outputs) = suggestion_draft(10_000, &[50_000, 40_000]);
        let (shortfall, _, route, _, _) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        assert_eq!(shortfall, 80_357);
        let OverAssignRoute::Plans { plans } = route else {
            panic!("expected the combined-plans route");
        };
        let first = plan_card_view(shortfall, &plans[0]);
        assert_eq!(first.title, "Reduce 2 payments");
        assert_eq!(
            first.steps,
            vec![
                PlanStepView {
                    label: "Output #0".into(),
                    delta: "50,000 \u{2192} 9,097 sats".into(),
                    cut: "-40,903 sats".into(),
                },
                PlanStepView {
                    label: "Output #1".into(),
                    delta: "40,000 \u{2192} 546 sats".into(),
                    cut: "-39,454 sats".into(),
                },
            ]
        );
        assert_eq!(first.total, "Total reduction: 80,357 sats");
        assert_eq!(
            first.apply_aria,
            "Reduce 2 payments, covering the full 80,357 sat shortfall"
        );
        let second = plan_card_view(shortfall, &plans[1]);
        assert_eq!(
            second.steps,
            vec![
                PlanStepView {
                    label: "Output #0".into(),
                    delta: "50,000 \u{2192} 546 sats".into(),
                    cut: "-49,454 sats".into(),
                },
                PlanStepView {
                    label: "Output #1".into(),
                    delta: "40,000 \u{2192} 9,097 sats".into(),
                    cut: "-30,903 sats".into(),
                },
            ]
        );
        assert_eq!(second.total, "Total reduction: 80,357 sats");
    }

    /// The step cut saturates: a hypothetical inverted step (above
    /// current) reads as no cut, never a negative or a panic.
    #[test]
    fn an_inverted_step_reads_as_no_cut() {
        let step = ReductionStep {
            index: 0,
            current_sats: 5,
            proposed_sats: 9,
        };
        assert_eq!(step.cut_sats(), 0);
    }

    /// The change editor's sentences over the door's Addable fixture
    /// (90,000 in, 89,000 out): the reconciliation line, the note,
    /// and the confirm's label, exact.
    #[test]
    fn the_change_editor_sentences_are_pinned_on_the_addable_plan() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_000);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect("the address decodes");
        let texts = change_editor_texts(&plan);
        assert_eq!(
            texts.fee_line,
            "Remainder before the change: 745 sats. Estimated fee including the change output: 357 sats at the selected rate of 3 sats/vByte; a live network fee recommendation is not fetched (119 vbytes, estimated: the final signed size is larger). Adding change raises the estimated fee by 102 sats."
        );
        assert_eq!(
            texts.note,
            "The change output joins the rows as a normal output you can edit; later edits never resize it. Anvil never infers the destination."
        );
        assert_eq!(texts.confirm_label, "Add 643 sats as change");
        assert_eq!(texts.amount_sats, Some(643));
        assert!(texts.confirm_enabled);
    }

    /// The change editor's sentences over the door's
    /// FeeExceedsRemainder fixture (90,000 in, 89,950 out): the fee
    /// line and the note name both figures, the confirm stays
    /// disabled and the amount field clears.
    #[test]
    fn the_change_editor_sentences_are_pinned_on_the_fee_exceeds_remainder_plan() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_950);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect("the address decodes");
        let texts = change_editor_texts(&plan);
        assert_eq!(
            texts.fee_line,
            "Estimated fee including the change output: 357 sats (estimated: the final signed size is larger)."
        );
        assert_eq!(
            texts.note,
            "The remainder (50 sats) cannot cover the estimated fee including the new output (357 sats). Assign less to the payments or add funds."
        );
        assert_eq!(texts.confirm_label, "Add as change");
        assert_eq!(texts.amount_sats, None);
        assert!(!texts.confirm_enabled);
    }

    /// The change editor's sentences over the door's Dust fixture
    /// (90,000 in, 89,550 out): the note names the change and the
    /// floor, the fee line stays empty, the confirm stays disabled.
    #[test]
    fn the_change_editor_sentences_are_pinned_on_the_dust_plan() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_550);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
        )
        .expect("the address decodes");
        let texts = change_editor_texts(&plan);
        assert_eq!(
            texts.note,
            "The calculated change (93 sats) would be dust under the selected profile's dust policy or at the selected rate (minimum 546 sats). Assign the remainder to a payment or add funds."
        );
        assert_eq!(texts.fee_line, "");
        assert_eq!(texts.confirm_label, "Add as change");
        assert_eq!(texts.amount_sats, Some(93));
        assert!(!texts.confirm_enabled);
    }

    /// THE REAL-TRANSACTION BATTERY (the standing rule: every
    /// calculation is pinned by real transactions). The fixtures are
    /// 104 REAL mainnet transactions: the hand-picked four (three
    /// from block 981582 plus the first Bitcoin payment ever) and
    /// 100 random ones across the chain's history (2011 legacy P2PK
    /// through 2024 taproot, 153 to 43,980 bytes), each captured
    /// with the explorer's own fee and vsize, cross-checked in-file
    /// (inputs minus outputs equals the fee). Each run loads the hex
    /// through the same door the UI drives, writes the exact rows
    /// the load handler writes, fills the prevout amounts (the fill
    /// panel's own data), and pins every figure against the
    /// explorer's report: the totals, the exact fee, the vsize, the
    /// state, and the transaction's OWN effective rate.
    /// The signed-spend weight per prevout-script class: the
    /// canonical signing shapes, in weight units over the script-less
    /// skeleton's input. P2SH and the unknown classes name no weight
    /// (the floor stands; never a guess dressed as fact).
    #[rstest]
    #[case::p2pkh("76a914097072524438d003d23a2f23edb65aae1bb3e46988ac", Some(107 * 4))]
    #[case::p2pk_uncompressed("410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac", Some(73 * 4))]
    #[case::p2pk_compressed("21027956618112062a5f87e57117ba58a5f8a2eead22000000000000000000000000ac", Some(73 * 4))]
    #[case::p2wpkh("00147956618112062a5f87e57117ba58a5f8a2eead22", Some(108))]
    #[case::p2tr(
        "51202d5aaf6a64b9b0b5b9c5f5b1e0e8b1e6f2a51b1b7e4b1f8e6f4d1e2c3b5a4b6c",
        Some(66)
    )]
    #[case::p2sh_names_no_weight("a914fbd1ddb4cba11d44e21e9cb40b7bb98decc1a5a187", None)]
    #[case::empty_names_no_weight("", None)]
    fn the_input_spend_weight_reads_the_prevout_class(
        #[case] script: &str,
        #[case] want: Option<u64>,
    ) {
        assert_eq!(input_spend_weight_delta(script), want);
    }

    /// The estimate's size carries the scripts: the same draft with a
    /// P2WPKH prevout script estimates at the skeleton's weight plus
    /// the 108-wu witness plus the 2-wu marker - never the bare
    /// skeleton (the wrong-fee figure the user caught).
    #[test]
    fn the_estimate_size_carries_the_inputs_signed_spend_weight() {
        let script = "00147956618112062a5f87e57117ba58a5f8a2eead22";
        let mut inputs = one_to_one_balance(90_000, 89_000).0;
        inputs[0].script_pubkey_hex = script.to_string();
        let outputs = one_to_one_balance(90_000, 89_000).1;
        let skeleton = balance_view_typed(
            &one_to_one_balance(90_000, 89_000).0,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the bare skeleton computes");
        let with_script = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Estimated,
        )
        .expect("the script-aware estimate computes");
        // The one-input delta: 108 (the witness) + 2 (the marker) = 110
        // wu = 27.5 vB, rounded up inside the weight math.
        let want = skeleton.vsize_unsigned + 110_u64.div_ceil(4);
        assert_eq!(with_script.vsize_unsigned, want);
        assert!(with_script.vsize_unsigned > skeleton.vsize_unsigned);
    }

    #[test]
    fn the_load_door_reproduces_every_figure_of_every_real_mainnet_transaction() {
        for fixture_path in [
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../demo/fixtures/tx-decode/mainnet-real.json"
            ),
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../demo/fixtures/tx-decode/mainnet-random-100.json"
            ),
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../demo/fixtures/tx-decode/mainnet-shapes.json"
            ),
        ] {
            let fixture = std::fs::read_to_string(fixture_path)
                .unwrap_or_else(|error| panic!("{fixture_path} is readable: {error}"));
            let battery: serde_json::Value =
                serde_json::from_str(&fixture).expect("the battery parses");
            for tx in battery["transactions"]
                .as_array()
                .expect("the battery lists transactions")
            {
                let label = tx["txid"].as_str().expect("each entry names its txid");
                let hex = tx["hex"].as_str().expect("each entry carries its hex");
                let expected_fee = tx["expected_fee_sats"].as_u64().expect("the pinned fee");
                let expected_vsize = tx["expected_vsize"].as_u64().expect("the pinned vsize");
                // The rendered text: the hand-picked four carry an
                // independent literal; the random 100 derive it from
                // the pinned figures (their own text pin is the
                // literal in the small battery).
                let expected_rate_text = match tx["expected_effective_rate_text"].as_str() {
                    Some(text) => text.to_string(),
                    None => canonical_rate_text(expected_fee * 1_000 / expected_vsize),
                };
                let load = tx_load_view_typed(hex, ChainProfile::Mainnet)
                    .unwrap_or_else(|error| panic!("{label}: the real transaction loads: {error}"));
                // The rows exactly as the load handler writes them: the
                // inputs' amount and script columns empty.
                let mut input_rows: Vec<Vec<String>> = load
                    .inputs
                    .iter()
                    .map(|input| {
                        vec![
                            input.previous_txid.clone(),
                            input.previous_vout.to_string(),
                            String::new(),
                            String::new(),
                            input.script_sig_hex.clone(),
                            input.witness_items.join(","),
                            input.sequence.to_string(),
                        ]
                    })
                    .collect();
                let output_rows: Vec<Vec<String>> = load
                    .outputs
                    .iter()
                    .map(|output| {
                        vec![
                            output.kind.clone(),
                            output.destination.clone(),
                            output.value_sats.to_string(),
                        ]
                    })
                    .collect();
                // The fill panel's own data: the prevout amounts from the
                // capture, in wire order.
                let prevouts: Vec<u64> = serde_json::from_value(tx["prevout_values_sats"].clone())
                    .expect("the pinned prevout amounts parse");
                let scripts: Vec<String> =
                    serde_json::from_value(tx["prevout_scriptpubkey_hex"].clone())
                        .expect("the pinned prevout scripts parse");
                for (row, value) in input_rows.iter_mut().zip(&prevouts) {
                    // The rows' layout: txid, vout, AMOUNT, script, sequence.
                    row[2] = value.to_string();
                }
                for (row, script) in input_rows.iter_mut().zip(&scripts) {
                    row[3] = script.clone();
                }
                let inputs = parse_balance_inputs(&input_rows)
                    .unwrap_or_else(|error| panic!("{label}: the filled rows parse: {error}"));
                let outputs = parse_output_rows(&output_rows)
                    .unwrap_or_else(|error| panic!("{label}: the decoded outputs parse: {error}"));
                let view = balance_view_typed(
                    &inputs,
                    &outputs,
                    "Mainnet",
                    DUST_POLICY_RATE_MILLI,
                    FeeBasis::Exact {
                        // The UI's own recipe: the loaded transaction's
                        // own vsize from its full serialization.
                        actual_vsize: u64::try_from(
                            anvil_core::decode_hex(hex)
                                .unwrap_or_else(|error| {
                                    panic!("{label}: the real tx decodes: {error:?}")
                                })
                                .vsize,
                        )
                        .expect("the real vsize fits in u64"),
                    },
                )
                .unwrap_or_else(|error| panic!("{label}: the real transaction computes: {error}"));
                assert_eq!(
                    view.total_in_sats,
                    prevouts.iter().sum::<u64>(),
                    "{label}: the inputs' sum"
                );
                assert_eq!(
                    view.vsize_unsigned, expected_vsize,
                    "{label}: the vsize against the explorer's"
                );
                // The transaction's OWN rate: the pinned fee over the
                // pinned vsize, and the rendered text the figures line
                // shows the user.
                let expected_rate_milli = expected_fee * 1_000 / expected_vsize;
                assert_eq!(
                    view.effective_rate_milli,
                    Some(expected_rate_milli),
                    "{label}: the effective rate"
                );
                assert_eq!(
                    canonical_rate_text(expected_rate_milli),
                    expected_rate_text,
                    "{label}: the effective rate's rendered text"
                );
                // The remainder reads the USER'S selected rate: the
                // input minus the outputs minus the TARGET fee at the
                // policy rate over the transaction's own size - the
                // planning figure the suggestions work on. The old
                // read pinned the remainder to zero (the target =
                // the actual), erasing the user's rate from the
                // loaded transaction entirely.
                let target_fee = fee_sats_for(DUST_POLICY_RATE_MILLI, expected_vsize)
                    .unwrap_or_else(|| panic!("{label}: the target fee computes"));
                let expected_remaining = i128::from(view.total_in_sats)
                    - i128::from(view.total_out_sats)
                    - i128::from(target_fee);
                match &view.state {
                    BalanceState::Balanced => {
                        assert_eq!(
                            expected_remaining, 0,
                            "{label}: balanced exactly at the target"
                        )
                    }
                    BalanceState::OverAssigned { sats } => assert_eq!(
                        i128::from(*sats),
                        -expected_remaining,
                        "{label}: the over-assignment reads the user's rate"
                    ),
                    BalanceState::Deficit { sats } => assert_eq!(
                        i128::from(*sats),
                        -expected_remaining,
                        "{label}: the deficit reads the user's rate"
                    ),
                    BalanceState::Unassigned { sats } => assert_eq!(
                        i128::from(*sats),
                        expected_remaining,
                        "{label}: the unassigned pool reads the user's rate"
                    ),
                    other => panic!("{label}: unexpected state {other:?}"),
                }
                // The fee figure carries the actual AND the target
                // whenever they diverge: the user's rate is visible.
                match &view.fee {
                    FeeFigure::ExactWithTarget {
                        actual_sats,
                        target_sats,
                    } => {
                        assert_eq!(
                            *actual_sats, expected_fee,
                            "{label}: the actual in the figure"
                        );
                        assert_eq!(
                            *target_sats, target_fee,
                            "{label}: the target in the figure"
                        );
                    }
                    FeeFigure::Exact { fee_sats } => {
                        assert_eq!(*fee_sats, expected_fee, "{label}: the exact figure");
                        assert_eq!(target_fee, expected_fee, "{label}: the equal-target case");
                    }
                    other => panic!("{label}: unexpected figure {other:?}"),
                }
                // THE EDITED-DRAFT ESTIMATE: the same filled rows once
                // an edit breaks the loaded match (the basis the user
                // sees then). The estimate's size must read the
                // inputs' SIGNED spend weight from the prevout
                // scripts. The pin runs on the CLEAN subset: the txs
                // whose every input carries a canonical single-sig
                // shape (the legacy scriptsig's length in the
                // canonical band, the witness exactly [signature,
                // key] or [signature]) - there the estimate equals
                // the real size within one vByte of
                // signature-length variance per input (plus the
                // marker's rounding). The exotic shapes (padded
                // scriptsigs, script-path taproot, grind witnesses,
                // P2SH/P2WSH) are unknowable from the prevout script
                // alone - for them the estimate keeps the skeleton's
                // floor, honestly understated. The old script-less
                // skeleton missed the scripts entirely, which read as
                // a wrong fee on every edited real transaction.
                let real = anvil_core::decode_hex(hex)
                    .unwrap_or_else(|error| panic!("{label}: the real tx decodes: {error:?}"));
                let mut clean = scripts.len() == real.inputs.len();
                for (input, script) in real.inputs.iter().zip(&scripts) {
                    if !clean {
                        break;
                    }
                    let prevout = bitcoin::ScriptBuf::from_bytes(
                        crate::support::hex_bytes(script)
                            .unwrap_or_else(|error| panic!("{label}: the script hex: {error}")),
                    );
                    let scriptsig_len = input.script_sig_hex.len() / 2;
                    let witness_lens: Vec<usize> = input
                        .witness_items
                        .iter()
                        .map(|item| item.len() / 2)
                        .collect();
                    match anvil_core::classify(&prevout) {
                        anvil_core::ScriptClass::P2pkh => {
                            clean &=
                                (105..=108).contains(&scriptsig_len) && witness_lens.is_empty();
                        }
                        anvil_core::ScriptClass::P2pk => {
                            clean &= (71..=74).contains(&scriptsig_len) && witness_lens.is_empty();
                        }
                        anvil_core::ScriptClass::P2wpkh => {
                            clean &= witness_lens.len() == 2
                                && (72..=74).contains(&witness_lens[0])
                                && witness_lens[1] == 34;
                        }
                        anvil_core::ScriptClass::P2tr => {
                            clean &=
                                witness_lens.len() == 1 && (64..=65).contains(&witness_lens[0]);
                        }
                        _ => clean = false,
                    }
                }
                // THE EDITED-DRAFT ESTIMATE, EVERY KIND: the loaded
                // spend facts ride the rows (the overrides the UI
                // maps by outpoint), so the estimate is the loaded
                // transaction re-signed with ITS OWN shapes - the
                // transaction's own size, exactly, for every input
                // kind: P2SH, P2WSH, script-path taproot, grind
                // witnesses, padded scriptsigs included. The script-
                // less skeleton (the old behavior) missed all of it.
                let weights = crate::tx::tx_input_spend_weights_typed(hex)
                    .unwrap_or_else(|error| panic!("{label}: the spend weights: {error}"));
                let mut loaded_inputs = inputs.clone();
                for (input, weight) in loaded_inputs.iter_mut().zip(&weights) {
                    input.spend_weight_wu = Some(*weight);
                }
                let estimate = balance_view_typed(
                    &loaded_inputs,
                    &outputs,
                    "Mainnet",
                    DUST_POLICY_RATE_MILLI,
                    FeeBasis::Estimated,
                )
                .unwrap_or_else(|error| panic!("{label}: the estimate computes: {error}"));
                assert_eq!(
                    estimate.vsize_unsigned, expected_vsize,
                    "{label}: the estimate is the loaded transaction's own size"
                );
                // The class-canonical path (no overrides): the CLEAN
                // subset (every input a canonical single-sig shape,
                // decodable from the real tx's own wire data) sits
                // within one vByte of signature variance per input
                // (plus the marker's rounding) of the real size; the
                // exotic shapes keep the skeleton's floor - honestly
                // understated, never a guess dressed as fact.
                let estimate = balance_view_typed(
                    &inputs,
                    &outputs,
                    "Mainnet",
                    DUST_POLICY_RATE_MILLI,
                    FeeBasis::Estimated,
                )
                .unwrap_or_else(|error| panic!("{label}: the estimate computes: {error}"));
                if clean {
                    let slack = u64::try_from(scripts.len()).expect("the count fits") + 1;
                    assert!(
                        estimate.vsize_unsigned + slack >= expected_vsize,
                        "{label}: the estimate {} never undershoots the real {} past the slack ({slack})",
                        estimate.vsize_unsigned,
                        expected_vsize
                    );
                    assert!(
                        estimate.vsize_unsigned <= expected_vsize + slack,
                        "{label}: the estimate {} sits within the slack ({slack}) above the real {}",
                        estimate.vsize_unsigned,
                        expected_vsize
                    );
                }
                let _ = &real;
            }
        }
    }
}
