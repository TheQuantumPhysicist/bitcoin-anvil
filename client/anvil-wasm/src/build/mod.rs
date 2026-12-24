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
use crate::support::{tx_to_hex, widen};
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
pub use plans::{LastOutputAdjustment, ReductionPlan, ReductionStep};
pub use rate::{
    CUSTOM_RATE_CAP_MILLI, CUSTOM_RATE_CAP_SAT_PER_VBYTE, CUSTOM_RATE_FLOOR_MILLI,
    CUSTOM_RATE_STEP_MILLI, can_step_rate_down, can_step_rate_up, canonical_rate_text,
    fee_sats_for, rate_bounds_message, sat_per_vbyte_to_milli, step_rate_down_milli,
    step_rate_up_milli, validate_rate_milli, validate_rate_sat_per_vbyte,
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
    })
}

/// The outpoint and sequence one draft input contributes to the
/// assembled transaction (an unsigned tx carries no amounts and no
/// prevout scripts).
struct DraftSpend {
    previous_txid: String,
    previous_vout: u32,
    sequence: u32,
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
        })
        .collect();
    assemble_draft_tx(&spends, &args.outputs, args.version, args.locktime, profile)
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
                // An unsigned transaction carries no scriptSig.
                script_sig_hex: String::new(),
                sequence: row.sequence,
                witness_items: Vec::new(),
            },
            &[],
        )?;
        tx_hex = outcome_report_hex(&outcome);
    }
    for row in outputs {
        let script_pubkey = output_script(&row.destination, profile)?;
        let outcome = crate::tx::tx_edit_add_output_typed(
            &tx_hex,
            row.value_sats,
            &script_pubkey.as_bytes().as_hex().to_string(),
            &[],
        )?;
        tx_hex = outcome_report_hex(&outcome);
    }
    // The requested version and locktime are set on the built tx: the
    // page's fields are facts about the transaction, never ignored
    // inputs (the base tx's defaults stand only when never asked).
    let outcome = crate::tx::tx_edit_set_version_typed(&tx_hex, version, &[])?;
    let tx_hex = outcome_report_hex(&outcome);
    let outcome = crate::tx::tx_edit_set_locktime_typed(&tx_hex, locktime, &[])?;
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
}

/// The fee basis the snapshot runs at, chosen by the caller: the
/// loaded transaction's own truth, or the rate estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum FeeBasis {
    /// The draft is the loaded transaction with nothing the load set
    /// edited: the fee is inputs minus outputs, the signed tx's own
    /// truth. The door downgrades to the estimate over any unknown
    /// input amount (an exact fee needs them all).
    Exact,
    /// The caller's fee rate over the unsigned transaction's size.
    Estimated,
}

/// The fee figure behind the snapshot's remainder, tagged by its
/// basis so no consumer can render an estimate as a truth or the
/// reverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "figure", rename_all = "snake_case")]
pub enum FeeFigure {
    /// The exact fee: inputs minus outputs (the exact basis, the
    /// outputs not already above the inputs).
    Exact { fee_sats: u64 },
    /// The rate estimate over the unsigned size.
    Estimated { fee_sats: u64 },
    /// No fee exists to name: the exact basis with the outputs
    /// already above the inputs (a genuinely broken draft).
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

/// The transaction checks checklist: three fixed facts about the
/// draft, computed in the ONE snapshot the strip, the checklist, and
/// the suggestions panel all render from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransactionChecks {
    pub input_amounts_known: CheckState,
    /// Coverage is not balance: a positive remainder passes (the
    /// payments plus the fee fit the inputs with room to spare).
    pub payments_and_fee_covered: CheckState,
    pub outputs_meet_dust_limits: CheckState,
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
        rows: Vec<OverAssignRow>,
        route: OverAssignRoute,
        last_output: Option<LastOutputAdjustment>,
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
    /// exact truth, the rate estimate, or nothing at all).
    pub fee: FeeFigure,
    pub vsize_unsigned: u64,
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
    /// Outputs (plus the fee figure) exceed the inputs.
    OverAssigned { sats: u64 },
}

/// The balance snapshot's typed door: the rows' totals, the unsigned
/// size, the fee figure at the caller's chosen basis, the remainder's
/// state, the checklist's three facts, and the suggestions panel's
/// surface -- all one call, so every rendered surface agrees. The
/// rate arrives on the milli basis (the strip renders at the held
/// selection's basis; the policy rate is the standing default). A
/// draft whose rows cannot assemble (a bad address or script hex) is
/// an Unknown state naming what to fix, never a refusal.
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
    let vsize_unsigned = widen(decode.vsize);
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
            },
            SuggestionSurface::NotKnown,
        );
    }
    let total_in = checked_sum(inputs.iter().map(|row| {
        row.value_sats
            .expect("all amounts are known past the all_known gate")
    }))?;
    let total_out = checked_sum(outputs.iter().map(|row| row.value_sats))?;
    let checks = |coverage: CheckState| TransactionChecks {
        input_amounts_known: CheckState::Passed,
        payments_and_fee_covered: coverage,
        outputs_meet_dust_limits: checks_dust,
    };
    let (fee, state, coverage, suggestion) = match basis {
        FeeBasis::Exact => {
            // The signed transaction's own truth: the fee is the
            // inputs minus the outputs, and the remainder is zero by
            // construction. Over-assigned is only possible when the
            // outputs already exceed the inputs (no fee exists at
            // all), and then the deficit is honest.
            match total_in.checked_sub(total_out) {
                Some(exact_fee) => (
                    FeeFigure::Exact {
                        fee_sats: exact_fee,
                    },
                    BalanceState::Balanced,
                    CheckState::Passed,
                    SuggestionSurface::NoReductions,
                ),
                None => {
                    let shortfall_sats = total_out - total_in;
                    let (rows, route) = reduction_rows_and_route(shortfall_sats, &tx, outputs);
                    (
                        FeeFigure::Absent,
                        BalanceState::OverAssigned {
                            sats: shortfall_sats,
                        },
                        CheckState::Failed,
                        SuggestionSurface::Reduce {
                            rows,
                            route,
                            last_output: None,
                        },
                    )
                }
            }
        }
        FeeBasis::Estimated => {
            let estimated_fee = rate::fee_sats_for(fee_rate_milli_sat_per_vbyte, vsize_unsigned)
                .ok_or_else(|| {
                    WasmError::msg("the entered amounts exceed what this tool can compute")
                })?;
            let remaining = i64::try_from(total_in)
                .ok()
                .and_then(|in_sats| in_sats.checked_sub(i64::try_from(total_out).ok()?))
                .and_then(|net| net.checked_sub(i64::try_from(estimated_fee).ok()?));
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
                        rows,
                        route,
                        last_output: last_output_decision(
                            &tx,
                            outputs,
                            total_in,
                            fee_rate_milli_sat_per_vbyte,
                            vsize_unsigned,
                        )?,
                    }
                }
                BalanceState::Balanced | BalanceState::Unassigned { sats: _ } => {
                    SuggestionSurface::NoReductions
                }
                BalanceState::Unknown { reason: _ } => SuggestionSurface::NotKnown,
            };
            let coverage = match &state {
                BalanceState::OverAssigned { sats: _ } => CheckState::Failed,
                BalanceState::Balanced | BalanceState::Unassigned { sats: _ } => CheckState::Passed,
                BalanceState::Unknown { reason: _ } => CheckState::NotYetKnown,
            };
            (
                FeeFigure::Estimated {
                    fee_sats: estimated_fee,
                },
                state,
                coverage,
                suggestion,
            )
        }
    };
    Ok(BalanceView {
        state,
        total_in_sats: total_in,
        total_out_sats: total_out,
        fee,
        vsize_unsigned,
        checks: checks(coverage),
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
    },
    /// The remainder cannot cover the estimated fee including the new
    /// output's size.
    FeeExceedsRemainder {
        remainder_sats: u64,
        estimated_fee_sats: u64,
    },
    /// The calculated change would be dust under the standardness dust
    /// policy.
    Dust {
        change_sats: u64,
        minimal_non_dust_sats: u64,
    },
}

/// The change editor's typed door: builds the draft plus one Address
/// change output (the value does not change the size, so a stand-in
/// amount sizes the enlarged transaction exactly), estimates the fee at
/// the dust-policy rate, and classifies the remainder against it.
pub fn change_plan_typed(
    inputs: &[InputRow],
    outputs: &[OutputRow],
    change_address: &str,
    profile_id: &str,
) -> Result<ChangePlan, WasmError> {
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
    let estimated_fee_before = rate::fee_sats_for(DUST_POLICY_RATE_MILLI, widen(base.vsize))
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
        &[],
    )?;
    let enlarged_hex = outcome_report_hex(&outcome);
    let enlarged = anvil_core::decode_hex(&enlarged_hex).map_err(WasmError::rejected)?;
    let vsize_with_change = widen(enlarged.vsize);
    let estimated_fee = rate::fee_sats_for(DUST_POLICY_RATE_MILLI, vsize_with_change)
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
    let change_output = bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(change_sats),
        script_pubkey: change_script,
    };
    match anvil_core::standardness_dust(&change_output) {
        anvil_core::DustCheck::Dust { minimal_non_dust } => Ok(ChangePlan::Dust {
            change_sats,
            minimal_non_dust_sats: minimal_non_dust.to_sat(),
        }),
        anvil_core::DustCheck::NotDust => {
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
            })
        }
    }
}

fn outcome_report_hex(outcome: &anvil_core::EditOutcome) -> String {
    tx_to_hex(&outcome.transaction)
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
/// the dust floors), and the output rows. Every Address output is a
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
    // one output per row, in row order).
    let rows: Vec<OverAssignRow> = outputs
        .iter()
        .zip(&tx.output)
        .enumerate()
        .filter(|(_at, (row, _txout))| matches_address(row))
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
            .filter(|(_at, (row, _txout))| matches_address(row))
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
    vsize_unsigned: u64,
) -> Result<Option<LastOutputAdjustment>, WasmError> {
    let last = outputs
        .iter()
        .zip(&tx.output)
        .enumerate()
        .rfind(|(_at, (row, _txout))| matches_address(row));
    match last {
        None => Ok(Some(plans::LastOutputAdjustment::NoEligibleOutput)),
        Some((at, (_row, txout))) => {
            let last_vbytes = widen(bitcoin::consensus::serialize(txout).len());
            // The output rides the assembled transaction, so its
            // serialized size is at most the transaction's: the
            // subtraction is an invariant, not a data conversion.
            let vsize_without_last = vsize_unsigned
                .checked_sub(last_vbytes)
                .expect("the last output's size is at most the draft's size");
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

/// Whether one output row is the suggestable kind: a plain Address
/// payment (the reductions are for recipients; scripts and data
/// outputs are commitments, not payments).
fn matches_address(row: &OutputRow) -> bool {
    match &row.destination {
        DestinationSpec::Address { address: _ } => true,
        DestinationSpec::RawScript {
            script_pubkey_hex: _,
        }
        | DestinationSpec::Multisig {
            required: _,
            pubkey_hexes: _,
        }
        | DestinationSpec::OpReturn { data_hex: _ } => false,
    }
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
        adjustable,
        max_give_sats,
    }
}

/// The build as an inspection report (Card 4's result panel). The fee
/// figure carries both units; the rate is an estimate because the
/// unsigned size grows once signatures land (D-2-5's honesty).
pub fn build_report(view: &BuildView) -> InspectionReport {
    let rate_text = crate::support::fee_rate_hundredths_text(view.fee_sats, view.vsize)
        .unwrap_or_else(|| "unavailable".into());
    // The version-1 lock-time warning rides the verdict's conclusion
    // (D-2-5: the honest verdict names the trap beside the facts).
    let mut conclusion = "The transaction is built and unsigned; the fee is exact because every input carried its value.".to_string();
    if let Some(warning) = lock_time_version_warning(view.version, view.locktime) {
        conclusion.push(' ');
        conclusion.push_str(&warning);
    }
    InspectionReport {
        heading: "Built transaction".into(),
        badge: Badge::new(BadgeKind::Decoded, "Built"),
        rows: vec![
            Row::hex("Unsigned transaction (hex)", view.unsigned_tx_hex.clone()),
            Row::text("TXID", view.txid.clone()),
            Row::number("Inputs", view.input_count),
            Row::number("Outputs", view.output_count),
            Row::sats("Total input", view.total_in_sats),
            Row::sats("Total output", view.total_out_sats),
            Row::text(
                "Fee",
                format!(
                    "{} sats ({} sats/vByte, estimated size)",
                    crate::support::grouped(view.fee_sats),
                    rate_text
                ),
            ),
            Row::number("Estimated size (vbytes)", view.vsize),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason: "The build applied pure edit operations to an empty base transaction, the same rules everywhere in Anvil.".into(),
            evidence: vec![format!(
                "fee {} sats at {} sats/vByte ({})",
                crate::support::grouped(view.fee_sats),
                rate_text,
                crate::support::UNSIGNED_SIZE_ESTIMATE
            )],
            next_action: "Verify the transaction, then sign every input before broadcasting.".into(),
        },
    }
}

/// One loaded input row: only the facts a serialized transaction
/// carries. A serialized transaction contains neither the previous
/// outputs' amounts nor their scriptPubKeys, so those two builder
/// fields are absent here by construction -- the UI leaves them empty
/// with their hints intact and the fee math names what is missing
/// (D-2-5). Witness data and scriptSigs are not carried either: the
/// builder assembles unsigned transactions.
///
/// The ordering is the loaded-match's multiset key order, not a
/// semantic one: a row's content sorts so either side of the match
/// compares order-free.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct LoadInputRow {
    pub previous_txid: String,
    pub previous_vout: u32,
    pub sequence: u32,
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
        version: report.version.0,
        locktime: report.locktime.to_consensus_u32(),
        inputs: report
            .inputs
            .iter()
            .map(|input| LoadInputRow {
                previous_txid: input.previous_txid.to_string(),
                previous_vout: input.previous_vout,
                sequence: input.sequence,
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
    draft_inputs.len() == loaded.inputs.len()
        && draft_outputs.len() == loaded.outputs.len()
        && multiset_equal(draft_inputs, &loaded.inputs)
        && multiset_equal(draft_outputs, &loaded.outputs)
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
            [only] => format!("Input {only}: {sentence}."),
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
                    "Input {}: Updated amount and previous output script ({}).",
                    row.index, row.script_class
                )
            } else if already.contains(&row.index) {
                format!(
                    "Input {}: Already carried this amount and previous output script ({}).",
                    row.index, row.script_class
                )
            } else {
                format!(
                    "Input {}: No input row shows its outpoint {}:{}.",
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
                "Input {}: Its row already carries its amount and previous output script.",
                index
            )),
            (_, Some(failure)) => evidence.push(format!("Input {}: {}.", index, failure.line)),
            _ => evidence.push(format!(
                "Input {}: Parent transaction was not among those provided.",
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
            version: 2,
            locktime: 0,
            inputs: vec![
                LoadInputRow {
                    previous_txid:
                        "1111111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                    previous_vout: 0,
                    sequence: 0xff_ff_ff_fe,
                },
                LoadInputRow {
                    previous_txid:
                        "2222222222222222222222222222222222222222222222222222222222222222"
                            .to_string(),
                    previous_vout: 1,
                    sequence: 0xff_ff_ff_fd,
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
            },
            BalanceInput {
                previous_txid: view.inputs[1].previous_txid.clone(),
                previous_vout: 1,
                sequence: 0xff_ff_ff_fd,
                value_sats: Some(40_000),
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
            FeeBasis::Exact,
        )
        .expect("the rows assemble");
        assert_eq!(exact.state, BalanceState::Balanced);
        assert_eq!(exact.fee, FeeFigure::Exact { fee_sats: 100 });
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
            "Input 0: Updated amount and previous output script (Nonstandard)."
        );
        assert_eq!(
            report.verdict.evidence[1],
            "Input 1: Parent transaction was not among those provided."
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
            "Input 0: Parent transaction was not among those provided."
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
            format!("Input 0: No input row shows its outpoint {txid}:0.")
        );
        assert_eq!(
            report.verdict.evidence[1],
            "Input 1: Parent transaction was not among those provided."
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
                            "Input 0: Its row already carries its amount and previous output script."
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
            "Input 0: Already carried this amount and previous output script (Nonstandard)."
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
            "Input 1: Updated amount and previous output script (Nonstandard)."
        );
        assert_eq!(
            report.verdict.evidence[1],
            "Input 0: Its row already carries its amount and previous output script."
        );
        // The 404 is ONE line on the input whose parent it was: the
        // status named, no request URL, no second technical line
        // repeating the txid, no "still missing" beside it.
        assert_eq!(report.verdict.evidence.len(), 3);
        assert_eq!(
            report.verdict.evidence[2],
            "Input 2: Parent transaction not found by this explorer (HTTP 404)."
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
                format!("Input 1: {not_found}."),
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
    /// 89,000, the fee estimate is the dust-policy rate over the
    /// unsigned size, and the remainder is what no output claims. A
    /// positive remainder PASSES coverage (coverage is not balance).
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
        assert_eq!(view.fee, FeeFigure::Estimated { fee_sats: fee });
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
            FeeFigure::Estimated { fee_sats } => fee_sats,
            other => panic!("expected the estimated figure, got {other:?}"),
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
    }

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
        let fee = match view.fee {
            FeeFigure::Estimated { fee_sats } => fee_sats,
            other => panic!("expected the estimated figure, got {other:?}"),
        };
        match view.state {
            BalanceState::OverAssigned { sats } => {
                assert_eq!(sats, 500 + fee);
            }
            other => panic!("expected over-assigned, got {other:?}"),
        }
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Failed);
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
            FeeBasis::Exact,
        )
        .expect("the rows assemble");
        assert_eq!(view.state, BalanceState::Balanced);
        assert_eq!(view.fee, FeeFigure::Exact { fee_sats: 1_000 });
        assert_eq!(view.checks.input_amounts_known, CheckState::Passed);
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Passed);
        assert_eq!(view.checks.outputs_meet_dust_limits, CheckState::Passed);
        assert_eq!(view.suggestion, SuggestionSurface::NoReductions);
    }

    /// The exact basis with one prevout amount stripped: the estimate
    /// basis takes over (the fee figure is the rate estimate), the
    /// remainder reads unknown, and the checklist's first row is the
    /// neutral dash, never a green check for an unknown fact.
    #[test]
    fn one_stripped_prevout_amount_moves_the_snapshot_to_the_estimate_basis() {
        let (inputs, outputs) = one_to_one_balance(90_000, 89_000);
        let stripped = with_amount_stripped(inputs);
        let view = balance_view_typed(
            &stripped,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact,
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

    /// The exact basis's over-assigned verdict is only possible when
    /// the outputs already exceed the inputs (a genuinely broken
    /// loaded tx): the deficit is the full gap and no fee exists to
    /// name.
    #[test]
    fn the_exact_basis_reads_over_assigned_only_when_outputs_exceed_inputs() {
        let (inputs, outputs) = one_to_one_balance(90_000, 90_100);
        let view = balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            DUST_POLICY_RATE_MILLI,
            FeeBasis::Exact,
        )
        .expect("the rows assemble");
        assert_eq!(view.state, BalanceState::OverAssigned { sats: 100 });
        assert_eq!(view.fee, FeeFigure::Absent);
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Failed);
        match &view.suggestion {
            SuggestionSurface::Reduce {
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

    /// The strip's door at a CHOSEN basis: the state and the fee
    /// compute at the rate the caller holds, not the policy rate. The
    /// apply-at-custom-rate defect's draft (one input of 90,000 sats,
    /// two P2PKH payments of 70,000 + 20,333: 119 vB, the policy fee
    /// 357): before the adjustment the shortfall is 690 at policy and
    /// 345 at 0.1 sats/vByte (fee 12); after the door's 19,988-sat
    /// remainder lands, the same draft reads BALANCED at 0.1 while it
    /// stays over-assigned by 345 at policy -- both exact, so the
    /// strip's rendered basis is the caller's choice, never a
    /// hardcoded policy figure.
    #[test]
    fn the_balance_view_computes_at_the_chosen_fee_basis() {
        let inputs = vec![BalanceInput {
            previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            previous_vout: 0,
            sequence: 0xff_ff_ff_ff,
            value_sats: Some(90_000),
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
        let fee_of = |view: &BalanceView| match view.fee {
            FeeFigure::Estimated { fee_sats } => fee_sats,
            other => panic!("expected the estimated figure, got {other:?}"),
        };
        // Before the adjustment: over-assigned at both bases, the
        // figures tracking the rate.
        let at_chosen = balance_at(100, draft(20_333));
        assert_eq!(fee_of(&at_chosen), 12);
        assert_eq!(
            at_chosen.state,
            BalanceState::OverAssigned { sats: 345 },
            "at 0.1 sats/vByte the fee is 12 and the shortfall 345"
        );
        let at_policy = balance_at(DUST_POLICY_RATE_MILLI, draft(20_333));
        assert_eq!(fee_of(&at_policy), 357);
        assert_eq!(
            at_policy.state,
            BalanceState::OverAssigned { sats: 690 },
            "at the policy rate the fee is 357 and the shortfall 690"
        );
        // After the door's remainder lands (90,000 - 70,000 - 12):
        // balanced at the chosen basis, still over-assigned at policy.
        let at_chosen = balance_at(100, draft(19_988));
        assert_eq!(fee_of(&at_chosen), 12);
        assert_eq!(at_chosen.state, BalanceState::Balanced);
        let at_policy = balance_at(DUST_POLICY_RATE_MILLI, draft(19_988));
        assert_eq!(fee_of(&at_policy), 357);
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

    /// The change plan at the estimated fee: the change is the
    /// remainder minus the fee including the new output's size, and
    /// the reconciliation numbers add up (before + delta = the
    /// enlarged fee; before-remainder + before-fee = inputs minus
    /// outputs).
    #[test]
    fn the_change_plan_addable_case_names_the_fee_including_the_output() {
        let (inputs, outputs) = one_to_one_draft(90_000, 89_000);
        let plan = change_plan_typed(
            &inputs,
            &outputs,
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
            "Mainnet",
        )
        .expect("the address decodes");
        match plan {
            ChangePlan::Addable {
                change_sats,
                remainder_before_sats,
                estimated_fee_sats,
                estimated_fee_delta_sats,
                vsize_with_change,
            } => {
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
        let (rows, route, last_output) = match &view.suggestion {
            SuggestionSurface::Reduce {
                rows,
                route,
                last_output,
            } => (rows.clone(), route.clone(), last_output.clone()),
            other => panic!("expected the reduce surface, got {other:?}"),
        };
        let shortfall = match view.state {
            BalanceState::OverAssigned { sats } => sats,
            other => panic!("expected over-assigned, got {other:?}"),
        };
        (shortfall, rows, route, last_output, view)
    }

    /// The door's numbers on a single-output over-assigned draft: the
    /// shortfall is the outputs plus the fee above the inputs, the
    /// row's proposal subtracts it exactly, the recomputed fee/size
    /// are the draft's own (a value edit changes no size), and the
    /// route is the rows-alone surface.
    #[test]
    fn a_single_payment_that_can_cover_the_shortfall_gets_one_adjustable_row() {
        let (inputs, outputs) = suggestion_draft(90_000, &[89_800]);
        let (shortfall, rows, route, _, view) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        let fee = DUST_POLICY_SAT_PER_VBYTE * view.vsize_unsigned;
        assert_eq!(view.fee, FeeFigure::Estimated { fee_sats: fee });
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
        let fee = match view.fee {
            FeeFigure::Estimated { fee_sats } => fee_sats,
            other => panic!("expected the estimated figure, got {other:?}"),
        };
        let last = rows.last().expect("the Address row exists");
        // The shortfall form: current minus shortfall...
        assert_eq!(shortfall, 80_000 + 15_000 + fee - 90_000);
        assert_eq!(last.proposed_sats, 15_000 - shortfall);
        // ...is the remainder form: inputs minus the others minus the
        // fee. One number, two readings.
        assert_eq!(last.proposed_sats, 90_000 - 80_000 - fee);
    }

    /// Multiple outputs: each Address output is its own row (the
    /// same shortfall subtracted from each), transaction order is
    /// kept, and non-Address outputs get NO row at all (data and
    /// script outputs are never reduced).
    #[test]
    fn each_address_output_is_one_row_and_other_kinds_are_never_touched() {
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
        assert_eq!(rows.len(), 2, "only the Address outputs");
        assert_eq!(route, OverAssignRoute::Single);
        assert_eq!(rows[0].index, 0);
        assert_eq!(rows[1].index, 1, "transaction order, the OP_RETURN skipped");
        assert_eq!(rows[0].current_sats, 60_000);
        assert_eq!(rows[1].current_sats, 45_000);
        assert_eq!(rows[0].proposed_sats, 60_000 - shortfall);
        assert_eq!(rows[1].proposed_sats, 45_000 - shortfall);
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

    /// A draft whose ONLY outputs carry no reducible capacity at all
    /// (no Address payments) lands on the add-input route with the
    /// whole shortfall uncovered: payments that cannot shrink are
    /// never suggested. The last payment's decision is the typed
    /// no-eligible state: there is nothing to adjust.
    #[test]
    fn a_draft_without_eligible_payments_names_the_whole_shortfall_uncovered() {
        let outputs = vec![OutputRow {
            value_sats: 89_990,
            destination: DestinationSpec::OpReturn {
                data_hex: "616e76696c".into(),
            },
        }];
        let (inputs, _) = one_to_one_balance(90_000, 0);
        let (shortfall, rows, route, last_output, _) =
            over_assign_surface(&inputs, &outputs, DUST_POLICY_RATE_MILLI);
        let OverAssignRoute::NeedsInput { uncovered_sats } = &route else {
            panic!("expected the add-input route, got {route:?}");
        };
        assert_eq!(*uncovered_sats, shortfall);
        assert!(rows.is_empty(), "no Address output, no rows");
        assert_eq!(
            last_output,
            Some(plans::LastOutputAdjustment::NoEligibleOutput)
        );
    }

    /// A draft that is balanced or unassigned reads the quiet
    /// no-reductions surface: nothing needs reducing, the checklist
    /// remains. The balanced case spends the input minus the door's
    /// own estimated fee (the figure read from the first view).
    #[test]
    fn a_non_over_assigned_draft_reads_the_no_reductions_surface() {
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
        assert_eq!(view.suggestion, SuggestionSurface::NoReductions);
        assert_eq!(view.checks.payments_and_fee_covered, CheckState::Passed);
        let fee = match view.fee {
            FeeFigure::Estimated { fee_sats } => fee_sats,
            other => panic!("expected the estimated figure, got {other:?}"),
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

    /// The linear table on the fixture shape: the chosen rate
    /// replaces the door's fee basis, and the fee and shortfall move
    /// linearly with it (fee ceil(r x 97), shortfall 19,854 + fee),
    /// exact to the sat; the rates arrive on the milli basis:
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
        assert_eq!(view.fee, FeeFigure::Estimated { fee_sats: want_fee });
        assert_eq!(view.vsize_unsigned, 97);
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
        assert_eq!(view.fee, FeeFigure::Estimated { fee_sats: 97 });
        assert_eq!(view.vsize_unsigned, 97);
        assert_eq!(view.suggestion, SuggestionSurface::NoReductions);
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
        let shortfall_of = |view: &BalanceView| match &view.state {
            BalanceState::OverAssigned { sats } => *sats,
            other => panic!("expected over-assigned, got {other:?}"),
        };
        let OverAssignRoute::Plans { plans: plans_three } = &at_three_route else {
            panic!("expected plans at the policy rate, got {at_three_route:?}");
        };
        let OverAssignRoute::Plans { plans: plans_ten } = &at_ten_route else {
            panic!("expected plans at rate 10, got {at_ten_route:?}");
        };
        assert!(shortfall_of(&at_three) < shortfall_of(&at_ten));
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
        assert_eq!(
            view.fee,
            FeeFigure::Estimated {
                fee_sats: 1_000 * 97
            }
        );
    }
}
