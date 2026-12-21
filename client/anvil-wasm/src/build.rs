//! Composition capabilities the CLI's command layer owns: building a
//! transaction from scratch through the SAME edit ops the CLI uses
//! (an empty base transaction, then one add per row), and the
//! multisig address assembly (`anvil address encode p2sh-script` +
//! `psbt edit add-multisig-output`'s assembler-built script).

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::{tx_to_hex, widen};
use crate::tx::money_text;
use anvil_chain::ChainProfile;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::hex::DisplayHex;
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

/// The typed door: build the transaction through the edit surface.
pub fn build_tx_typed(args: &BuildArgs) -> Result<BuildView, WasmError> {
    let profile = crate::profile::parse_profile(&args.profile_id)?;
    let mut tx_hex = empty_tx_hex();
    for row in &args.inputs {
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
    for row in &args.outputs {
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
    let outcome = crate::tx::tx_edit_set_version_typed(&tx_hex, args.version, &[])?;
    let tx_hex = outcome_report_hex(&outcome);
    let outcome = crate::tx::tx_edit_set_locktime_typed(&tx_hex, args.locktime, &[])?;
    let tx_hex = outcome_report_hex(&outcome);

    let tx = crate::support::parse_tx_hex(&tx_hex)?;
    let decode = anvil_core::decode_hex(&tx_hex).map_err(WasmError::rejected)?;
    let total_in: u64 = args.inputs.iter().map(|row| row.value_sats).sum();
    let total_out: u64 = args.outputs.iter().map(|row| row.value_sats).sum();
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
    })
}

fn outcome_report_hex(outcome: &anvil_core::EditOutcome) -> String {
    tx_to_hex(&outcome.transaction)
}

/// The build as an inspection report (Card 4's result panel).
pub fn build_report(view: &BuildView) -> InspectionReport {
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
            Row::sats("Fee", view.fee_sats),
            Row::number("Estimated size (vbytes)", view.vsize),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The transaction is built and unsigned; the fee is exact because every input carried its value.".into(),
            reason: "The build ran through the same pure edit ops the CLI uses, from an empty base transaction.".into(),
            evidence: vec![format!("fee {}", money_text(view.fee_sats))],
            next_action: "Verify the transaction, then sign every input before broadcasting.".into(),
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
