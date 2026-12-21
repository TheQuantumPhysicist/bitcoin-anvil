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
use bitcoin::Amount;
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

/// One loaded input row: only the facts a serialized transaction
/// carries. A serialized transaction contains neither the previous
/// outputs' amounts nor their scriptPubKeys, so those two builder
/// fields are absent here by construction -- the UI leaves them empty
/// with their hints intact and the fee math names what is missing
/// (D-2-5). Witness data and scriptSigs are not carried either: the
/// builder assembles unsigned transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadInputRow {
    pub previous_txid: String,
    pub previous_vout: u32,
    pub sequence: u32,
}

/// One loaded output row, already in the builder row's own forms: the
/// "Output type" select value and the "Destination" field value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadOutputRow {
    pub value_sats: u64,
    /// One of the builder's select values: "Address", "Raw script",
    /// "Multisig" or "OP_RETURN".
    pub kind: &'static str,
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
/// destination form ("Multisig", "OP_RETURN") is chosen only where
/// it rebuilds the output's exact scriptPubKey bytes; every other
/// output lands as a raw script, which is always exact.
pub fn tx_load_view_typed(tx_hex: &str) -> Result<TxLoadView, WasmError> {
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
                let (kind, destination) =
                    load_destination(&output.script_pubkey_hex, output.script_class);
                LoadOutputRow {
                    value_sats: output.value.to_sat(),
                    kind,
                    destination,
                }
            })
            .collect(),
    })
}

/// The builder's typed form for one decoded output: the typed kinds
/// only where a rebuild reproduces the script byte for byte, the raw
/// script otherwise.
fn load_destination(
    script_pubkey_hex: &str,
    class: anvil_core::ScriptClass,
) -> (&'static str, String) {
    match class {
        anvil_core::ScriptClass::OpReturn => typed_op_return(script_pubkey_hex),
        anvil_core::ScriptClass::Multisig => typed_multisig(script_pubkey_hex),
        _ => ("Raw script", script_pubkey_hex.to_string()),
    }
}

/// The OP_RETURN form when the script is exactly the builder's
/// OP_RETURN <data push> construction; the raw script otherwise.
fn typed_op_return(script_pubkey_hex: &str) -> (&'static str, String) {
    let fallback = ("Raw script", script_pubkey_hex.to_string());
    let Ok(script) = ScriptBuf::from_hex(script_pubkey_hex) else {
        return fallback;
    };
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
fn typed_multisig(script_pubkey_hex: &str) -> (&'static str, String) {
    let fallback = ("Raw script", script_pubkey_hex.to_string());
    let Ok(script) = ScriptBuf::from_hex(script_pubkey_hex) else {
        return fallback;
    };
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
    if keys.is_empty() || n != keys.len() as u64 {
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
    use std::str::FromStr as _;

    /// The committed fixture's compressed pubkey (a public captured
    /// vector, no key of any wallet): a 1-of-1 bare multisig output.
    const KEY_1: &str = "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820";

    /// A load view of a transaction the builder itself could have
    /// built: version and locktime round-trip, every input carries
    /// exactly the three facts a serialization holds (no amount, no
    /// prevout script), and each output lands in the builder's most
    /// precise exact form: P2PKH as a raw script, the OP_RETURN and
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
        let view = tx_load_view_typed(&tx_to_hex(&tx)).expect("a well-formed tx loads");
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
        assert_eq!(view.outputs[0].kind, "Raw script");
        assert_eq!(
            view.outputs[0].destination,
            tx.output[0].script_pubkey.as_bytes().as_hex().to_string()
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
        let view = tx_load_view_typed(&tx_to_hex(&tx)).expect("a well-formed tx loads");
        assert_eq!(view.version, 1);
        assert_eq!(view.outputs[0].kind, "Raw script");
        assert_eq!(
            view.outputs[0].destination,
            tx.output[0].script_pubkey.as_bytes().as_hex().to_string()
        );
    }
}
