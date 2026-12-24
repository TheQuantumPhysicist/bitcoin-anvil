//! Structured decode of raw transactions into report types.
//!
//! - Parse runs bitcoin's consensus decoder; the report adds the domain facts
//!   the engine does not expose: locally computed txid/wtxid, asm, script
//!   classification, size families, RBF flag.
//! - Decoding is NOT validation: a `DecodeReport` says nothing about
//!   structural validity, signatures, consensus, or policy. Layered status
//!   lives in `validity`.
//! - Money fields serialize as integer satoshis (see `serde_sats`).

use crate::serde_sats::amount_as_sat;
use anvil_script::{ItemPayload, disassemble, to_asm_string};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::deserialize;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Script, ScriptBuf, Transaction, Txid, Wtxid};
use serde::Serialize;
use thiserror::Error;

/// Decode failures, structured by class. Never a bare string.
#[derive(Debug, Error)]
pub enum DecodeError {
    /// The input is not valid hexadecimal.
    #[error("input is not valid hexadecimal: {0}")]
    Hex(#[from] bitcoin::hex::HexToBytesError),
    /// The byte stream ended before a complete transaction.
    #[error("transaction data is truncated")]
    Truncated,
    /// A count (input, output, script, witness item) requested an excessive
    /// allocation.
    #[error("excessive count while decoding")]
    ExcessiveCount,
    /// A varint was encoded non-minimally or oversized.
    #[error("nonminimal or oversized varint encoding")]
    NonMinimalVarInt,
    /// Any other consensus-decode failure, carrying the engine's static detail.
    #[error("malformed transaction: {detail}")]
    Malformed {
        /// Static detail from the engine's decoder.
        detail: &'static str,
    },
}

/// Best-effort classification of an output's scriptPubKey form.
///
/// Best effort by design: unknown or exotic scripts are `NonStandard`,
/// never guessed into a near-miss class. The verdict is honest, not an
/// error: a nonstandard output decodes and renders like any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::EnumIter)]
pub enum ScriptClass {
    /// Pay-to-pubkey-hash (legacy).
    P2pkh,
    /// Pay-to-script-hash (legacy).
    P2sh,
    /// Pay-to-witness-pubkey-hash (v0 segwit).
    P2wpkh,
    /// Pay-to-witness-script-hash (v0 segwit).
    P2wsh,
    /// Pay-to-taproot (v1 witness).
    P2tr,
    /// Pay-to-public-key (bare key + OP_CHECKSIG).
    P2pk,
    /// Data-carrying OP_RETURN output.
    OpReturn,
    /// Bare multisig (OP_m <pubkeys> OP_n OP_CHECKMULTISIG) with its
    /// threshold m and key count n.
    Multisig {
        /// Required signatures (the OP_m threshold).
        m: u8,
        /// Total keys (the OP_n count).
        n: u8,
    },
    /// A scriptPubKey made only of data pushes: data carried bare,
    /// without OP_RETURN.
    BareData,
    /// Anything the classifier cannot name.
    NonStandard,
}

impl core::fmt::Display for ScriptClass {
    // A hand-written match is deliberate here: strum's derive renders a
    // variant name only, and Multisig carries its m-of-n data. A new
    // variant must decide its own canonical name below.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ScriptClass::P2pkh => write!(f, "P2PKH"),
            ScriptClass::P2sh => write!(f, "P2SH"),
            ScriptClass::P2wpkh => write!(f, "P2WPKH"),
            ScriptClass::P2wsh => write!(f, "P2WSH"),
            ScriptClass::P2tr => write!(f, "P2TR"),
            ScriptClass::P2pk => write!(f, "P2PK"),
            ScriptClass::OpReturn => write!(f, "OP_RETURN"),
            ScriptClass::Multisig { m, n } => write!(f, "Multisig {m}-of-{n}"),
            ScriptClass::BareData => write!(f, "Bare data"),
            ScriptClass::NonStandard => write!(f, "Nonstandard"),
        }
    }
}

/// One input's decoded facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputReport {
    /// Outpoint txid of the spent output.
    pub previous_txid: Txid,
    /// Outpoint index of the spent output.
    pub previous_vout: u32,
    /// scriptSig bytes, hex.
    pub script_sig_hex: String,
    /// scriptSig as Core-compatible asm (empty string for an empty script).
    pub script_sig_asm: String,
    /// Raw sequence value.
    pub sequence: u32,
    /// Whether the sequence signals replaceability (BIP 125).
    pub rbf: bool,
    /// Witness stack items, hex, in stack order; empty for legacy inputs.
    pub witness_items: Vec<String>,
}

/// One output's decoded facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutputReport {
    /// Output value in satoshis.
    #[serde(serialize_with = "amount_as_sat")]
    pub value: bitcoin::Amount,
    /// scriptPubKey bytes, hex.
    pub script_pubkey_hex: String,
    /// scriptPubKey as Core-compatible asm.
    pub script_pubkey_asm: String,
    /// Best-effort script type classification.
    pub script_class: ScriptClass,
}

/// Full decode report of one raw transaction.
///
/// All fields are facts about the parsed bytes. Nothing here is a validity
/// claim: a transaction that decodes is not thereby valid or safe to
/// broadcast (spec section 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecodeReport {
    /// txid: double-SHA256 of the legacy serialization, computed locally from
    /// the raw bytes (always computed here, never taken from input).
    pub txid: Txid,
    /// wtxid: double-SHA256 of the full serialization including witness.
    pub wtxid: Wtxid,
    /// Protocol version.
    pub version: Version,
    /// Locktime.
    pub locktime: LockTime,
    /// Per-input facts, in input order.
    pub inputs: Vec<InputReport>,
    /// Per-output facts, in output order.
    pub outputs: Vec<OutputReport>,
    /// Total serialized size including witness data (bytes).
    pub total_size: usize,
    /// Stripped size: serialization with witness data removed, excluding the
    /// segwit marker/flag pair (BIP 141 BaseSize).
    pub stripped_size: usize,
    /// Virtual size: weight units divided by 4, rounded up (BIP 141).
    pub vsize: usize,
    /// Transaction weight units (BIP 141: 3 * stripped + total).
    pub weight: u64,
}

/// Decode a raw transaction from hex and report its facts.
pub fn decode_hex(hex_str: &str) -> Result<DecodeReport, DecodeError> {
    let raw = Vec::from_hex(hex_str)?;
    decode(&raw)
}

/// Decode a raw transaction from bytes and report its facts.
pub fn decode(raw: &[u8]) -> Result<DecodeReport, DecodeError> {
    let tx = parse_tx(raw)?;
    Ok(report_of(&tx))
}

/// Parse a raw transaction from bytes with the engine's consensus decoder.
///
/// The shared parse seam: `decode` builds its report on this, and `validity`
/// reuses it so both layers classify parse failures identically. Trailing
/// bytes fail: the decoder must consume the data exactly.
pub fn parse_tx(raw: &[u8]) -> Result<Transaction, DecodeError> {
    deserialize::<Transaction>(raw).map_err(|engine_error| match engine_error {
        bitcoin::consensus::encode::Error::Io(_) => {
            // Decoding from an in-memory slice can only fail on EOF; the
            // engine routes end-of-data through its io abstraction.
            DecodeError::Truncated
        }
        bitcoin::consensus::encode::Error::OversizedVectorAllocation {
            requested: _,
            max: _,
        } => DecodeError::ExcessiveCount,
        bitcoin::consensus::encode::Error::NonMinimalVarInt
        | bitcoin::consensus::encode::Error::OversizedVarInt => DecodeError::NonMinimalVarInt,
        bitcoin::consensus::encode::Error::ParseFailed(detail) => DecodeError::Malformed { detail },
        // The engine's error enum is non_exhaustive: absorb future variants
        // into Malformed so an upstream addition degrades to a class, never
        // a panic or a silent pass.
        _ => DecodeError::Malformed {
            detail: "malformed transaction encoding",
        },
    })
}

/// Build the report from a parsed transaction.
fn report_of(tx: &Transaction) -> DecodeReport {
    DecodeReport {
        txid: tx.compute_txid(),
        wtxid: tx.compute_wtxid(),
        version: tx.version,
        locktime: tx.lock_time,
        inputs: tx.input.iter().map(input_report).collect(),
        outputs: tx.output.iter().map(output_report).collect(),
        total_size: tx.total_size(),
        stripped_size: tx.base_size(),
        vsize: tx.vsize(),
        weight: tx.weight().to_wu(),
    }
}

/// Facts of one input.
fn input_report(txin: &bitcoin::TxIn) -> InputReport {
    InputReport {
        previous_txid: txin.previous_output.txid,
        previous_vout: txin.previous_output.vout,
        script_sig_hex: script_hex(&txin.script_sig),
        script_sig_asm: to_asm_string(&txin.script_sig),
        sequence: txin.sequence.to_consensus_u32(),
        rbf: txin.sequence.is_rbf(),
        witness_items: txin
            .witness
            .iter()
            .map(|item| item.as_hex().to_string())
            .collect(),
    }
}

/// Facts of one output.
fn output_report(txout: &bitcoin::TxOut) -> OutputReport {
    OutputReport {
        value: txout.value,
        script_pubkey_hex: script_hex(&txout.script_pubkey),
        script_pubkey_asm: to_asm_string(&txout.script_pubkey),
        script_class: classify(txout.script_pubkey.as_script()),
    }
}

/// Lowercase hex of script bytes.
fn script_hex(script: &ScriptBuf) -> String {
    script.as_bytes().as_hex().to_string()
}

/// Best-effort classification, checked so that no earlier class can swallow a
/// later one: OP_RETURN first, then the fixed forms, then the push-shape
/// forms (bare multisig, bare data). Shared seam: anvil-psbt reuses it to
/// classify PSBT UTXO scripts.
pub fn classify(script: &Script) -> ScriptClass {
    if script.is_op_return() {
        ScriptClass::OpReturn
    } else if script.is_p2pkh() {
        ScriptClass::P2pkh
    } else if script.is_p2sh() {
        ScriptClass::P2sh
    } else if script.is_p2wpkh() {
        ScriptClass::P2wpkh
    } else if script.is_p2wsh() {
        ScriptClass::P2wsh
    } else if script.is_p2tr() {
        ScriptClass::P2tr
    } else if script.is_p2pk() {
        ScriptClass::P2pk
    } else if let Some((m, n)) = multisig_threshold(script) {
        ScriptClass::Multisig { m, n }
    } else if is_bare_data(script) {
        ScriptClass::BareData
    } else {
        ScriptClass::NonStandard
    }
}

/// Bare-multisig shape check per Core's `IsPayToMultisig`: OP_m, exactly n
/// data pushes, OP_n, OP_CHECKMULTISIG, with 1 <= m <= n <= 16. Returns the
/// threshold (m) and key count (n) the shape names.
fn multisig_threshold(script: &Script) -> Option<(u8, u8)> {
    let items = disassemble(script);
    if items.len() < 4 {
        return None;
    }
    // One exhaustive match per site: a new `ItemPayload` variant must
    // decide here whether it can open, close, or carry a bare multisig.
    let m_op = match items.first().map(|item| item.payload) {
        Some(ItemPayload::Opcode(op)) => op,
        Some(ItemPayload::Push { opcode: _, data: _ })
        | Some(ItemPayload::Truncated { opcode: _ })
        | None => return None,
    };
    let n_op = match items.get(items.len() - 2).map(|item| item.payload) {
        Some(ItemPayload::Opcode(op)) => op,
        Some(ItemPayload::Push { opcode: _, data: _ })
        | Some(ItemPayload::Truncated { opcode: _ })
        | None => return None,
    };
    let last_op = match items.last().map(|item| item.payload) {
        Some(ItemPayload::Opcode(op)) => op,
        Some(ItemPayload::Push { opcode: _, data: _ })
        | Some(ItemPayload::Truncated { opcode: _ })
        | None => return None,
    };
    if last_op.to_u8() != bitcoin::opcodes::all::OP_CHECKMULTISIG.to_u8() {
        return None;
    }
    // OP_1..OP_16 encode 1..=16 as bytes 0x51..=0x60; OP_0 underflows
    // to None, and 1..=16 is exactly the legal m and n range.
    let (Some(m), Some(n)) = (
        m_op.to_u8().checked_sub(0x50),
        n_op.to_u8().checked_sub(0x50),
    ) else {
        return None;
    };
    let key_count_ok = usize::from(n) + 3 == items.len();
    let middle_pushes_only = items[1..items.len() - 2]
        .iter()
        .all(|item| match item.payload {
            ItemPayload::Push { opcode: _, data: _ } => true,
            ItemPayload::Opcode(_) | ItemPayload::Truncated { opcode: _ } => false,
        });
    (m <= n && key_count_ok && middle_pushes_only).then_some((m, n))
}

/// Bare-data shape: the script's every instruction is a complete data
/// push, at least one of them, with no opcode at all. An OP_RETURN-led
/// script classifies earlier (OpReturn); a truncated push is malformed,
/// not data, and lands in NonStandard.
fn is_bare_data(script: &Script) -> bool {
    let mut pushes = 0usize;
    for item in disassemble(script) {
        match item.payload {
            ItemPayload::Push { opcode: _, data: _ } => pushes += 1,
            ItemPayload::Opcode(_) | ItemPayload::Truncated { opcode: _ } => return false,
        }
    }
    pushes > 0
}

#[cfg(test)]
mod tests;
