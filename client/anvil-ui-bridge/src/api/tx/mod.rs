//! Transaction tools over `anvil-core`: structured decode, byte-level
//! structure, layered validity, fee arithmetic, field diff, and the
//! pure edit operations.
//!
//! - Every function maps-and-forwards to one `anvil-core` entry point;
//!   the `*Frb` types are Dart-friendly mirrors of the engine's report
//!   types, converted by exhaustive `From` impls so a new engine field
//!   or variant fails this build until it is mirrored.
//! - Mirror index/offset fields are `u64` (the Dart side's `int` is
//!   64-bit); the engine's `usize` widens losslessly in
//!   `crate::api::widen`.

use crate::api::{BridgeError, narrow, parse_raw, tx_to_hex, widen};
use anvil_core::{
    ByteField, DecodeReport, EditOutcome, EditedField, FeeEstimate, InputChanged, InputListDiff,
    InputReport, InputStructure, InvalidatedInput, InvalidationReason, MarkerFlag, OutputChanged,
    OutputListDiff, OutputReport, OutputStructure, ParseStatus, ScriptClass, SignatureEvidence,
    SignatureLayer, SignatureStatus, SignatureUnknownReason, StructuralIssue, StructuralStatus,
    StructureReport, TransactionDiff, ValidityReport, VarInt, WitnessItemStructure,
    WitnessStackStructure, add_input, add_output, decode_hex, diff, fee, fee_rate, remove_input,
    remove_output, reorder_input, reorder_output, replace_input, replace_output, set_locktime,
    set_sequence, set_version, standardness_dust, structure, validity_hex,
};
use bitcoin::hex::DisplayHex;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, Txid, Witness};
use std::str::FromStr;
use strum::Display as StrumDisplay;

/// The bridge's transaction-decode report.
///
/// Mirror of `anvil_core::DecodeReport`; all facts, no validity claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeReportFrb {
    /// txid: computed locally from the raw bytes, display order.
    pub txid: String,
    /// wtxid: computed locally, display order.
    pub wtxid: String,
    /// Protocol version.
    pub version: i32,
    /// Locktime, consensus encoding (height or unix timestamp).
    pub locktime: u32,
    /// Per-input facts, in input order.
    pub inputs: Vec<TxInputReportFrb>,
    /// Per-output facts, in output order.
    pub outputs: Vec<TxOutputReportFrb>,
    /// Total serialized size including witness data (bytes).
    pub total_size: u64,
    /// Stripped size (BIP 141 base size).
    pub stripped_size: u64,
    /// Virtual size, rounded up (BIP 141).
    pub vsize: u64,
    /// Weight units (BIP 141: 3 * stripped + total).
    pub weight: u64,
}

/// Mirror of the engine's per-input decode report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInputReportFrb {
    /// Outpoint txid of the spent output, display order.
    pub previous_txid: String,
    /// Outpoint index of the spent output.
    pub previous_vout: u32,
    /// scriptSig bytes, hex.
    pub script_sig_hex: String,
    /// scriptSig as Core-compatible asm (empty when empty).
    pub script_sig_asm: String,
    /// Raw sequence value.
    pub sequence: u32,
    /// Whether the sequence signals replaceability (BIP 125).
    pub rbf: bool,
    /// Witness stack items, hex, stack order; empty for legacy inputs.
    pub witness_items: Vec<String>,
}

/// Mirror of the engine's per-output decode report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutputReportFrb {
    /// Output value in satoshis.
    pub value_sat: u64,
    /// scriptPubKey bytes, hex.
    pub script_pubkey_hex: String,
    /// scriptPubKey as Core-compatible asm.
    pub script_pubkey_asm: String,
    /// Best-effort script type classification.
    pub script_class: ScriptClassFrb,
}

/// Mirror of the engine's `ScriptClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum ScriptClassFrb {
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
    /// Data-carrying `OP_RETURN` output.
    OpReturn,
    /// Bare multisig (`OP_m <pubkeys> OP_n OP_CHECKMULTISIG`).
    Multisig,
    /// Anything the classifier cannot name.
    Unknown,
}

impl From<ScriptClass> for ScriptClassFrb {
    fn from(class: ScriptClass) -> Self {
        match class {
            ScriptClass::P2pkh => Self::P2pkh,
            ScriptClass::P2sh => Self::P2sh,
            ScriptClass::P2wpkh => Self::P2wpkh,
            ScriptClass::P2wsh => Self::P2wsh,
            ScriptClass::P2tr => Self::P2tr,
            ScriptClass::OpReturn => Self::OpReturn,
            ScriptClass::Multisig => Self::Multisig,
            ScriptClass::Unknown => Self::Unknown,
        }
    }
}

impl From<&DecodeReport> for DecodeReportFrb {
    fn from(report: &DecodeReport) -> Self {
        Self {
            txid: report.txid.to_string(),
            wtxid: report.wtxid.to_string(),
            version: report.version.0,
            locktime: report.locktime.to_consensus_u32(),
            inputs: report.inputs.iter().map(TxInputReportFrb::from).collect(),
            outputs: report.outputs.iter().map(TxOutputReportFrb::from).collect(),
            total_size: widen(report.total_size),
            stripped_size: widen(report.stripped_size),
            vsize: widen(report.vsize),
            weight: report.weight,
        }
    }
}

impl From<&InputReport> for TxInputReportFrb {
    fn from(report: &InputReport) -> Self {
        Self {
            previous_txid: report.previous_txid.to_string(),
            previous_vout: report.previous_vout,
            script_sig_hex: report.script_sig_hex.clone(),
            script_sig_asm: report.script_sig_asm.clone(),
            sequence: report.sequence,
            rbf: report.rbf,
            witness_items: report.witness_items.clone(),
        }
    }
}

impl From<&OutputReport> for TxOutputReportFrb {
    fn from(report: &OutputReport) -> Self {
        Self {
            value_sat: report.value.to_sat(),
            script_pubkey_hex: report.script_pubkey_hex.clone(),
            script_pubkey_asm: report.script_pubkey_asm.clone(),
            script_class: report.script_class.into(),
        }
    }
}

/// Mirror of the engine's `ByteField` byte-span record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteFieldFrb {
    /// Offset of the field's first byte in the raw transaction.
    pub offset: u64,
    /// Field length in bytes.
    pub byte_len: u64,
}

impl From<&ByteField> for ByteFieldFrb {
    fn from(field: &ByteField) -> Self {
        Self {
            offset: widen(field.offset),
            byte_len: widen(field.byte_len),
        }
    }
}

/// Mirror of the engine's `VarInt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarIntFrb {
    /// The decoded value.
    pub value: u64,
    /// Offset of the first encoded byte.
    pub offset: u64,
    /// Number of encoded bytes (1, 3, 5, or 9).
    pub byte_len: u64,
    /// Whether the encoding is the minimal one for `value`.
    pub canonical: bool,
}

impl From<&VarInt> for VarIntFrb {
    fn from(varint: &VarInt) -> Self {
        Self {
            value: varint.value,
            offset: widen(varint.offset),
            byte_len: widen(varint.byte_len),
            canonical: varint.canonical,
        }
    }
}

/// Mirror of the engine's segwit `MarkerFlag` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerFlagFrb {
    /// Offset of the marker byte (always 4).
    pub marker_offset: u64,
    /// Offset of the flag byte (always 5).
    pub flag_offset: u64,
}

impl From<&MarkerFlag> for MarkerFlagFrb {
    fn from(flag: &MarkerFlag) -> Self {
        Self {
            marker_offset: widen(flag.marker_offset),
            flag_offset: widen(flag.flag_offset),
        }
    }
}

/// Mirror of the engine's per-input byte layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxInputStructureFrb {
    /// Previous txid bytes, little-endian wire order.
    pub previous_txid: ByteFieldFrb,
    /// Previous output index.
    pub previous_vout: ByteFieldFrb,
    /// scriptSig length varint.
    pub script_sig_len: VarIntFrb,
    /// scriptSig bytes (the script boundary).
    pub script_sig: ByteFieldFrb,
    /// Sequence bytes.
    pub sequence: ByteFieldFrb,
}

impl From<&InputStructure> for TxInputStructureFrb {
    fn from(input: &InputStructure) -> Self {
        Self {
            previous_txid: ByteFieldFrb::from(&input.previous_txid),
            previous_vout: ByteFieldFrb::from(&input.previous_vout),
            script_sig_len: VarIntFrb::from(&input.script_sig_len),
            script_sig: ByteFieldFrb::from(&input.script_sig),
            sequence: ByteFieldFrb::from(&input.sequence),
        }
    }
}

/// Mirror of the engine's per-output byte layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOutputStructureFrb {
    /// Value bytes, little-endian satoshis.
    pub value: ByteFieldFrb,
    /// scriptPubKey length varint.
    pub script_pubkey_len: VarIntFrb,
    /// scriptPubKey bytes (the script boundary).
    pub script_pubkey: ByteFieldFrb,
}

impl From<&OutputStructure> for TxOutputStructureFrb {
    fn from(output: &OutputStructure) -> Self {
        Self {
            value: ByteFieldFrb::from(&output.value),
            script_pubkey_len: VarIntFrb::from(&output.script_pubkey_len),
            script_pubkey: ByteFieldFrb::from(&output.script_pubkey),
        }
    }
}

/// Mirror of the engine's per-witness-item byte layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessItemStructureFrb {
    /// Item length varint.
    pub len: VarIntFrb,
    /// Item bytes.
    pub data: ByteFieldFrb,
}

impl From<&WitnessItemStructure> for WitnessItemStructureFrb {
    fn from(item: &WitnessItemStructure) -> Self {
        Self {
            len: VarIntFrb::from(&item.len),
            data: ByteFieldFrb::from(&item.data),
        }
    }
}

/// Mirror of the engine's per-input witness stack layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessStackStructureFrb {
    /// Item count varint.
    pub item_count: VarIntFrb,
    /// Item layouts, in stack order.
    pub items: Vec<WitnessItemStructureFrb>,
}

impl From<&WitnessStackStructure> for WitnessStackStructureFrb {
    fn from(stack: &WitnessStackStructure) -> Self {
        Self {
            item_count: VarIntFrb::from(&stack.item_count),
            items: stack
                .items
                .iter()
                .map(WitnessItemStructureFrb::from)
                .collect(),
        }
    }
}

/// Mirror of the engine's `StructureReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureReportFrb {
    /// Version bytes (4, little-endian).
    pub version: ByteFieldFrb,
    /// Marker/flag pair when the serialization is segwit.
    pub marker_flag: Option<MarkerFlagFrb>,
    /// Input count varint.
    pub input_count: VarIntFrb,
    /// Input layouts, in input order.
    pub inputs: Vec<TxInputStructureFrb>,
    /// Output count varint.
    pub output_count: VarIntFrb,
    /// Output layouts, in output order.
    pub outputs: Vec<TxOutputStructureFrb>,
    /// Witness stack layouts, one per input; empty for legacy.
    pub witnesses: Vec<WitnessStackStructureFrb>,
    /// Locktime bytes (4, little-endian).
    pub lock_time: ByteFieldFrb,
    /// Total length of the raw transaction in bytes.
    pub total_len: u64,
}

impl From<&StructureReport> for StructureReportFrb {
    fn from(report: &StructureReport) -> Self {
        Self {
            version: ByteFieldFrb::from(&report.version),
            marker_flag: report.marker_flag.as_ref().map(MarkerFlagFrb::from),
            input_count: VarIntFrb::from(&report.input_count),
            inputs: report
                .inputs
                .iter()
                .map(TxInputStructureFrb::from)
                .collect(),
            output_count: VarIntFrb::from(&report.output_count),
            outputs: report
                .outputs
                .iter()
                .map(TxOutputStructureFrb::from)
                .collect(),
            witnesses: report
                .witnesses
                .iter()
                .map(WitnessStackStructureFrb::from)
                .collect(),
            lock_time: ByteFieldFrb::from(&report.lock_time),
            total_len: widen(report.total_len),
        }
    }
}

/// Mirror of the engine's parse-layer status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatusFrb {
    /// The bytes parse as a transaction. Not a validity claim.
    Ok,
    /// The bytes do not parse; later layers were not reached.
    Error {
        /// The parse failure class, as the engine spells it.
        failure: String,
    },
}

// TODO(api): `anvil_core` does not re-export `ParseErrorClass`, so the
// class cannot be matched exhaustively here; it travels as its `Debug`
// spelling, which for the unit variants IS the variant name ("Hex",
// "Truncated", ...). Widen into a typed mirror once the engine
// re-exports the class; the reason for postponing is crate ownership,
// not will.
fn parse_failure_spelling(class: &impl std::fmt::Debug) -> String {
    format!("{class:?}")
}

impl From<&ParseStatus> for ParseStatusFrb {
    fn from(status: &ParseStatus) -> Self {
        match status {
            ParseStatus::Ok => Self::Ok,
            ParseStatus::Error(class) => Self::Error {
                failure: parse_failure_spelling(class),
            },
        }
    }
}

/// Mirror of the engine's `StructureError` (the validity layer's layout
/// mismatch carries one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructureErrorFrb {
    /// The raw data ended before the structure was complete.
    TooShort {
        /// Offset where the missing bytes start.
        offset: u64,
        /// How many bytes the next field needs.
        needed: u64,
    },
    /// A length or count varint exceeds what the data can address.
    VarIntTooLarge {
        /// Offset of the varint's first byte.
        offset: u64,
        /// The encoded value.
        value: u64,
    },
    /// A count varint disagreed with the parsed transaction.
    CountMismatch {
        /// Count encoded in the raw bytes.
        reported: u64,
        /// Count in the parsed transaction.
        actual: u64,
        /// Which count disagreed, as the engine spells it.
        what: String,
    },
    /// Bytes remained after the complete structure.
    TrailingBytes {
        /// Offset of the first trailing byte.
        offset: u64,
    },
    /// A 0x00 marker byte was followed by a flag other than 0x01.
    UnsupportedSegwitFlag {
        /// Offset of the offending flag byte.
        offset: u64,
        /// The flag byte's value.
        flag: u8,
    },
}

impl From<&anvil_core::StructureError> for StructureErrorFrb {
    fn from(error: &anvil_core::StructureError) -> Self {
        match error {
            anvil_core::StructureError::TooShort { offset, needed } => Self::TooShort {
                offset: widen(*offset),
                needed: widen(*needed),
            },
            anvil_core::StructureError::VarIntTooLarge { offset, value } => Self::VarIntTooLarge {
                offset: widen(*offset),
                value: *value,
            },
            anvil_core::StructureError::CountMismatch {
                reported,
                actual,
                what,
            } => Self::CountMismatch {
                reported: *reported,
                actual: widen(*actual),
                // Same reason as `parse_failure_spelling`: the kind's
                // type is not re-exported by `anvil_core`, so it cannot
                // be matched exhaustively; the unit-variant `Debug`
                // spelling is the variant name.
                what: parse_failure_spelling(what),
            },
            anvil_core::StructureError::TrailingBytes { offset } => Self::TrailingBytes {
                offset: widen(*offset),
            },
            anvil_core::StructureError::UnsupportedSegwitFlag { offset, flag } => {
                Self::UnsupportedSegwitFlag {
                    offset: widen(*offset),
                    flag: *flag,
                }
            }
        }
    }
}

/// Mirror of the engine's `StructuralIssue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructuralIssueFrb {
    /// No inputs: consensus cannot accept the transaction.
    EmptyInputs,
    /// No outputs: consensus cannot accept the transaction.
    EmptyOutputs,
    /// Unexpected trailing bytes.
    TrailingBytes {
        /// Offset of the first trailing byte.
        offset: u64,
    },
    /// The byte walk disagreed with the parsed transaction.
    LayoutMismatch {
        /// The walk's own structured complaint.
        detail: StructureErrorFrb,
    },
}

impl From<&StructuralIssue> for StructuralIssueFrb {
    fn from(issue: &StructuralIssue) -> Self {
        match issue {
            StructuralIssue::EmptyInputs => Self::EmptyInputs,
            StructuralIssue::EmptyOutputs => Self::EmptyOutputs,
            StructuralIssue::TrailingBytes { offset } => Self::TrailingBytes {
                offset: widen(*offset),
            },
            StructuralIssue::LayoutMismatch(error) => Self::LayoutMismatch {
                detail: error.as_ref().into(),
            },
        }
    }
}

/// Mirror of the engine's structural-layer status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructuralStatusFrb {
    /// Shape is sound. Not a validity claim beyond shape.
    Ok,
    /// Shape is broken, with the reason.
    Error {
        /// The structural issue.
        reason: StructuralIssueFrb,
    },
    /// Unreached because the parse layer failed.
    NotReached,
}

impl From<&StructuralStatus> for StructuralStatusFrb {
    fn from(status: &StructuralStatus) -> Self {
        match status {
            StructuralStatus::Ok => Self::Ok,
            StructuralStatus::Error { reason } => Self::Error {
                reason: reason.into(),
            },
            StructuralStatus::NotReached => Self::NotReached,
        }
    }
}

/// Mirror of the engine's `SignatureEvidence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum SignatureEvidenceFrb {
    /// Push-only scriptSig, empty witness (legacy spend).
    ScriptSig,
    /// Empty scriptSig, non-empty witness (native segwit spend).
    Witness,
    /// Both present (typically P2SH-wrapped segwit spend).
    ScriptSigAndWitness,
}

impl From<&SignatureEvidence> for SignatureEvidenceFrb {
    fn from(evidence: &SignatureEvidence) -> Self {
        match evidence {
            SignatureEvidence::ScriptSig => Self::ScriptSig,
            SignatureEvidence::Witness => Self::Witness,
            SignatureEvidence::ScriptSigAndWitness => Self::ScriptSigAndWitness,
        }
    }
}

/// Mirror of the engine's `SignatureUnknownReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum SignatureUnknownReasonFrb {
    /// The scriptSig contains non-push opcodes, so signature pushes
    /// cannot be located by shape alone.
    ScriptSigNotPushOnly,
}

impl From<&SignatureUnknownReason> for SignatureUnknownReasonFrb {
    fn from(reason: &SignatureUnknownReason) -> Self {
        match reason {
            SignatureUnknownReason::ScriptSigNotPushOnly => Self::ScriptSigNotPushOnly,
        }
    }
}

/// Mirror of the engine's per-input signature-material status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatusFrb {
    /// Signature-shaped material present. Unverified.
    Signed {
        /// Where the material was found.
        evidence: SignatureEvidenceFrb,
    },
    /// No signature material in scriptSig or witness.
    Unsigned,
    /// Material present that this layer cannot interpret.
    Unknown {
        /// Why the material cannot be interpreted.
        reason: SignatureUnknownReasonFrb,
    },
}

impl From<&SignatureStatus> for SignatureStatusFrb {
    fn from(status: &SignatureStatus) -> Self {
        match status {
            SignatureStatus::Signed { evidence } => Self::Signed {
                evidence: evidence.into(),
            },
            SignatureStatus::Unsigned => Self::Unsigned,
            SignatureStatus::Unknown { reason } => Self::Unknown {
                reason: reason.into(),
            },
        }
    }
}

/// Mirror of the engine's signature-material layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureLayerFrb {
    /// Unreached because an earlier layer failed.
    NotReached,
    /// One status per input, in input order.
    PerInput {
        /// Per-input statuses.
        statuses: Vec<SignatureStatusFrb>,
    },
}

impl From<&SignatureLayer> for SignatureLayerFrb {
    fn from(layer: &SignatureLayer) -> Self {
        match layer {
            SignatureLayer::NotReached => Self::NotReached,
            SignatureLayer::PerInput(statuses) => Self::PerInput {
                statuses: statuses.iter().map(SignatureStatusFrb::from).collect(),
            },
        }
    }
}

/// Mirror of the engine's `ValidityReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidityReportFrb {
    /// Layer 1: did the bytes parse as a transaction?
    pub parse: ParseStatusFrb,
    /// Layer 2: is the parsed transaction structurally sound?
    pub structure: StructuralStatusFrb,
    /// Layer 3: per-input signature-material status.
    pub signatures: SignatureLayerFrb,
}

impl From<&ValidityReport> for ValidityReportFrb {
    fn from(report: &ValidityReport) -> Self {
        Self {
            parse: ParseStatusFrb::from(&report.parse),
            structure: StructuralStatusFrb::from(&report.structure),
            signatures: SignatureLayerFrb::from(&report.signatures),
        }
    }
}

/// Mirror of the engine's `FeeEstimate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeEstimateFrb {
    /// Every prevout value was supplied; the fee is exact.
    Exact {
        /// The fee in satoshis.
        sats: u64,
    },
    /// Some prevout values were missing; the fee is unknown.
    Unknown {
        /// How many prevout values were missing.
        missing_count: u64,
    },
}

impl From<&FeeEstimate> for FeeEstimateFrb {
    fn from(estimate: &FeeEstimate) -> Self {
        match estimate {
            FeeEstimate::Exact(amount) => Self::Exact {
                sats: amount.to_sat(),
            },
            FeeEstimate::Unknown { missing_count } => Self::Unknown {
                missing_count: widen(*missing_count),
            },
        }
    }
}

/// Mirror of the engine's `FeeRate` fraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRateFrb {
    /// Fee satoshis (numerator).
    pub satoshis: u64,
    /// Virtual bytes (denominator).
    pub virtual_bytes: u64,
    /// Fee rate rounded down to whole sat/vbyte.
    pub sat_per_vbyte_floor: u64,
    /// Fee rate rounded up to whole sat/vbyte.
    pub sat_per_vbyte_ceil: u64,
}

impl From<&anvil_core::FeeRate> for FeeRateFrb {
    fn from(rate: &anvil_core::FeeRate) -> Self {
        Self {
            satoshis: rate.satoshis(),
            virtual_bytes: rate.virtual_bytes(),
            sat_per_vbyte_floor: rate.sat_per_vbyte_floor(),
            sat_per_vbyte_ceil: rate.sat_per_vbyte_ceil(),
        }
    }
}

/// A transaction's fee summary: the estimate and, when exact, the rate
/// over the transaction's virtual size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxFeeReportFrb {
    /// The fee estimate.
    pub estimate: FeeEstimateFrb,
    /// The transaction's virtual size (bytes).
    pub vsize: u64,
    /// The fee rate; absent when the fee is unknown (never fabricated).
    pub fee_rate: Option<FeeRateFrb>,
}

/// Mirror of the engine's `DustCheck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DustCheckFrb {
    /// Value is at or above the minimal non-dust amount.
    NotDust,
    /// Value is below the minimal non-dust amount for this script.
    Dust {
        /// The smallest non-dust value for this scriptPubKey.
        minimal_non_dust_sat: u64,
    },
}

impl From<&anvil_core::DustCheck> for DustCheckFrb {
    fn from(check: &anvil_core::DustCheck) -> Self {
        match check {
            anvil_core::DustCheck::NotDust => Self::NotDust,
            anvil_core::DustCheck::Dust { minimal_non_dust } => Self::Dust {
                minimal_non_dust_sat: minimal_non_dust.to_sat(),
            },
        }
    }
}

/// Mirror of the engine's `TransactionDiff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionDiffFrb {
    /// New version when it changed.
    pub version: Option<i32>,
    /// New locktime when it changed.
    pub locktime: Option<u32>,
    /// Input-list diff.
    pub inputs: InputListDiffFrb,
    /// Output-list diff.
    pub outputs: OutputListDiffFrb,
}

impl From<&TransactionDiff> for TransactionDiffFrb {
    fn from(diff: &TransactionDiff) -> Self {
        Self {
            version: diff.version.map(|version| version.0),
            locktime: diff
                .lock_time
                .map(bitcoin::absolute::LockTime::to_consensus_u32),
            inputs: InputListDiffFrb::from(&diff.inputs),
            outputs: OutputListDiffFrb::from(&diff.outputs),
        }
    }
}

/// Mirror of the engine's `InputListDiff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputListDiffFrb {
    /// Indices present in the second transaction only.
    pub added: Vec<u64>,
    /// Indices present in the first transaction only.
    pub removed: Vec<u64>,
    /// Field-level changes at shared indices.
    pub changed: Vec<InputChangedFrb>,
}

impl From<&InputListDiff> for InputListDiffFrb {
    fn from(diff: &InputListDiff) -> Self {
        Self {
            added: diff.added.iter().map(|index| widen(*index)).collect(),
            removed: diff.removed.iter().map(|index| widen(*index)).collect(),
            changed: diff.changed.iter().map(InputChangedFrb::from).collect(),
        }
    }
}

/// Mirror of the engine's `InputChanged`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputChangedFrb {
    /// Index of the changed input.
    pub index: u64,
    /// New outpoint when it changed.
    pub previous_output: Option<OutpointFrb>,
    /// New scriptSig when it changed, hex.
    pub script_sig_hex: Option<String>,
    /// New sequence when it changed.
    pub sequence: Option<u32>,
    /// New witness items when the stack changed, hex.
    pub witness_items: Option<Vec<String>>,
}

impl From<&InputChanged> for InputChangedFrb {
    fn from(changed: &InputChanged) -> Self {
        Self {
            index: widen(changed.index),
            previous_output: changed.previous_output.as_ref().map(OutpointFrb::from),
            script_sig_hex: changed
                .script_sig
                .as_ref()
                .map(|script| script.as_bytes().as_hex().to_string()),
            sequence: changed.sequence.map(bitcoin::Sequence::to_consensus_u32),
            witness_items: changed
                .witness
                .as_ref()
                .map(|items| items.iter().map(|item| item.as_hex().to_string()).collect()),
        }
    }
}

/// Mirror of the engine's `OutputListDiff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputListDiffFrb {
    /// Indices present in the second transaction only.
    pub added: Vec<u64>,
    /// Indices present in the first transaction only.
    pub removed: Vec<u64>,
    /// Field-level changes at shared indices.
    pub changed: Vec<OutputChangedFrb>,
}

impl From<&OutputListDiff> for OutputListDiffFrb {
    fn from(diff: &OutputListDiff) -> Self {
        Self {
            added: diff.added.iter().map(|index| widen(*index)).collect(),
            removed: diff.removed.iter().map(|index| widen(*index)).collect(),
            changed: diff.changed.iter().map(OutputChangedFrb::from).collect(),
        }
    }
}

/// Mirror of the engine's `OutputChanged`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChangedFrb {
    /// Index of the changed output.
    pub index: u64,
    /// New value when it changed, satoshis.
    pub value_sat: Option<u64>,
    /// New scriptPubKey when it changed, hex.
    pub script_pubkey_hex: Option<String>,
}

impl From<&OutputChanged> for OutputChangedFrb {
    fn from(changed: &OutputChanged) -> Self {
        Self {
            index: widen(changed.index),
            value_sat: changed.value.map(bitcoin::Amount::to_sat),
            script_pubkey_hex: changed
                .script_pubkey
                .as_ref()
                .map(|script| script.as_bytes().as_hex().to_string()),
        }
    }
}

/// An outpoint as the UI renders it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutpointFrb {
    /// Spent output's txid, display order.
    pub txid: String,
    /// Spent output's index.
    pub vout: u32,
}

impl From<&OutPoint> for OutpointFrb {
    fn from(outpoint: &OutPoint) -> Self {
        Self {
            txid: outpoint.txid.to_string(),
            vout: outpoint.vout,
        }
    }
}

/// The bridge's edit outcome: the edited transaction's hex, which
/// tracked signatures the edit invalidated, and the standardness
/// warnings to surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxEditOutcomeFrb {
    /// The edited transaction, lower hex.
    pub edited_tx_hex: String,
    /// Tracked inputs whose signatures the edit invalidated.
    pub invalidated: Vec<InvalidatedInputFrb>,
    /// Warnings the caller must surface.
    pub warnings: Vec<EditWarningFrb>,
}

/// Mirror of the engine's `InvalidatedInput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidatedInputFrb {
    /// Index of the input whose tracked signature was invalidated.
    pub index: u64,
    /// Why the edit invalidated it.
    pub reason: InvalidationReasonFrb,
}

impl From<&InvalidatedInput> for InvalidatedInputFrb {
    fn from(invalidated: &InvalidatedInput) -> Self {
        Self {
            index: widen(invalidated.index),
            reason: InvalidationReasonFrb::from(&invalidated.reason),
        }
    }
}

/// Mirror of the engine's `InvalidationReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum InvalidationReasonFrb {
    /// The output set changed.
    OutputSetChanged,
    /// The input set changed.
    InputSetChanged,
    /// A committed transaction field was edited.
    FieldEdited {
        /// The edited field.
        field: EditedFieldFrb,
    },
}

impl From<&InvalidationReason> for InvalidationReasonFrb {
    fn from(reason: &InvalidationReason) -> Self {
        match reason {
            InvalidationReason::OutputSetChanged => Self::OutputSetChanged,
            InvalidationReason::InputSetChanged => Self::InputSetChanged,
            InvalidationReason::FieldEdited(field) => Self::FieldEdited {
                field: EditedFieldFrb::from(field),
            },
        }
    }
}

/// Mirror of the engine's `EditedField`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum EditedFieldFrb {
    /// Transaction version.
    Version,
    /// Locktime.
    LockTime,
    /// An input's sequence.
    Sequence,
    /// A P2SH redeem script (PSBT-layer edits only).
    RedeemScript,
    /// A P2WSH witness script (PSBT-layer edits only).
    WitnessScript,
}

impl From<&EditedField> for EditedFieldFrb {
    fn from(field: &EditedField) -> Self {
        match field {
            EditedField::Version => Self::Version,
            EditedField::LockTime => Self::LockTime,
            EditedField::Sequence => Self::Sequence,
            EditedField::RedeemScript => Self::RedeemScript,
            EditedField::WitnessScript => Self::WitnessScript,
        }
    }
}

/// One input to add or substitute, as the UI supplies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInSpecFrb {
    /// Spent output's txid, display order.
    pub previous_txid: String,
    /// Spent output's index.
    pub previous_vout: u32,
    /// scriptSig bytes, hex.
    pub script_sig_hex: String,
    /// Raw sequence value.
    pub sequence: u32,
    /// Witness stack items, hex, stack order.
    pub witness_items: Vec<String>,
}

impl TryFrom<&TxInSpecFrb> for TxIn {
    type Error = BridgeError;

    fn try_from(spec: &TxInSpecFrb) -> Result<Self, Self::Error> {
        let script_sig =
            ScriptBuf::from_hex(&spec.script_sig_hex).map_err(BridgeError::rejected)?;
        let mut witness = Witness::new();
        for item in &spec.witness_items {
            let bytes = Vec::from_hex(item).map_err(BridgeError::rejected)?;
            witness.push(bytes);
        }
        Ok(Self {
            previous_output: OutPoint {
                txid: Txid::from_str(&spec.previous_txid).map_err(BridgeError::rejected)?,
                vout: spec.previous_vout,
            },
            script_sig,
            sequence: Sequence::from_consensus(spec.sequence),
            witness,
        })
    }
}

/// Decodes a raw transaction from hex into the full decode report.
pub fn tx_decode(tx_hex: String) -> Result<DecodeReportFrb, BridgeError> {
    let report = decode_hex(&tx_hex).map_err(BridgeError::rejected)?;
    Ok(DecodeReportFrb::from(&report))
}

/// Walks the raw bytes and reports every field's offset and length.
pub fn tx_structure(tx_hex: String) -> Result<StructureReportFrb, BridgeError> {
    let (tx, raw) = parse_raw(&tx_hex)?;
    let report = structure(&tx, &raw).map_err(BridgeError::rejected)?;
    Ok(StructureReportFrb::from(&report))
}

/// Runs the layered validity check: parse, structure, signature
/// material. Never fails: every layer failure is reported data.
#[must_use]
pub fn tx_validity(tx_hex: String) -> ValidityReportFrb {
    ValidityReportFrb::from(&validity_hex(&tx_hex))
}

/// Computes the fee from the inputs' prevout values.
///
/// `prevout_values[i]` is the satoshi value of the output spent by
/// input `i`, or absent when unknown. The list must match the input
/// count.
pub fn tx_fee(
    tx_hex: String,
    prevout_values: Vec<Option<u64>>,
) -> Result<TxFeeReportFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let prevouts: Vec<Option<Amount>> = prevout_values
        .into_iter()
        .map(|value| value.map(Amount::from_sat))
        .collect();
    let estimate = fee(&tx, &prevouts).map_err(BridgeError::rejected)?;
    // The engine's own decode report supplies the vsize the rate runs
    // over; the rate is absent when the fee is unknown (never
    // fabricated).
    let report = decode_hex(&tx_hex).map_err(BridgeError::rejected)?;
    let fee_rate = fee_rate(&estimate, report.vsize).map(|rate| FeeRateFrb::from(&rate));
    Ok(TxFeeReportFrb {
        estimate: FeeEstimateFrb::from(&estimate),
        vsize: widen(report.vsize),
        fee_rate,
    })
}

/// Runs the standardness dust check on every output, in output order.
///
/// Standardness, not consensus: a dust output is valid but Core's
/// default relay policy will not forward it.
pub fn tx_dust(tx_hex: String) -> Result<Vec<DustCheckFrb>, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    Ok(tx
        .output
        .iter()
        .map(|output| DustCheckFrb::from(&standardness_dust(output)))
        .collect())
}

/// Diffs two transactions field by field.
pub fn tx_diff(tx_hex_a: String, tx_hex_b: String) -> Result<TransactionDiffFrb, BridgeError> {
    let (a, _raw_a) = parse_raw(&tx_hex_a)?;
    let (b, _raw_b) = parse_raw(&tx_hex_b)?;
    Ok(TransactionDiffFrb::from(&diff(&a, &b)))
}

/// Narrows tracked input indexes for the edit operations.
fn tracked_inputs(signed: &[u64]) -> Result<Vec<usize>, BridgeError> {
    signed.iter().map(|index| narrow(*index)).collect()
}

/// Maps an edit outcome to the bridge's outcome mirror.
fn edit_outcome(outcome: &EditOutcome) -> TxEditOutcomeFrb {
    TxEditOutcomeFrb {
        edited_tx_hex: tx_to_hex(&outcome.transaction),
        invalidated: outcome
            .report
            .invalidated_inputs
            .iter()
            .map(InvalidatedInputFrb::from)
            .collect(),
        warnings: outcome
            .report
            .warnings
            .iter()
            .map(EditWarningFrb::from)
            .collect(),
    }
}

/// Mirror of the engine's `EditWarning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum EditWarningFrb {
    /// A nonzero value was assigned to an unspendable `OP_RETURN`
    /// output.
    NonzeroOpReturnValue,
    /// An `OP_RETURN` payload above the 80-byte standardness limit.
    NonstandardOpReturnPayload,
    /// A bare multisig output with more than 3 keys: consensus-valid,
    /// but standard relay policy rejects the output class above 3 keys.
    NonstandardBareMultisigKeys,
}

impl From<&anvil_core::EditWarning> for EditWarningFrb {
    fn from(warning: &anvil_core::EditWarning) -> Self {
        match warning {
            anvil_core::EditWarning::NonzeroOpReturnValue => Self::NonzeroOpReturnValue,
            anvil_core::EditWarning::NonstandardOpReturnPayload => Self::NonstandardOpReturnPayload,
            anvil_core::EditWarning::NonstandardBareMultisigKeys => {
                Self::NonstandardBareMultisigKeys
            }
        }
    }
}

/// Adds an input. The added input carries no signature and must be
/// signed later.
pub fn tx_edit_add_input(
    tx_hex: String,
    input: TxInSpecFrb,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let input = TxIn::try_from(&input)?;
    let outcome =
        add_input(&tx, input, &tracked_inputs(&signed)?).map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Removes the input at `index`; invalidates every surviving tracked
/// signature.
pub fn tx_edit_remove_input(
    tx_hex: String,
    index: u64,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = remove_input(&tx, narrow(index)?, &tracked_inputs(&signed)?)
        .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Replaces the input at `index`; invalidates all tracked signatures.
pub fn tx_edit_replace_input(
    tx_hex: String,
    index: u64,
    input: TxInSpecFrb,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let input = TxIn::try_from(&input)?;
    let outcome = replace_input(&tx, narrow(index)?, input, &tracked_inputs(&signed)?)
        .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Moves the input at `from` to `to`, shifting the others.
pub fn tx_edit_reorder_input(
    tx_hex: String,
    from: u64,
    to: u64,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = reorder_input(&tx, narrow(from)?, narrow(to)?, &tracked_inputs(&signed)?)
        .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Adds an output; invalidates all tracked signatures (every signature
/// commits to the output set).
pub fn tx_edit_add_output(
    tx_hex: String,
    value_sat: u64,
    script_pubkey_hex: String,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let script_pubkey = ScriptBuf::from_hex(&script_pubkey_hex).map_err(BridgeError::rejected)?;
    let output = bitcoin::TxOut {
        value: Amount::from_sat(value_sat),
        script_pubkey,
    };
    let outcome =
        add_output(&tx, output, &tracked_inputs(&signed)?).map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Removes the output at `index`; invalidates all tracked signatures.
pub fn tx_edit_remove_output(
    tx_hex: String,
    index: u64,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = remove_output(&tx, narrow(index)?, &tracked_inputs(&signed)?)
        .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Replaces the output at `index`; invalidates all tracked signatures.
pub fn tx_edit_replace_output(
    tx_hex: String,
    index: u64,
    value_sat: u64,
    script_pubkey_hex: String,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let script_pubkey = ScriptBuf::from_hex(&script_pubkey_hex).map_err(BridgeError::rejected)?;
    let output = bitcoin::TxOut {
        value: Amount::from_sat(value_sat),
        script_pubkey,
    };
    let outcome = replace_output(&tx, narrow(index)?, output, &tracked_inputs(&signed)?)
        .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Moves the output at `from` to `to`, shifting the others.
pub fn tx_edit_reorder_output(
    tx_hex: String,
    from: u64,
    to: u64,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = reorder_output(&tx, narrow(from)?, narrow(to)?, &tracked_inputs(&signed)?)
        .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Sets the transaction version.
pub fn tx_edit_set_version(
    tx_hex: String,
    version: i32,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = set_version(
        &tx,
        bitcoin::transaction::Version(version),
        &tracked_inputs(&signed)?,
    )
    .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Sets the locktime (consensus encoding: height or unix timestamp).
pub fn tx_edit_set_locktime(
    tx_hex: String,
    locktime: u32,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = set_locktime(
        &tx,
        bitcoin::absolute::LockTime::from_consensus(locktime),
        &tracked_inputs(&signed)?,
    )
    .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

/// Sets the sequence of the input at `index`.
pub fn tx_edit_set_sequence(
    tx_hex: String,
    index: u64,
    sequence: u32,
    signed: Vec<u64>,
) -> Result<TxEditOutcomeFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let outcome = set_sequence(
        &tx,
        narrow(index)?,
        Sequence::from_consensus(sequence),
        &tracked_inputs(&signed)?,
    )
    .map_err(BridgeError::rejected)?;
    Ok(edit_outcome(&outcome))
}

#[cfg(test)]
mod tests;
