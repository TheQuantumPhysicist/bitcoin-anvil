//! PSBT workbench tools over `anvil-psbt`: full-field inspection with
//! missing-information reports, BIP 174 combine, finalization, edit
//! operations with signature-invalidation reports, and the
//! canonical-serialization round-trip.
//!
//! - The inspection report is the UI's data source; its `*Frb` mirrors
//!   restate the engine's report fields one for one, converted by
//!   exhaustive `From` impls.
//! - Every function takes base64 or hex text (the workbench's paste
//!   formats) and returns the canonical serializations beside the
//!   report, so the UI never re-serializes anything itself.
//! - Parsing, editing, combining, and finalizing are the engine's;
//!   nothing here transforms PSBT data.

use crate::api::{BridgeError, ChainProfileFrb, narrow, tx_to_hex, widen};
use anvil_psbt::{
    BlockageReason, EditWarning, FinalizabilityReport, FinalizableStatus, FinalizeError,
    FinalizeOutcome, GlobalReport, InputBlockage, InputMissingReport, InputStatus, InputType,
    InspectReport, InvalidatedSignature, MissingField, MissingReport, OutpointReport,
    PsbtEditOutcome, RawField, ScriptReport, SighashReport, SignatureMetadata, TaprootInputReport,
    TaprootOutputReport, UtxoReport, WitnessReport, add_op_return, add_output, combine,
    finalizability, finalize, inspect, parse_base64, parse_hex, set_locktime, set_redeem_script,
    set_script_pubkey, set_sequence, set_value, set_witness_script, to_base64, to_hex,
};
use bitcoin::hex::FromHex;
use bitcoin::{Amount, psbt};
use strum::Display as StrumDisplay;

/// Parses a PSBT from base64 or hex text, whichever the caller's
/// format names.
fn parse_text(text: &str, hex: bool) -> Result<psbt::Psbt, BridgeError> {
    if hex {
        parse_hex(text).map_err(BridgeError::rejected)
    } else {
        parse_base64(text).map_err(BridgeError::rejected)
    }
}

/// The one PSBT view the UI renders: canonical serializations beside
/// the full inspection report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtViewFrb {
    /// Canonical base64 serialization of the (possibly edited) PSBT.
    pub canonical_base64: String,
    /// Canonical hex serialization.
    pub hex: String,
    /// The full inspection report.
    pub report: InspectReportFrb,
}

/// The two outcomes of finalization, typed: either every input
/// finalized and the transaction extracted, or the blockages that
/// prevented it. Other engine failures (extraction bugs) stay
/// [`BridgeError`]s.
// The verdict is a Dart-facing DTO: both arms are Strings and Vecs
// (heap indirection), so the on-stack size difference clippy flags is
// copies of handles, not data. Boxing the view would change the
// generated Dart shape for no runtime gain.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsbtFinalizeVerdictFrb {
    /// Every input finalized; the extracted transaction is hex.
    Finalized {
        /// The finalized PSBT's view.
        psbt: PsbtViewFrb,
        /// The extracted transaction, lower hex.
        transaction_hex: String,
    },
    /// At least one input cannot be finalized; nothing was changed.
    Blocked {
        /// One entry per blocked input.
        blockages: Vec<InputBlockageFrb>,
    },
}

/// Mirror of the engine's `InspectReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectReportFrb {
    /// Global map and the unsigned transaction it wraps.
    pub global: GlobalReportFrb,
    /// Per-input maps, in input order.
    pub inputs: Vec<PsbtInputReportFrb>,
    /// Per-output maps, in output order.
    pub outputs: Vec<PsbtOutputReportFrb>,
    /// Per-input missing-information report.
    pub missing: MissingReportFrb,
}

impl From<&InspectReport> for InspectReportFrb {
    fn from(report: &InspectReport) -> Self {
        Self {
            global: GlobalReportFrb::from(&report.global),
            inputs: report.inputs.iter().map(PsbtInputReportFrb::from).collect(),
            outputs: report
                .outputs
                .iter()
                .map(PsbtOutputReportFrb::from)
                .collect(),
            missing: MissingReportFrb::from(&report.missing),
        }
    }
}

/// Mirror of the engine's `GlobalReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalReportFrb {
    /// TXID of the unsigned transaction.
    pub txid: String,
    /// Version of the unsigned transaction.
    pub version: i32,
    /// Locktime of the unsigned transaction, consensus encoding.
    pub locktime: u32,
    /// Consensus serialization of the unsigned transaction, lower hex.
    pub unsigned_tx_hex: String,
    /// PSBT serialization version (0 when the field is absent).
    pub psbt_version: u32,
    /// Global extended-public-key entries with their key origins.
    pub xpubs: Vec<XpubReportFrb>,
    /// Unknown global fields as raw key/value hex.
    pub unknown: Vec<RawFieldFrb>,
    /// Proprietary global fields as raw key/value hex.
    pub proprietary: Vec<RawFieldFrb>,
}

impl From<&GlobalReport> for GlobalReportFrb {
    fn from(report: &GlobalReport) -> Self {
        Self {
            txid: report.txid.clone(),
            version: report.version,
            locktime: report.locktime,
            unsigned_tx_hex: report.unsigned_tx_hex.clone(),
            psbt_version: report.psbt_version,
            xpubs: report
                .xpubs
                .iter()
                .map(|x| XpubReportFrb {
                    xpub: x.xpub.clone(),
                    fingerprint: x.fingerprint.clone(),
                    derivation_path: x.derivation_path.clone(),
                })
                .collect(),
            unknown: report.unknown.iter().map(RawFieldFrb::from).collect(),
            proprietary: report.proprietary.iter().map(RawFieldFrb::from).collect(),
        }
    }
}

/// One global extended public key and its origin (mirror of the
/// engine's `XpubReport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XpubReportFrb {
    /// Serialized xpub (base58).
    pub xpub: String,
    /// Master key fingerprint, hex.
    pub fingerprint: String,
    /// Derivation path from the master key.
    pub derivation_path: String,
}

/// Mirror of the engine's `RawField`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFieldFrb {
    /// The key's type byte.
    pub key_type: u8,
    /// The key's data bytes, lowercase hex.
    pub key_hex: String,
    /// The value bytes, lowercase hex.
    pub value_hex: String,
}

impl From<&RawField> for RawFieldFrb {
    fn from(field: &RawField) -> Self {
        Self {
            key_type: field.key_type,
            key_hex: field.key_hex.clone(),
            value_hex: field.value_hex.clone(),
        }
    }
}

/// Mirror of the engine's PSBT `OutpointReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtOutpointReportFrb {
    /// TXID of the transaction whose output is spent.
    pub txid: String,
    /// Index of the spent output.
    pub vout: u32,
}

impl From<&OutpointReport> for PsbtOutpointReportFrb {
    fn from(report: &OutpointReport) -> Self {
        Self {
            txid: report.txid.clone(),
            vout: report.vout,
        }
    }
}

/// Mirror of the engine's `ScriptReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtScriptReportFrb {
    /// Lowercase hex of the script bytes.
    pub hex: String,
    /// Bitcoin Core-compatible asm rendering.
    pub asm: String,
    /// Best-effort script class; unknown scripts are never guessed.
    pub script_class: super::tx::ScriptClassFrb,
}

impl From<&ScriptReport> for PsbtScriptReportFrb {
    fn from(report: &ScriptReport) -> Self {
        Self {
            hex: report.hex.clone(),
            asm: report.asm.clone(),
            script_class: report.class.into(),
        }
    }
}

/// Mirror of the engine's PSBT `UtxoReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoReportFrb {
    /// Output value, integer satoshis.
    pub value_sat: u64,
    /// The output's scriptPubKey.
    pub script: PsbtScriptReportFrb,
    /// Address for the scriptPubKey, when the engine can derive one.
    pub address: Option<String>,
}

impl From<&UtxoReport> for UtxoReportFrb {
    fn from(report: &UtxoReport) -> Self {
        Self {
            value_sat: report.value_sat,
            script: PsbtScriptReportFrb::from(&report.script),
            address: report.address.clone(),
        }
    }
}

/// The engine's `NonWitnessUtxoReport`, mirrored (the engine type is
/// not re-exported, so the mapping is inline).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonWitnessUtxoReportFrb {
    /// TXID of the previous transaction.
    pub txid: String,
    /// Output index the input spends.
    pub vout: u32,
    /// The spent output.
    pub spent_output: UtxoReportFrb,
}

/// Mirror of the engine's `InputWarning`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsbtInputWarningFrb {
    /// The non-witness UTXO's TXID does not match the input's prevout
    /// TXID: the embedded transaction is not the one being spent.
    NonWitnessUtxoTxidMismatch {
        /// Prevout TXID from the unsigned transaction.
        outpoint_txid: String,
        /// TXID of the embedded non-witness UTXO transaction.
        utxo_txid: String,
    },
}

impl From<&anvil_psbt::InputWarning> for PsbtInputWarningFrb {
    fn from(warning: &anvil_psbt::InputWarning) -> Self {
        match warning {
            anvil_psbt::InputWarning::NonWitnessUtxoTxidMismatch {
                outpoint_txid,
                utxo_txid,
            } => Self::NonWitnessUtxoTxidMismatch {
                outpoint_txid: outpoint_txid.clone(),
                utxo_txid: utxo_txid.clone(),
            },
        }
    }
}

/// Mirror of the engine's PSBT `InputReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtInputReportFrb {
    /// The outpoint this input spends, from the unsigned transaction.
    pub outpoint: PsbtOutpointReportFrb,
    /// Consensus sequence of the unsigned transaction's input.
    pub sequence: u32,
    /// Witness UTXO, present for segwit inputs.
    pub witness_utxo: Option<UtxoReportFrb>,
    /// Non-witness UTXO, present for legacy inputs.
    pub non_witness_utxo: Option<NonWitnessUtxoReportFrb>,
    /// Redeem script (P2SH and nested segwit inputs).
    pub redeem_script: Option<PsbtScriptReportFrb>,
    /// Witness script (P2WSH inputs).
    pub witness_script: Option<PsbtScriptReportFrb>,
    /// Public keys with master fingerprints and derivation paths.
    pub bip32_derivation: Vec<KeyOriginReportFrb>,
    /// Partial signatures: the keys that already signed and how.
    pub partial_sigs: PartialSigsReportFrb,
    /// Sighash type the input's signatures must use.
    pub sighash_type: Option<SighashReportFrb>,
    /// Taproot fields, present when any taproot field is set.
    pub taproot: Option<TaprootInputReportFrb>,
    /// Finalized scriptSig, present on finalized inputs.
    pub final_script_sig: Option<PsbtScriptReportFrb>,
    /// Finalized scriptWitness, present on finalized inputs.
    pub final_script_witness: Option<WitnessReportFrb>,
    /// Unknown input fields as raw key/value hex.
    pub unknown: Vec<RawFieldFrb>,
    /// Proprietary input fields as raw key/value hex.
    pub proprietary: Vec<RawFieldFrb>,
    /// Cross-check failures between the input map and the unsigned
    /// transaction: suspect data is named, never silently rendered.
    pub warnings: Vec<PsbtInputWarningFrb>,
}

impl From<&anvil_psbt::InputReport> for PsbtInputReportFrb {
    fn from(report: &anvil_psbt::InputReport) -> Self {
        Self {
            outpoint: PsbtOutpointReportFrb::from(&report.outpoint),
            sequence: report.sequence,
            witness_utxo: report.witness_utxo.as_ref().map(UtxoReportFrb::from),
            non_witness_utxo: report.non_witness_utxo.as_ref().map(|utxo| {
                NonWitnessUtxoReportFrb {
                    txid: utxo.txid.clone(),
                    vout: utxo.vout,
                    spent_output: UtxoReportFrb::from(&utxo.spent_output),
                }
            }),
            redeem_script: report.redeem_script.as_ref().map(PsbtScriptReportFrb::from),
            witness_script: report
                .witness_script
                .as_ref()
                .map(PsbtScriptReportFrb::from),
            bip32_derivation: report
                .bip32_derivation
                .iter()
                .map(|origin| KeyOriginReportFrb {
                    pubkey: origin.pubkey.clone(),
                    fingerprint: origin.fingerprint.clone(),
                    derivation_path: origin.derivation_path.clone(),
                    p2pkh_address: origin.p2pkh_address.clone(),
                })
                .collect(),
            partial_sigs: PartialSigsReportFrb {
                count: widen(report.partial_sigs.count),
                entries: report
                    .partial_sigs
                    .entries
                    .iter()
                    .map(|entry| PartialSigReportFrb {
                        pubkey: entry.pubkey.clone(),
                        signature_hex: entry.signature_hex.clone(),
                        p2pkh_address: entry.p2pkh_address.clone(),
                    })
                    .collect(),
            },
            sighash_type: report.sighash_type.as_ref().map(SighashReportFrb::from),
            taproot: report.taproot.as_ref().map(TaprootInputReportFrb::from),
            final_script_sig: report
                .final_script_sig
                .as_ref()
                .map(PsbtScriptReportFrb::from),
            final_script_witness: report
                .final_script_witness
                .as_ref()
                .map(WitnessReportFrb::from),
            unknown: report.unknown.iter().map(RawFieldFrb::from).collect(),
            proprietary: report.proprietary.iter().map(RawFieldFrb::from).collect(),
            warnings: report
                .warnings
                .iter()
                .map(PsbtInputWarningFrb::from)
                .collect(),
        }
    }
}

/// One public key with its origin (mirror of the engine's
/// `KeyOriginReport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOriginReportFrb {
    /// Public key, hex.
    pub pubkey: String,
    /// Master key fingerprint, hex.
    pub fingerprint: String,
    /// Derivation path from the master key.
    pub derivation_path: String,
    /// P2PKH address of the key for the profile.
    pub p2pkh_address: String,
}

/// The engine's `PartialSigsReport`, mirrored (inline mapping; the
/// engine type is not re-exported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSigsReportFrb {
    /// How many partial signatures the input carries.
    pub count: u64,
    /// Each signature with its key, in key order.
    pub entries: Vec<PartialSigReportFrb>,
}

/// One partial signature (mirror of the engine's `PartialSigReport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialSigReportFrb {
    /// Signing public key, hex.
    pub pubkey: String,
    /// DER signature with sighash byte, hex.
    pub signature_hex: String,
    /// P2PKH address of the signing key for the profile.
    pub p2pkh_address: String,
}

/// Mirror of the engine's `SighashReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SighashReportFrb {
    /// Raw sighash value.
    pub raw: u32,
    /// Standard name (`SIGHASH_ALL`, ...), absent for non-standard
    /// values.
    pub standard_name: Option<String>,
}

impl From<&SighashReport> for SighashReportFrb {
    fn from(report: &SighashReport) -> Self {
        Self {
            raw: report.raw,
            standard_name: report.standard_name.clone(),
        }
    }
}

/// Mirror of the engine's `TaprootInputReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootInputReportFrb {
    /// Taproot internal key, hex.
    pub internal_key: Option<String>,
    /// Key-spend signature, hex.
    pub key_sig: Option<String>,
    /// How many script-spend signatures are present.
    pub script_sig_count: u64,
    /// How many taproot leaf scripts are present.
    pub script_count: u64,
    /// How many taproot key origins are present.
    pub key_origin_count: u64,
    /// Merkle root, hex, for script-path spends.
    pub merkle_root: Option<String>,
}

impl From<&TaprootInputReport> for TaprootInputReportFrb {
    fn from(report: &TaprootInputReport) -> Self {
        Self {
            internal_key: report.internal_key.clone(),
            key_sig: report.key_sig.clone(),
            script_sig_count: widen(report.script_sig_count),
            script_count: widen(report.script_count),
            key_origin_count: widen(report.key_origin_count),
            merkle_root: report.merkle_root.clone(),
        }
    }
}

/// Mirror of the engine's `WitnessReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReportFrb {
    /// Witness items, lowercase hex, stack order.
    pub items: Vec<String>,
}

impl From<&WitnessReport> for WitnessReportFrb {
    fn from(report: &WitnessReport) -> Self {
        Self {
            items: report.items.clone(),
        }
    }
}

/// Mirror of the engine's PSBT `OutputReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtOutputReportFrb {
    /// Output value, integer satoshis.
    pub value_sat: u64,
    /// The output's scriptPubKey.
    pub script_pubkey: PsbtScriptReportFrb,
    /// Address for the scriptPubKey, when the engine can derive one.
    pub address: Option<String>,
    /// Redeem script (P2SH outputs, for the spender's records).
    pub redeem_script: Option<PsbtScriptReportFrb>,
    /// Witness script (P2WSH outputs).
    pub witness_script: Option<PsbtScriptReportFrb>,
    /// Public keys with master fingerprints and derivation paths.
    pub bip32_derivation: Vec<KeyOriginReportFrb>,
    /// Taproot fields, present when any taproot field is set.
    pub taproot: Option<TaprootOutputReportFrb>,
    /// Unknown output fields as raw key/value hex.
    pub unknown: Vec<RawFieldFrb>,
    /// Proprietary output fields as raw key/value hex.
    pub proprietary: Vec<RawFieldFrb>,
}

impl From<&anvil_psbt::OutputReport> for PsbtOutputReportFrb {
    fn from(report: &anvil_psbt::OutputReport) -> Self {
        Self {
            value_sat: report.value_sat,
            script_pubkey: PsbtScriptReportFrb::from(&report.script_pubkey),
            address: report.address.clone(),
            redeem_script: report.redeem_script.as_ref().map(PsbtScriptReportFrb::from),
            witness_script: report
                .witness_script
                .as_ref()
                .map(PsbtScriptReportFrb::from),
            bip32_derivation: report
                .bip32_derivation
                .iter()
                .map(|origin| KeyOriginReportFrb {
                    pubkey: origin.pubkey.clone(),
                    fingerprint: origin.fingerprint.clone(),
                    derivation_path: origin.derivation_path.clone(),
                    p2pkh_address: origin.p2pkh_address.clone(),
                })
                .collect(),
            taproot: report.taproot.as_ref().map(TaprootOutputReportFrb::from),
            unknown: report.unknown.iter().map(RawFieldFrb::from).collect(),
            proprietary: report.proprietary.iter().map(RawFieldFrb::from).collect(),
        }
    }
}

/// Mirror of the engine's `TaprootOutputReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootOutputReportFrb {
    /// Taproot internal key, hex.
    pub internal_key: Option<String>,
    /// Whether a taproot tree is attached.
    pub has_tap_tree: bool,
    /// How many taproot key origins are present.
    pub key_origin_count: u64,
}

impl From<&TaprootOutputReport> for TaprootOutputReportFrb {
    fn from(report: &TaprootOutputReport) -> Self {
        Self {
            internal_key: report.internal_key.clone(),
            has_tap_tree: report.has_tap_tree,
            key_origin_count: widen(report.key_origin_count),
        }
    }
}

/// Mirror of the engine's `MissingReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingReportFrb {
    /// Per-input missing fields, in input order.
    pub inputs: Vec<InputMissingReportFrb>,
}

impl From<&MissingReport> for MissingReportFrb {
    fn from(report: &MissingReport) -> Self {
        Self {
            inputs: report
                .inputs
                .iter()
                .map(InputMissingReportFrb::from)
                .collect(),
        }
    }
}

/// Mirror of the engine's `InputMissingReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputMissingReportFrb {
    /// Input index.
    pub index: u64,
    /// Detected script type of the input.
    pub input_type: InputTypeFrb,
    /// Required fields absent for signing.
    pub missing_for_signing: Vec<MissingFieldFrb>,
    /// Required fields absent for finalization.
    pub missing_for_finalization: Vec<MissingFieldFrb>,
}

impl From<&InputMissingReport> for InputMissingReportFrb {
    fn from(report: &InputMissingReport) -> Self {
        Self {
            index: widen(report.index),
            input_type: report.input_type.into(),
            missing_for_signing: report
                .missing_for_signing
                .iter()
                .map(|field| MissingFieldFrb::from(*field))
                .collect(),
            missing_for_finalization: report
                .missing_for_finalization
                .iter()
                .map(|field| MissingFieldFrb::from(*field))
                .collect(),
        }
    }
}

/// Mirror of the engine's `InputType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum InputTypeFrb {
    /// Legacy pay-to-pubkey-hash.
    P2pkh,
    /// Legacy pay-to-script-hash (for example bare multisig).
    P2sh,
    /// P2SH-wrapped P2WPKH (nested segwit).
    P2shP2wpkh,
    /// P2SH-wrapped P2WSH (nested segwit).
    P2shP2wsh,
    /// Native P2WPKH.
    P2wpkh,
    /// Native P2WSH.
    P2wsh,
    /// Taproot key-path spend.
    P2trKeyPath,
    /// Taproot script-path spend.
    P2trScriptPath,
    /// No UTXO information or an unrecognized script.
    Unknown,
}

impl From<InputType> for InputTypeFrb {
    fn from(input_type: InputType) -> Self {
        match input_type {
            InputType::P2pkh => Self::P2pkh,
            InputType::P2sh => Self::P2sh,
            InputType::P2shP2wpkh => Self::P2shP2wpkh,
            InputType::P2shP2wsh => Self::P2shP2wsh,
            InputType::P2wpkh => Self::P2wpkh,
            InputType::P2wsh => Self::P2wsh,
            InputType::P2trKeyPath => Self::P2trKeyPath,
            InputType::P2trScriptPath => Self::P2trScriptPath,
            InputType::Unknown => Self::Unknown,
        }
    }
}

/// Mirror of the engine's `MissingField`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum MissingFieldFrb {
    /// Spendable prevout information in either UTXO form.
    AnyUtxo,
    /// Witness UTXO (segwit inputs).
    WitnessUtxo,
    /// Redeem script (P2SH and nested segwit inputs).
    RedeemScript,
    /// Witness script (P2WSH inputs).
    WitnessScript,
    /// At least one partial signature.
    PartialSignature,
    /// Taproot key-spend signature.
    TapKeySig,
    /// At least one taproot script-spend signature.
    TapScriptSigs,
}

impl From<MissingField> for MissingFieldFrb {
    fn from(field: MissingField) -> Self {
        match field {
            MissingField::AnyUtxo => Self::AnyUtxo,
            MissingField::WitnessUtxo => Self::WitnessUtxo,
            MissingField::RedeemScript => Self::RedeemScript,
            MissingField::WitnessScript => Self::WitnessScript,
            MissingField::PartialSignature => Self::PartialSignature,
            MissingField::TapKeySig => Self::TapKeySig,
            MissingField::TapScriptSigs => Self::TapScriptSigs,
        }
    }
}

/// Mirror of the engine's `BlockageReason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockageReasonFrb {
    /// A required field is absent.
    MissingField {
        /// The absent field.
        field: MissingFieldFrb,
    },
    /// More than one partial signature for an input type that takes
    /// exactly one.
    AmbiguousSignature,
    /// The input type has no finalization path in this crate.
    UnsupportedType,
    /// The script shape has no recognized finalization path; finalizing
    /// it would emit a consensus-invalid scriptSig or witness.
    UnsupportedScriptShape,
    /// The input carries final fields but they do not cover what its
    /// type spends through.
    IncompleteFinalFields,
}

impl From<&BlockageReason> for BlockageReasonFrb {
    fn from(reason: &BlockageReason) -> Self {
        match reason {
            BlockageReason::MissingField(field) => Self::MissingField {
                field: MissingFieldFrb::from(*field),
            },
            BlockageReason::AmbiguousSignature => Self::AmbiguousSignature,
            BlockageReason::UnsupportedType => Self::UnsupportedType,
            BlockageReason::UnsupportedScriptShape => Self::UnsupportedScriptShape,
            BlockageReason::IncompleteFinalFields => Self::IncompleteFinalFields,
        }
    }
}

/// Mirror of the engine's `InputBlockage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputBlockageFrb {
    /// Input index.
    pub index: u64,
    /// Detected script type of the input.
    pub input_type: InputTypeFrb,
    /// Why the input is blocked.
    pub reason: BlockageReasonFrb,
}

impl From<&InputBlockage> for InputBlockageFrb {
    fn from(blockage: &InputBlockage) -> Self {
        Self {
            index: widen(blockage.index),
            input_type: blockage.input_type.into(),
            reason: BlockageReasonFrb::from(&blockage.reason),
        }
    }
}

/// Mirror of the engine's `FinalizableStatus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalizableStatusFrb {
    /// The input has everything its type requires.
    Ready,
    /// The input is blocked; every reason found is listed.
    Blocked {
        /// Every blockage found on the input.
        reasons: Vec<BlockageReasonFrb>,
    },
}

impl From<&FinalizableStatus> for FinalizableStatusFrb {
    fn from(status: &FinalizableStatus) -> Self {
        match status {
            FinalizableStatus::Ready => Self::Ready,
            FinalizableStatus::Blocked(reasons) => Self::Blocked {
                reasons: reasons.iter().map(BlockageReasonFrb::from).collect(),
            },
        }
    }
}

/// Mirror of the engine's `InputStatus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputStatusFrb {
    /// Input index.
    pub index: u64,
    /// Detected script type of the input.
    pub input_type: InputTypeFrb,
    /// Ready, or the blockages that prevent finalization.
    pub status: FinalizableStatusFrb,
}

impl From<&InputStatus> for InputStatusFrb {
    fn from(status: &InputStatus) -> Self {
        Self {
            index: widen(status.index),
            input_type: status.input_type.into(),
            status: FinalizableStatusFrb::from(&status.status),
        }
    }
}

/// Mirror of the engine's `FinalizabilityReport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizabilityReportFrb {
    /// Per-input status, in input order.
    pub inputs: Vec<InputStatusFrb>,
}

impl From<&FinalizabilityReport> for FinalizabilityReportFrb {
    fn from(report: &FinalizabilityReport) -> Self {
        Self {
            inputs: report.inputs.iter().map(InputStatusFrb::from).collect(),
        }
    }
}

/// Mirror of the engine's `InvalidatedSignature`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidatedSignatureFrb {
    /// Index of the input whose metadata was invalidated.
    pub index: u64,
    /// Which signature metadata on the input was invalidated.
    pub metadata: SignatureMetadataFrb,
    /// Why the edit invalidated it.
    pub reason: super::tx::InvalidationReasonFrb,
}

impl From<&InvalidatedSignature> for InvalidatedSignatureFrb {
    fn from(invalidated: &InvalidatedSignature) -> Self {
        Self {
            index: widen(invalidated.index),
            metadata: SignatureMetadataFrb::from(&invalidated.metadata),
            reason: super::tx::InvalidationReasonFrb::from(&invalidated.reason),
        }
    }
}

/// Mirror of the engine's `SignatureMetadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum SignatureMetadataFrb {
    /// Partial signatures.
    PartialSigs,
    /// Finalized scriptSig.
    FinalScriptSig,
    /// Finalized scriptWitness.
    FinalScriptWitness,
    /// Taproot key-spend signature.
    TapKeySig,
    /// Taproot script-spend signatures.
    TapScriptSigs,
}

impl From<&SignatureMetadata> for SignatureMetadataFrb {
    fn from(metadata: &SignatureMetadata) -> Self {
        match metadata {
            SignatureMetadata::PartialSigs => Self::PartialSigs,
            SignatureMetadata::FinalScriptSig => Self::FinalScriptSig,
            SignatureMetadata::FinalScriptWitness => Self::FinalScriptWitness,
            SignatureMetadata::TapKeySig => Self::TapKeySig,
            SignatureMetadata::TapScriptSigs => Self::TapScriptSigs,
        }
    }
}

/// Mirror of the engine's `EditWarning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum EditWarningFrb {
    /// A nonzero value was assigned to an unspendable `OP_RETURN` output.
    NonzeroOpReturnValue,
    /// An `OP_RETURN` payload above the 80-byte standardness limit.
    NonstandardOpReturnPayload,
    /// A bare multisig output with more than 3 keys: consensus-valid,
    /// but standard relay policy rejects the output class above 3 keys.
    NonstandardBareMultisigKeys,
}

impl From<&EditWarning> for EditWarningFrb {
    fn from(warning: &EditWarning) -> Self {
        match warning {
            EditWarning::NonzeroOpReturnValue => Self::NonzeroOpReturnValue,
            EditWarning::NonstandardOpReturnPayload => Self::NonstandardOpReturnPayload,
            EditWarning::NonstandardBareMultisigKeys => Self::NonstandardBareMultisigKeys,
        }
    }
}

/// The bridge's PSBT edit outcome: the edited PSBT's view plus which
/// signature metadata the edit invalidated and what to warn about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtEditOutcomeFrb {
    /// The edited PSBT's view (canonical serializations + report).
    pub psbt: PsbtViewFrb,
    /// Inputs whose signature metadata the edit invalidated.
    pub invalidated: Vec<InvalidatedSignatureFrb>,
    /// Warnings the caller must surface.
    pub warnings: Vec<EditWarningFrb>,
}

/// The view of one PSBT: canonical serializations beside the full
/// inspection report.
fn psbt_view(
    text: &str,
    hex: bool,
    profile: anvil_chain::ChainProfile,
) -> Result<PsbtViewFrb, BridgeError> {
    let parsed = parse_text(text, hex)?;
    let report = inspect(&parsed, profile).map_err(BridgeError::rejected)?;
    Ok(PsbtViewFrb {
        canonical_base64: to_base64(&parsed),
        hex: to_hex(&parsed),
        report: InspectReportFrb::from(&report),
    })
}

/// The view of one edited PSBT: canonical serializations, the fresh
/// inspection report, and the edit's invalidation report.
fn psbt_edit_view(
    outcome: &PsbtEditOutcome,
    profile: anvil_chain::ChainProfile,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let report = inspect(&outcome.psbt, profile).map_err(BridgeError::rejected)?;
    Ok(PsbtEditOutcomeFrb {
        psbt: PsbtViewFrb {
            canonical_base64: to_base64(&outcome.psbt),
            hex: to_hex(&outcome.psbt),
            report: InspectReportFrb::from(&report),
        },
        invalidated: outcome
            .report
            .invalidated
            .iter()
            .map(InvalidatedSignatureFrb::from)
            .collect(),
        warnings: outcome
            .report
            .warnings
            .iter()
            .map(EditWarningFrb::from)
            .collect(),
    })
}

/// Maps the engine's finalize result onto the typed verdict.
fn finalize_verdict(
    result: Result<FinalizeOutcome, FinalizeError>,
    profile: anvil_chain::ChainProfile,
) -> Result<PsbtFinalizeVerdictFrb, BridgeError> {
    match result {
        Ok(outcome) => {
            let report = inspect(&outcome.psbt, profile).map_err(BridgeError::rejected)?;
            Ok(PsbtFinalizeVerdictFrb::Finalized {
                psbt: PsbtViewFrb {
                    canonical_base64: to_base64(&outcome.psbt),
                    hex: to_hex(&outcome.psbt),
                    report: InspectReportFrb::from(&report),
                },
                transaction_hex: tx_to_hex(&outcome.transaction),
            })
        }
        Err(FinalizeError::NotFinalizable { blockages }) => Ok(PsbtFinalizeVerdictFrb::Blocked {
            blockages: blockages.iter().map(InputBlockageFrb::from).collect(),
        }),
        Err(error) => Err(BridgeError::rejected(error)),
    }
}

/// Inspects a PSBT from base64 text.
pub fn psbt_inspect_base64(
    psbt_base64: String,
    profile: ChainProfileFrb,
) -> Result<PsbtViewFrb, BridgeError> {
    psbt_view(&psbt_base64, false, profile.into())
}

/// Inspects a PSBT from hex text.
pub fn psbt_inspect_hex(
    psbt_hex: String,
    profile: ChainProfileFrb,
) -> Result<PsbtViewFrb, BridgeError> {
    psbt_view(&psbt_hex, true, profile.into())
}

/// BIP 174 combine of two PSBTs; conflicts are errors, never picked.
pub fn psbt_combine(
    psbt_base64_a: String,
    psbt_base64_b: String,
    profile: ChainProfileFrb,
) -> Result<PsbtViewFrb, BridgeError> {
    let a = parse_text(&psbt_base64_a, false)?;
    let b = parse_text(&psbt_base64_b, false)?;
    let combined = combine(&a, &b).map_err(BridgeError::rejected)?;
    let report = inspect(&combined, profile.into()).map_err(BridgeError::rejected)?;
    Ok(PsbtViewFrb {
        canonical_base64: to_base64(&combined),
        hex: to_hex(&combined),
        report: InspectReportFrb::from(&report),
    })
}

/// Reports which inputs are finalizable and which are blocked, and why.
pub fn psbt_finalizability(psbt_base64: String) -> Result<FinalizabilityReportFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    Ok(FinalizabilityReportFrb::from(&finalizability(&parsed)))
}

/// Finalizes every input it can and extracts the signed transaction;
/// per-input blockages come back typed, not as an error string.
pub fn psbt_finalize(
    psbt_base64: String,
    profile: ChainProfileFrb,
) -> Result<PsbtFinalizeVerdictFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    finalize_verdict(finalize(&parsed), profile.into())
}

/// Adds an output with the given value and scriptPubKey.
pub fn psbt_add_output(
    psbt_base64: String,
    value_sat: u64,
    script_pubkey_hex: String,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let script_pubkey =
        bitcoin::ScriptBuf::from_hex(&script_pubkey_hex).map_err(BridgeError::rejected)?;
    let output_map = psbt::Output::default();
    let outcome = add_output(
        &parsed,
        bitcoin::TxOut {
            value: Amount::from_sat(value_sat),
            script_pubkey,
        },
        output_map,
    )
    .map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Sets the value of the output at `index`.
pub fn psbt_set_value(
    psbt_base64: String,
    index: u64,
    value_sat: u64,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let outcome = set_value(&parsed, narrow(index)?, Amount::from_sat(value_sat))
        .map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Replaces the scriptPubKey of the output at `index`.
pub fn psbt_set_script_pubkey(
    psbt_base64: String,
    index: u64,
    script_pubkey_hex: String,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let script_pubkey =
        bitcoin::ScriptBuf::from_hex(&script_pubkey_hex).map_err(BridgeError::rejected)?;
    let outcome =
        set_script_pubkey(&parsed, narrow(index)?, script_pubkey).map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Sets the redeem script of the input at `index`.
pub fn psbt_set_redeem_script(
    psbt_base64: String,
    index: u64,
    script_hex: String,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let script = bitcoin::ScriptBuf::from_hex(&script_hex).map_err(BridgeError::rejected)?;
    let outcome =
        set_redeem_script(&parsed, narrow(index)?, script).map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Sets the witness script of the input at `index`.
pub fn psbt_set_witness_script(
    psbt_base64: String,
    index: u64,
    script_hex: String,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let script = bitcoin::ScriptBuf::from_hex(&script_hex).map_err(BridgeError::rejected)?;
    let outcome =
        set_witness_script(&parsed, narrow(index)?, script).map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Sets the locktime of the unsigned transaction.
pub fn psbt_set_locktime(
    psbt_base64: String,
    locktime: u32,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let outcome = set_locktime(
        &parsed,
        bitcoin::absolute::LockTime::from_consensus(locktime),
    )
    .map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Sets the sequence of the input at `index`.
pub fn psbt_set_sequence(
    psbt_base64: String,
    index: u64,
    sequence: u32,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let outcome = set_sequence(
        &parsed,
        narrow(index)?,
        bitcoin::Sequence::from_consensus(sequence),
    )
    .map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

/// Adds an `OP_RETURN` output carrying `data` (hex, up to 80 bytes for
/// standard relay policy).
pub fn psbt_add_op_return(
    psbt_base64: String,
    data_hex: String,
    profile: ChainProfileFrb,
) -> Result<PsbtEditOutcomeFrb, BridgeError> {
    let parsed = parse_text(&psbt_base64, false)?;
    let data = Vec::from_hex(&data_hex).map_err(BridgeError::rejected)?;
    let outcome = add_op_return(&parsed, &data).map_err(BridgeError::rejected)?;
    psbt_edit_view(&outcome, profile.into())
}

#[cfg(test)]
mod tests;
