//! Full-field PSBT inspection with a missing-information report.
//!
//! - Every meaningful field of the global, input, and output maps is
//!   exposed (spec section 10), including unknown and proprietary fields as
//!   raw key/value hex.
//! - Each input additionally reports which fields its detected script type
//!   requires for signing and for finalization, and which of those are
//!   absent, so missing information is explicit rather than discovered by
//!   failure (spec section 10).
//! - Each input names the exact outpoint and sequence it spends, the global
//!   report carries the raw unsigned-transaction hex, and cross-check
//!   failures (a non-witness UTXO that is not the outpoint's own
//!   transaction) surface as typed warnings, never silent renders.
//! - Report types are Serialize-only: inspection output is produced, never
//!   re-consumed as input.
//! - Addresses are rendered for the explicit `ChainProfile` only; the
//!   profile is never guessed from the PSBT (it carries no network data).

use crate::metadata::{RawField, proprietary_fields, unknown_fields};
use anvil_chain::ChainProfile;
use anvil_core::{ScriptClass, classify};
use anvil_keys::pubkey as key_render;
use bitcoin::address::Address;
use bitcoin::bip32::{KeySource, Xpub};
use bitcoin::hex::DisplayHex;
use bitcoin::key::PublicKey;
use bitcoin::psbt;
use serde::Serialize;
use std::collections::BTreeMap;
use thiserror::Error;

/// PSBT inspection failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InspectError {
    /// The input map count does not match the unsigned transaction's input
    /// count. Strict parses never produce this; it names a hand-built
    /// misaligned PSBT.
    #[error("input map count {input_maps} does not match {tx_inputs} transaction input(s)")]
    InputMapMismatch {
        /// Transaction input count.
        tx_inputs: usize,
        /// Input map count.
        input_maps: usize,
    },
    /// The output map count does not match the unsigned transaction's
    /// output count.
    #[error("output map count {output_maps} does not match {tx_outputs} transaction output(s)")]
    OutputMapMismatch {
        /// Transaction output count.
        tx_outputs: usize,
        /// Output map count.
        output_maps: usize,
    },
}

/// Complete field report for one PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectReport {
    /// Global map and the unsigned transaction it wraps.
    pub global: GlobalReport,
    /// Per-input maps, in input order.
    pub inputs: Vec<InputReport>,
    /// Per-output maps, in output order.
    pub outputs: Vec<OutputReport>,
    /// Per-input missing-information report.
    pub missing: MissingReport,
}

/// Global map plus the unsigned transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GlobalReport {
    /// TXID of the unsigned transaction.
    pub txid: String,
    /// Version of the unsigned transaction.
    pub version: i32,
    /// Locktime of the unsigned transaction, consensus encoding.
    pub locktime: u32,
    /// Consensus serialization of the unsigned transaction, lower hex: the
    /// exact bytes an external signer commits to. `txid` is this byte
    /// string's computed TXID, so the two can be cross-checked.
    pub unsigned_tx_hex: String,
    /// PSBT serialization version (0 when the field is absent).
    pub psbt_version: u32,
    /// Global extended-public-key entries with their key origins.
    pub xpubs: Vec<XpubReport>,
    /// Unknown global fields as raw key/value hex.
    pub unknown: Vec<RawField>,
    /// Proprietary global fields as raw key/value hex.
    pub proprietary: Vec<RawField>,
}

/// One global extended public key and its origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XpubReport {
    /// Serialized xpub (base58).
    pub xpub: String,
    /// Master key fingerprint, hex.
    pub fingerprint: String,
    /// Derivation path from the master key.
    pub derivation_path: String,
}

/// The outpoint one input spends, from the unsigned transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutpointReport {
    /// TXID of the transaction whose output is spent.
    pub txid: String,
    /// Index of the spent output.
    pub vout: u32,
}

/// One input map, aligned with the input of the same index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputReport {
    /// The outpoint this input spends, from the unsigned transaction: the
    /// exact spend a signer commits to, independent of the (optional) UTXO
    /// maps.
    pub outpoint: OutpointReport,
    /// Consensus sequence of the unsigned transaction's input.
    pub sequence: u32,
    /// Witness UTXO, present for segwit inputs.
    pub witness_utxo: Option<UtxoReport>,
    /// Non-witness UTXO, present for legacy inputs.
    pub non_witness_utxo: Option<NonWitnessUtxoReport>,
    /// Redeem script (P2SH and nested segwit inputs).
    pub redeem_script: Option<ScriptReport>,
    /// Witness script (P2WSH inputs).
    pub witness_script: Option<ScriptReport>,
    /// Public keys with master fingerprints and derivation paths.
    pub bip32_derivation: Vec<KeyOriginReport>,
    /// Partial signatures: the keys that already signed and how.
    pub partial_sigs: PartialSigsReport,
    /// Sighash type the input's signatures must use.
    pub sighash_type: Option<SighashReport>,
    /// Taproot fields, present when any taproot field is set.
    pub taproot: Option<TaprootInputReport>,
    /// Finalized scriptSig, present on finalized inputs.
    pub final_script_sig: Option<ScriptReport>,
    /// Finalized scriptWitness, present on finalized inputs.
    pub final_script_witness: Option<WitnessReport>,
    /// Unknown input fields as raw key/value hex.
    pub unknown: Vec<RawField>,
    /// Proprietary input fields as raw key/value hex.
    pub proprietary: Vec<RawField>,
    /// Cross-check failures between the input map and the unsigned
    /// transaction: suspect data is named, never silently rendered.
    pub warnings: Vec<InputWarning>,
}

/// A detected inconsistency in one input's map data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, strum::Display)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputWarning {
    /// The non-witness UTXO's TXID does not match the input's prevout TXID:
    /// the embedded transaction is not the one the unsigned transaction
    /// spends (UTXO substitution). Its rendered value and spent output are
    /// untrusted.
    NonWitnessUtxoTxidMismatch {
        /// Prevout TXID from the unsigned transaction.
        outpoint_txid: String,
        /// TXID of the embedded non-witness UTXO transaction.
        utxo_txid: String,
    },
}

/// A spent transaction output: value, script, and derived address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UtxoReport {
    /// Output value, integer satoshis.
    pub value_sat: u64,
    /// The output's scriptPubKey.
    pub script: ScriptReport,
    /// Address for the scriptPubKey, when the engine can derive one for the
    /// profile.
    pub address: Option<String>,
}

/// A non-witness UTXO: the referenced previous transaction and the exact
/// output the input spends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NonWitnessUtxoReport {
    /// TXID of the previous transaction.
    pub txid: String,
    /// Output index the input spends.
    pub vout: u32,
    /// The spent output.
    pub spent_output: UtxoReport,
}

/// A script with hex, engine-compatible asm, and best-effort class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptReport {
    /// Lowercase hex of the script bytes.
    pub hex: String,
    /// Bitcoin Core-compatible asm rendering.
    pub asm: String,
    /// Best-effort script class; unknown scripts are never guessed.
    pub class: ScriptClass,
}

/// One public key with its master fingerprint and derivation path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyOriginReport {
    /// Public key, hex.
    pub pubkey: String,
    /// Master key fingerprint, hex.
    pub fingerprint: String,
    /// Derivation path from the master key.
    pub derivation_path: String,
    /// P2PKH address of the key for the profile, for cross-checking against
    /// the wallet's own records.
    pub p2pkh_address: String,
}

/// Partial signatures present on one input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PartialSigsReport {
    /// How many partial signatures the input carries.
    pub count: usize,
    /// Each signature with its key, in key order.
    pub entries: Vec<PartialSigReport>,
}

/// One partial signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PartialSigReport {
    /// Signing public key, hex.
    pub pubkey: String,
    /// DER signature with sighash byte, hex.
    pub signature_hex: String,
    /// P2PKH address of the signing key for the profile.
    pub p2pkh_address: String,
}

/// A sighash type: raw 32-bit value plus the standard name when it is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SighashReport {
    /// Raw sighash value.
    pub raw: u32,
    /// Standard name (`SIGHASH_ALL`, ...), `None` for non-standard values.
    pub standard_name: Option<String>,
}

/// Taproot fields present on one input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaprootInputReport {
    /// Taproot internal key, hex.
    pub internal_key: Option<String>,
    /// Key-spend signature, hex.
    pub key_sig: Option<String>,
    /// How many script-spend signatures are present.
    pub script_sig_count: usize,
    /// How many taproot leaf scripts are present.
    pub script_count: usize,
    /// How many taproot key origins are present.
    pub key_origin_count: usize,
    /// Merkle root, hex, for script-path spends.
    pub merkle_root: Option<String>,
}

/// A finalized witness: the items that go into the input's witness stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WitnessReport {
    /// Witness items, lowercase hex, stack order.
    pub items: Vec<String>,
}

/// One output map, aligned with the output of the same index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutputReport {
    /// Output value, integer satoshis.
    pub value_sat: u64,
    /// The output's scriptPubKey.
    pub script_pubkey: ScriptReport,
    /// Address for the scriptPubKey, when the engine can derive one for the
    /// profile.
    pub address: Option<String>,
    /// Redeem script (P2SH outputs, for the spender's records).
    pub redeem_script: Option<ScriptReport>,
    /// Witness script (P2WSH outputs).
    pub witness_script: Option<ScriptReport>,
    /// Public keys with master fingerprints and derivation paths.
    pub bip32_derivation: Vec<KeyOriginReport>,
    /// Taproot fields, present when any taproot field is set.
    pub taproot: Option<TaprootOutputReport>,
    /// Unknown output fields as raw key/value hex.
    pub unknown: Vec<RawField>,
    /// Proprietary output fields as raw key/value hex.
    pub proprietary: Vec<RawField>,
}

/// Taproot fields present on one output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaprootOutputReport {
    /// Taproot internal key, hex.
    pub internal_key: Option<String>,
    /// Whether a taproot tree is attached.
    pub has_tap_tree: bool,
    /// How many taproot key origins are present.
    pub key_origin_count: usize,
}

/// Missing-information report across all inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingReport {
    /// Per-input missing fields, in input order.
    pub inputs: Vec<InputMissingReport>,
}

/// What one input is still missing before it can be signed or finalized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputMissingReport {
    /// Input index.
    pub index: usize,
    /// Detected script type of the input.
    pub input_type: InputType,
    /// Required fields absent for signing.
    pub missing_for_signing: Vec<MissingField>,
    /// Required fields absent for finalization.
    pub missing_for_finalization: Vec<MissingField>,
}

/// Detected script type of a PSBT input; decides what signing and
/// finalization require.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::Display)]
pub enum InputType {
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
    /// No UTXO information or an unrecognized script; requirements cannot be
    /// determined.
    Unknown,
}

/// A field an input type requires, detected as absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::Display)]
pub enum MissingField {
    /// Spendable prevout information in either UTXO form (legacy inputs
    /// work from either).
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

/// Produce the full inspection report for a PSBT under a chain profile.
pub fn inspect(psbt: &psbt::Psbt, profile: ChainProfile) -> Result<InspectReport, InspectError> {
    check_shape(psbt)?;
    Ok(InspectReport {
        global: global_report(psbt),
        inputs: psbt
            .inputs
            .iter()
            .zip(&psbt.unsigned_tx.input)
            .map(|(input, txin)| input_report(input, txin, profile))
            .collect(),
        outputs: psbt
            .outputs
            .iter()
            .enumerate()
            .map(|(index, output)| output_report(output, psbt, index, profile))
            .collect(),
        missing: missing_report(psbt),
    })
}

/// Strict parses keep maps aligned with the transaction; a hand-built PSBT
/// can violate that, and inspection refuses it instead of inventing entries.
fn check_shape(psbt: &psbt::Psbt) -> Result<(), InspectError> {
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
        return Err(InspectError::InputMapMismatch {
            tx_inputs: psbt.unsigned_tx.input.len(),
            input_maps: psbt.inputs.len(),
        });
    }
    if psbt.outputs.len() != psbt.unsigned_tx.output.len() {
        return Err(InspectError::OutputMapMismatch {
            tx_outputs: psbt.unsigned_tx.output.len(),
            output_maps: psbt.outputs.len(),
        });
    }
    Ok(())
}

fn global_report(psbt: &psbt::Psbt) -> GlobalReport {
    GlobalReport {
        txid: psbt.unsigned_tx.compute_txid().to_string(),
        version: psbt.unsigned_tx.version.0,
        locktime: psbt.unsigned_tx.lock_time.to_consensus_u32(),
        unsigned_tx_hex: bitcoin::consensus::serialize(&psbt.unsigned_tx).to_lower_hex_string(),
        psbt_version: psbt.version,
        xpubs: psbt
            .xpub
            .iter()
            .map(|(xpub, source)| xpub_report(xpub, source))
            .collect(),
        unknown: unknown_fields(&psbt.unknown),
        proprietary: proprietary_fields(&psbt.proprietary),
    }
}

fn xpub_report(xpub: &Xpub, (fingerprint, path): &KeySource) -> XpubReport {
    XpubReport {
        xpub: xpub.to_string(),
        fingerprint: fingerprint.as_bytes()[..].to_lower_hex_string(),
        derivation_path: path.to_string(),
    }
}

fn input_report(input: &psbt::Input, txin: &bitcoin::TxIn, profile: ChainProfile) -> InputReport {
    InputReport {
        outpoint: OutpointReport {
            txid: txin.previous_output.txid.to_string(),
            vout: txin.previous_output.vout,
        },
        sequence: txin.sequence.to_consensus_u32(),
        witness_utxo: input
            .witness_utxo
            .as_ref()
            .map(|txout| utxo_report(&txout.script_pubkey, txout.value, profile)),
        non_witness_utxo: non_witness_utxo_report(input, txin, profile),
        redeem_script: input.redeem_script.as_ref().map(script_report),
        witness_script: input.witness_script.as_ref().map(script_report),
        bip32_derivation: key_origins(&input.bip32_derivation, profile),
        partial_sigs: partial_sigs_report(input, profile),
        sighash_type: input.sighash_type.map(sighash_report),
        taproot: taproot_input_report(input),
        final_script_sig: input.final_script_sig.as_ref().map(script_report),
        final_script_witness: input
            .final_script_witness
            .as_ref()
            .map(|witness| WitnessReport {
                items: witness
                    .iter()
                    .map(|item| item.to_lower_hex_string())
                    .collect(),
            }),
        unknown: unknown_fields(&input.unknown),
        proprietary: proprietary_fields(&input.proprietary),
        warnings: input_warnings(input, txin),
    }
}

/// Cross-checks between one input map and its unsigned-transaction input:
/// a tampered UTXO is a named warning instead of a silently rendered lie.
fn input_warnings(input: &psbt::Input, txin: &bitcoin::TxIn) -> Vec<InputWarning> {
    let mut warnings = Vec::new();
    if let Some(tx) = &input.non_witness_utxo {
        let utxo_txid = tx.compute_txid();
        if utxo_txid != txin.previous_output.txid {
            warnings.push(InputWarning::NonWitnessUtxoTxidMismatch {
                outpoint_txid: txin.previous_output.txid.to_string(),
                utxo_txid: utxo_txid.to_string(),
            });
        }
    }
    warnings
}

/// The spent output inside a non-witness UTXO. The prevout index is a u32
/// that a 64-bit `usize` always holds; a vout past the embedded
/// transaction's outputs has no spent output to report.
fn non_witness_utxo_report(
    input: &psbt::Input,
    txin: &bitcoin::TxIn,
    profile: ChainProfile,
) -> Option<NonWitnessUtxoReport> {
    let tx = input.non_witness_utxo.as_ref()?;
    let vout = usize::try_from(txin.previous_output.vout).ok()?;
    let txout = tx.output.get(vout)?;
    Some(NonWitnessUtxoReport {
        txid: tx.compute_txid().to_string(),
        vout: txin.previous_output.vout,
        spent_output: utxo_report(&txout.script_pubkey, txout.value, profile),
    })
}

fn utxo_report(
    script: &bitcoin::ScriptBuf,
    value: bitcoin::Amount,
    profile: ChainProfile,
) -> UtxoReport {
    UtxoReport {
        value_sat: value.to_sat(),
        script: script_report(script),
        address: address_of(script, profile),
    }
}

fn script_report(script: &bitcoin::ScriptBuf) -> ScriptReport {
    ScriptReport {
        hex: script.as_bytes().to_lower_hex_string(),
        asm: anvil_script::to_asm_string(script),
        class: classify(script),
    }
}

fn address_of(script: &bitcoin::ScriptBuf, profile: ChainProfile) -> Option<String> {
    Address::from_script(script, bitcoin::Network::from(profile))
        .ok()
        .map(|address| address.to_string())
}

fn key_origins(
    derivations: &BTreeMap<bitcoin::secp256k1::PublicKey, KeySource>,
    profile: ChainProfile,
) -> Vec<KeyOriginReport> {
    derivations
        .iter()
        .map(|(pubkey, (fingerprint, path))| KeyOriginReport {
            pubkey: pubkey.to_string(),
            fingerprint: fingerprint.as_bytes()[..].to_lower_hex_string(),
            derivation_path: path.to_string(),
            p2pkh_address: key_render::p2pkh_address(&PublicKey::from(*pubkey), profile)
                .to_string(),
        })
        .collect()
}

fn partial_sigs_report(input: &psbt::Input, profile: ChainProfile) -> PartialSigsReport {
    PartialSigsReport {
        count: input.partial_sigs.len(),
        entries: input
            .partial_sigs
            .iter()
            .map(|(pubkey, signature)| PartialSigReport {
                pubkey: pubkey.to_string(),
                signature_hex: signature.to_vec().to_lower_hex_string(),
                p2pkh_address: key_render::p2pkh_address(pubkey, profile).to_string(),
            })
            .collect(),
    }
}

fn sighash_report(sighash_type: psbt::PsbtSighashType) -> SighashReport {
    SighashReport {
        raw: sighash_type.to_u32(),
        standard_name: standard_sighash_name(sighash_type),
    }
}

/// The standard name of a sighash type, when the raw value is one. ECDSA
/// and taproot share the raw field; whichever parses names it.
fn standard_sighash_name(sighash_type: psbt::PsbtSighashType) -> Option<String> {
    if let Ok(ecdsa) = sighash_type.ecdsa_hash_ty() {
        return Some(ecdsa.to_string());
    }
    sighash_type
        .taproot_hash_ty()
        .ok()
        .map(|taproot| taproot.to_string())
}

fn taproot_input_report(input: &psbt::Input) -> Option<TaprootInputReport> {
    let has_taproot = input.tap_key_sig.is_some()
        || input.tap_internal_key.is_some()
        || input.tap_merkle_root.is_some()
        || !input.tap_script_sigs.is_empty()
        || !input.tap_scripts.is_empty()
        || !input.tap_key_origins.is_empty();
    if !has_taproot {
        return None;
    }
    Some(TaprootInputReport {
        internal_key: input.tap_internal_key.map(|key| key.to_string()),
        key_sig: input
            .tap_key_sig
            .as_ref()
            .map(|signature| signature.to_vec().to_lower_hex_string()),
        script_sig_count: input.tap_script_sigs.len(),
        script_count: input.tap_scripts.len(),
        key_origin_count: input.tap_key_origins.len(),
        merkle_root: input.tap_merkle_root.map(|root| root.to_string()),
    })
}

fn output_report(
    output: &psbt::Output,
    psbt: &psbt::Psbt,
    index: usize,
    profile: ChainProfile,
) -> OutputReport {
    let txout = &psbt.unsigned_tx.output[index];
    OutputReport {
        value_sat: txout.value.to_sat(),
        script_pubkey: script_report(&txout.script_pubkey),
        address: address_of(&txout.script_pubkey, profile),
        redeem_script: output.redeem_script.as_ref().map(script_report),
        witness_script: output.witness_script.as_ref().map(script_report),
        bip32_derivation: key_origins(&output.bip32_derivation, profile),
        taproot: taproot_output_report(output),
        unknown: unknown_fields(&output.unknown),
        proprietary: proprietary_fields(&output.proprietary),
    }
}

fn taproot_output_report(output: &psbt::Output) -> Option<TaprootOutputReport> {
    let has_taproot = output.tap_internal_key.is_some()
        || output.tap_tree.is_some()
        || !output.tap_key_origins.is_empty();
    if !has_taproot {
        return None;
    }
    Some(TaprootOutputReport {
        internal_key: output.tap_internal_key.map(|key| key.to_string()),
        has_tap_tree: output.tap_tree.is_some(),
        key_origin_count: output.tap_key_origins.len(),
    })
}

fn missing_report(psbt: &psbt::Psbt) -> MissingReport {
    MissingReport {
        inputs: (0..psbt.inputs.len())
            .map(|index| {
                let (signing, finalizing) = missing_fields(&psbt.inputs[index], psbt, index);
                InputMissingReport {
                    index,
                    input_type: input_type(&psbt.inputs[index], psbt, index),
                    missing_for_signing: signing,
                    missing_for_finalization: finalizing,
                }
            })
            .collect(),
    }
}

/// The fields one input still lacks for signing and for finalization.
fn missing_fields(
    input: &psbt::Input,
    psbt: &psbt::Psbt,
    index: usize,
) -> (Vec<MissingField>, Vec<MissingField>) {
    let (signing_required, finalizing_required) = required_fields(input_type(input, psbt, index));
    let absent = |fields: Vec<MissingField>| {
        fields
            .into_iter()
            .filter(|f| is_absent(input, *f))
            .collect()
    };
    (absent(signing_required), absent(finalizing_required))
}

/// The fields an input type requires for (signing, finalizing), before
/// absence is checked. Signing additionally needs the UTXO information that
/// establishes what is being spent; finalization needs only the signature
/// material and the scripts the signatures validate against.
fn required_fields(input_type: InputType) -> (Vec<MissingField>, Vec<MissingField>) {
    match input_type {
        InputType::P2pkh => (
            vec![MissingField::AnyUtxo, MissingField::PartialSignature],
            vec![MissingField::PartialSignature],
        ),
        InputType::P2sh => (
            vec![
                MissingField::AnyUtxo,
                MissingField::RedeemScript,
                MissingField::PartialSignature,
            ],
            vec![MissingField::RedeemScript, MissingField::PartialSignature],
        ),
        InputType::P2wpkh => (
            vec![MissingField::WitnessUtxo, MissingField::PartialSignature],
            vec![MissingField::PartialSignature],
        ),
        InputType::P2shP2wpkh => (
            vec![
                MissingField::WitnessUtxo,
                MissingField::RedeemScript,
                MissingField::PartialSignature,
            ],
            vec![MissingField::RedeemScript, MissingField::PartialSignature],
        ),
        InputType::P2wsh => (
            vec![
                MissingField::WitnessUtxo,
                MissingField::WitnessScript,
                MissingField::PartialSignature,
            ],
            vec![MissingField::WitnessScript, MissingField::PartialSignature],
        ),
        InputType::P2shP2wsh => (
            vec![
                MissingField::WitnessUtxo,
                MissingField::RedeemScript,
                MissingField::WitnessScript,
                MissingField::PartialSignature,
            ],
            vec![
                MissingField::RedeemScript,
                MissingField::WitnessScript,
                MissingField::PartialSignature,
            ],
        ),
        InputType::P2trKeyPath => (
            vec![MissingField::WitnessUtxo, MissingField::TapKeySig],
            vec![MissingField::TapKeySig],
        ),
        InputType::P2trScriptPath => (
            vec![MissingField::WitnessUtxo, MissingField::TapScriptSigs],
            vec![MissingField::TapScriptSigs],
        ),
        // Requirements cannot be determined; only the total absence of
        // UTXO information is worth naming, and nothing more can be said
        // for finalization.
        InputType::Unknown => (vec![MissingField::AnyUtxo], Vec::new()),
    }
}

fn is_absent(input: &psbt::Input, field: MissingField) -> bool {
    match field {
        MissingField::AnyUtxo => input.witness_utxo.is_none() && input.non_witness_utxo.is_none(),
        MissingField::WitnessUtxo => input.witness_utxo.is_none(),
        MissingField::RedeemScript => input.redeem_script.is_none(),
        MissingField::WitnessScript => input.witness_script.is_none(),
        MissingField::PartialSignature => input.partial_sigs.is_empty(),
        MissingField::TapKeySig => input.tap_key_sig.is_none(),
        MissingField::TapScriptSigs => input.tap_script_sigs.is_empty(),
    }
}

/// Detect the script type of one input from its UTXO and script maps.
///
/// Detection order: the UTXO's scriptPubKey class decides; P2SH refines
/// through the redeem script; taproot splits into key and script path by
/// the presence of leaf scripts.
pub fn input_type(input: &psbt::Input, psbt: &psbt::Psbt, index: usize) -> InputType {
    let script_pubkey = match utxo_script(input, psbt, index) {
        Some(script) => script,
        None => return InputType::Unknown,
    };
    match classify(&script_pubkey) {
        ScriptClass::P2pkh => InputType::P2pkh,
        ScriptClass::P2wpkh => InputType::P2wpkh,
        ScriptClass::P2wsh => InputType::P2wsh,
        ScriptClass::P2tr => {
            if input.tap_scripts.is_empty() {
                InputType::P2trKeyPath
            } else {
                InputType::P2trScriptPath
            }
        }
        ScriptClass::P2sh => match input.redeem_script.as_deref().map(classify) {
            Some(ScriptClass::P2wpkh) => InputType::P2shP2wpkh,
            Some(ScriptClass::P2wsh) => InputType::P2shP2wsh,
            _ => InputType::P2sh,
        },
        // OP_RETURN, bare multisig, bare data, bare P2PK, and
        // unrecognized scripts as an input's scriptPubKey are not input
        // types this surface names (P2PK spending arrives with a Phase 5
        // surface; the others are not spendable inputs).
        ScriptClass::OpReturn
        | ScriptClass::Multisig { m: _, n: _ }
        | ScriptClass::P2pk
        | ScriptClass::BareData
        | ScriptClass::NonStandard => InputType::Unknown,
    }
}

/// The scriptPubKey of the UTXO an input spends, from whichever UTXO form
/// is present. A missing UTXO yields `None` rather than a guess.
fn utxo_script(input: &psbt::Input, psbt: &psbt::Psbt, index: usize) -> Option<bitcoin::ScriptBuf> {
    if let Some(txout) = &input.witness_utxo {
        return Some(txout.script_pubkey.clone());
    }
    let tx = input.non_witness_utxo.as_ref()?;
    let txin = psbt.unsigned_tx.input.get(index)?;
    let vout = usize::try_from(txin.previous_output.vout).ok()?;
    tx.output.get(vout).map(|txout| txout.script_pubkey.clone())
}

#[cfg(test)]
mod tests;
