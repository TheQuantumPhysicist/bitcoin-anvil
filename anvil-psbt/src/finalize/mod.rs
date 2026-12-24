//! Finalize supported script types and extract the final transaction
//! (BIP 174 finalization; spec section 10).
//!
//! - The engine (`bitcoin 0.32`) has no finalizer; this module adds it over
//!   engine types: it turns partial signatures into final scriptSig /
//!   scriptWitness fields, then extracts through the engine's
//!   `Psbt::extract_tx`.
//! - Supported input types: P2PKH, P2SH (multisig redeem scripts), P2WPKH,
//!   P2WSH, P2SH-P2WPKH, P2SH-P2WSH, and taproot key-path spends. Taproot
//!   script-path spends are reported as not finalizable (leaf selection is
//!   the signer's choice; the report names it). A P2SH redeem script or
//!   P2WSH witness script that is not bare multisig has no finalization
//!   path: it is refused as an unsupported script shape rather than
//!   finalized into a consensus-invalid scriptSig or witness.
//! - Nothing is guessed: an input missing signature material is reported
//!   as blocked with the absent field named, and a PSBT with any blocked
//!   input is not finalized.
//! - Multisig finalization orders signatures by each key's position in the
//!   script (script order is consensus order) and prepends the OP_0 dummy
//!   the CHECKMULTISIG off-by-one bug requires.

use crate::inspect::{InputType, MissingField, input_type};
use anvil_core::{ScriptClass, classify};
use anvil_keys::pubkey as key_parse;
use bitcoin::key::PublicKey;
use bitcoin::psbt;
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::{ScriptBuf, Transaction, Witness};
use thiserror::Error;

/// Finalization failures.
#[derive(Debug, Error)]
pub enum FinalizeError {
    /// At least one input cannot be finalized; the report names every
    /// blockage. Nothing is finalized.
    #[error("PSBT has inputs that cannot be finalized: {:?}", blockages)]
    NotFinalizable {
        /// One entry per blocked input.
        blockages: Vec<InputBlockage>,
    },
    /// The engine refused to extract the finalized transaction.
    #[error("transaction extraction failed: {0}")]
    Extract(
        #[source]
        #[from]
        Box<bitcoin::psbt::ExtractTxError>,
    ),
    /// Only PSBT v0 is supported; v2 is a later milestone (spec section
    /// 10).
    #[error("PSBT version {version} is not supported; only v0")]
    UnsupportedVersion {
        /// The PSBT's version field.
        version: u32,
    },
    /// The input and output maps do not line up with the unsigned
    /// transaction. Strict parses never produce this.
    #[error("PSBT maps are misaligned with the unsigned transaction")]
    MisalignedMaps,
}

/// What one finalized input produced and what the extraction gave.
#[derive(Debug, Clone, PartialEq)]
pub struct FinalizeOutcome {
    /// The finalized PSBT (final scriptSig/scriptWitness filled in).
    pub psbt: psbt::Psbt,
    /// The extracted transaction.
    pub transaction: Transaction,
}

/// Why one input cannot be finalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum BlockageReason {
    /// A required field is absent.
    MissingField(MissingField),
    /// More than one partial signature for an input type that takes
    /// exactly one.
    AmbiguousSignature,
    /// The input type has no finalization path in this crate.
    UnsupportedType,
    /// A P2SH redeem script or P2WSH witness script that is not a
    /// recognized finalizable shape (bare multisig). Finalizing it would
    /// emit a consensus-invalid scriptSig or witness.
    UnsupportedScriptShape,
    /// The input carries final fields but they do not cover what its
    /// type spends through (a pure witness program without a witness, a
    /// legacy input without a scriptSig).
    IncompleteFinalFields,
}

/// One blocked input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InputBlockage {
    /// Input index.
    pub index: usize,
    /// Detected script type of the input.
    pub input_type: InputType,
    /// Why the input is blocked.
    pub reason: BlockageReason,
}

/// Per-input finalizability report (Serialize-only output).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FinalizabilityReport {
    /// Per-input status, in input order.
    pub inputs: Vec<InputStatus>,
}

/// One input's finalizability.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InputStatus {
    /// Input index.
    pub index: usize,
    /// Detected script type of the input.
    pub input_type: InputType,
    /// Ready, or the blockages that prevent finalization.
    pub status: FinalizableStatus,
}

/// Whether an input is ready for finalization.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum FinalizableStatus {
    /// The input has everything its type requires.
    Ready,
    /// The input is blocked; every reason found is listed.
    Blocked(Vec<BlockageReason>),
}

/// Report which inputs are finalizable and which are blocked, and why.
pub fn finalizability(psbt: &psbt::Psbt) -> FinalizabilityReport {
    FinalizabilityReport {
        inputs: (0..psbt.inputs.len())
            .map(|index| {
                let input = &psbt.inputs[index];
                let t = input_type(input, psbt, index);
                let status = match finalize_input(input, t) {
                    Ok(_) => FinalizableStatus::Ready,
                    Err(reasons) => FinalizableStatus::Blocked(reasons),
                };
                InputStatus {
                    index,
                    input_type: t,
                    status,
                }
            })
            .collect(),
    }
}

/// Finalize every input and extract the transaction. Pure: returns a new
/// finalized PSBT plus the extracted transaction; the input PSBT is
/// untouched.
pub fn finalize(psbt: &psbt::Psbt) -> Result<FinalizeOutcome, FinalizeError> {
    if psbt.version != 0 {
        return Err(FinalizeError::UnsupportedVersion {
            version: psbt.version,
        });
    }
    if psbt.inputs.len() != psbt.unsigned_tx.input.len()
        || psbt.outputs.len() != psbt.unsigned_tx.output.len()
    {
        return Err(FinalizeError::MisalignedMaps);
    }
    let mut blockages = Vec::new();
    let mut finalized = psbt.clone();
    for (index, input) in psbt.inputs.iter().enumerate() {
        let t = input_type(input, psbt, index);
        match finalize_input(input, t) {
            Ok(finalized_fields) => {
                finalized.inputs[index] = merge_final_fields(input, finalized_fields);
            }
            Err(reasons) => blockages.push(InputBlockage {
                index,
                input_type: t,
                reason: reasons[0], // never empty: every error arm constructs at least one blockage
            }),
        }
    }
    if !blockages.is_empty() {
        return Err(FinalizeError::NotFinalizable { blockages });
    }
    let transaction = finalized.clone().extract_tx().map_err(Box::new)?;
    Ok(FinalizeOutcome {
        psbt: finalized,
        transaction,
    })
}

/// The final scriptSig and scriptWitness for one input, or every blockage
/// found. Legacy types produce the scriptSig, segwit types the witness,
/// nested types both.
fn finalize_input(
    input: &psbt::Input,
    t: InputType,
) -> Result<(Option<ScriptBuf>, Option<Witness>), Vec<BlockageReason>> {
    // Verification boundary: finalization serializes the partial
    // signatures it finds into final fields and verifies nothing -- the
    // digest recomputation and the kept-signature warning live in the
    // recording seam (set_partial_signature), which is the only path new
    // or re-signed entries take. An entry that arrived in the PSBT
    // unverified (crafted out of band) embeds here as-is; the
    // finalization report and the signing summary are the surfaces that
    // must carry validity claims, never this pass-through.
    //
    // An already-finalized input (combine of a finalized PSBT) passes
    // through untouched when the final fields cover what its type spends
    // through; re-running finalization on it is a no-op. A partial final
    // surface (a witness program with only a scriptSig) is refused
    // instead of extracting a witness-less transaction.
    if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
        final_surface_complete(input, t)?;
        return Ok((
            input.final_script_sig.clone(),
            input.final_script_witness.clone(),
        ));
    }
    match t {
        InputType::P2pkh => {
            let (key, sig) = single_signature(input)?;
            let script = Builder::new()
                .push_slice(push_bytes(&sig.to_vec()))
                .push_slice(push_bytes(&key.to_bytes()))
                .into_script();
            Ok((Some(script), Some(Witness::default())))
        }
        InputType::P2wpkh => {
            let (key, sig) = single_signature(input)?;
            let witness = Witness::from_slice(&[sig.to_vec(), key.to_bytes()]);
            Ok((None, Some(witness)))
        }
        InputType::P2shP2wpkh => {
            let redeem = redeem(input)?;
            let (key, sig) = single_signature(input)?;
            let script = Builder::new()
                .push_slice(push_bytes(redeem.as_bytes()))
                .into_script();
            let witness = Witness::from_slice(&[sig.to_vec(), key.to_bytes()]);
            Ok((Some(script), Some(witness)))
        }
        InputType::P2sh => {
            let redeem = redeem(input)?;
            recognized_multisig_shape(&redeem)?;
            let script = legacy_script_sig(&redeem, input)?;
            Ok((Some(script), Some(Witness::default())))
        }
        InputType::P2wsh => {
            let witness_script = witness_script(input)?;
            recognized_multisig_shape(&witness_script)?;
            let witness = segwit_witness(&witness_script, input)?;
            Ok((None, Some(witness)))
        }
        InputType::P2shP2wsh => {
            let redeem = redeem(input)?;
            let witness_script = witness_script(input)?;
            recognized_multisig_shape(&witness_script)?;
            let script = Builder::new()
                .push_slice(push_bytes(redeem.as_bytes()))
                .into_script();
            let witness = segwit_witness(&witness_script, input)?;
            Ok((Some(script), Some(witness)))
        }
        InputType::P2trKeyPath => {
            let key_sig = input
                .tap_key_sig
                .as_ref()
                .ok_or(vec![BlockageReason::MissingField(MissingField::TapKeySig)])?;
            let witness = Witness::from_slice(&[key_sig.to_vec()]);
            Ok((None, Some(witness)))
        }
        // Script-path spends need the signer's chosen leaf; the report
        // names the type as unsupported rather than guessing a leaf.
        InputType::P2trScriptPath | InputType::Unknown => {
            Err(vec![BlockageReason::UnsupportedType])
        }
    }
}

/// The final fields present must cover the input type's final surface:
/// legacy spends finalize into a scriptSig, pure witness programs into a
/// witness. A nested (P2SH-wrapped segwit) spend finalizes into both,
/// but BIP 174's own finalization example records only the scriptSig
/// (the witness may live only in the transaction), so either final field
/// stands as a complete external finalization there. An Unknown type has
/// no requirements to check.
fn final_surface_complete(input: &psbt::Input, t: InputType) -> Result<(), Vec<BlockageReason>> {
    let complete = match t {
        InputType::P2pkh | InputType::P2sh => input.final_script_sig.is_some(),
        InputType::P2wpkh
        | InputType::P2wsh
        | InputType::P2trKeyPath
        | InputType::P2trScriptPath => input.final_script_witness.is_some(),
        InputType::P2shP2wpkh | InputType::P2shP2wsh | InputType::Unknown => true,
    };
    if complete {
        Ok(())
    } else {
        Err(vec![BlockageReason::IncompleteFinalFields])
    }
}

/// A P2SH redeem script or P2WSH witness script finalizes only as bare
/// multisig (the shared `classify` seam answers the same shape question
/// as `anvil-core`'s multisig check), and every push must parse as a
/// public key through the same `key_parse` seam the signature orderer
/// uses: a multisig-CLASSIFIED script's pushes are exactly its key
/// slots, so a non-key push has no signature slot, no finalization path,
/// and would emit a consensus-invalid spend. Anything else (a P2PKH-
/// shaped redeem, a custom script) is refused the same way.
fn recognized_multisig_shape(script: &ScriptBuf) -> Result<(), Vec<BlockageReason>> {
    match classify(script) {
        ScriptClass::Multisig { m: _, n: _ } => {}
        ScriptClass::P2pkh
        | ScriptClass::P2sh
        | ScriptClass::P2wpkh
        | ScriptClass::P2wsh
        | ScriptClass::P2tr
        | ScriptClass::P2pk
        | ScriptClass::OpReturn
        | ScriptClass::BareData
        | ScriptClass::NonStandard => return Err(vec![BlockageReason::UnsupportedScriptShape]),
    }
    for item in anvil_script::disassemble(script) {
        let data = match item.payload {
            anvil_script::ItemPayload::Push { opcode: _, data } => data,
            // The classified shape puts opcodes only at m, n, and
            // CHECKMULTISIG; a truncated push never classifies multisig.
            anvil_script::ItemPayload::Opcode(_)
            | anvil_script::ItemPayload::Truncated { opcode: _ } => {
                continue;
            }
        };
        if key_parse::from_bytes(data).is_err() {
            return Err(vec![BlockageReason::UnsupportedScriptShape]);
        }
    }
    Ok(())
}

fn merge_final_fields(
    input: &psbt::Input,
    (script_sig, script_witness): (Option<ScriptBuf>, Option<Witness>),
) -> psbt::Input {
    psbt::Input {
        final_script_sig: script_sig,
        final_script_witness: script_witness,
        ..input.clone()
    }
}

/// The one (key, signature) pair an input type with exactly-one-signature
/// semantics must carry.
fn single_signature(
    input: &psbt::Input,
) -> Result<(PublicKey, bitcoin::ecdsa::Signature), Vec<BlockageReason>> {
    match input.partial_sigs.len() {
        0 => Err(vec![BlockageReason::MissingField(
            MissingField::PartialSignature,
        )]),
        1 => {
            let (key, sig) = input.partial_sigs.iter().next().expect("len checked as 1");
            Ok((*key, *sig))
        }
        _ => Err(vec![BlockageReason::AmbiguousSignature]),
    }
}

fn redeem(input: &psbt::Input) -> Result<ScriptBuf, Vec<BlockageReason>> {
    input
        .redeem_script
        .clone()
        .ok_or(vec![BlockageReason::MissingField(
            MissingField::RedeemScript,
        )])
}

fn witness_script(input: &psbt::Input) -> Result<ScriptBuf, Vec<BlockageReason>> {
    input
        .witness_script
        .clone()
        .ok_or(vec![BlockageReason::MissingField(
            MissingField::WitnessScript,
        )])
}

/// scriptSig for a legacy script spend: the CHECKMULTISIG dummy, then
/// each signature in script key order, then the script itself. The
/// caller's shape gate guarantees the script is bare multisig.
fn legacy_script_sig(
    script: &ScriptBuf,
    input: &psbt::Input,
) -> Result<ScriptBuf, Vec<BlockageReason>> {
    let signatures = script_order_signatures(script, input)?;
    let mut builder = Builder::new();
    builder = builder.push_slice(PushBytesBuf::new());
    for signature in signatures {
        builder = builder.push_slice(push_bytes(&signature.to_vec()));
    }
    Ok(builder
        .push_slice(push_bytes(script.as_bytes()))
        .into_script())
}

/// Witness for a segwit script spend: the CHECKMULTISIG dummy, then
/// each signature in script key order, then the script itself. The
/// caller's shape gate guarantees the script is bare multisig.
fn segwit_witness(script: &ScriptBuf, input: &psbt::Input) -> Result<Witness, Vec<BlockageReason>> {
    let signatures = script_order_signatures(script, input)?;
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(signatures.len() + 2);
    items.push(Vec::new());
    for signature in signatures {
        items.push(signature.to_vec());
    }
    items.push(script.as_bytes().to_vec());
    Ok(Witness::from_slice(&items))
}

/// The partial signatures of `input`, ordered by each key's position among
/// the script's pubkey pushes. A script key with no signature is reported
/// as missing; pushes that are not pubkeys contribute no signature slot.
fn script_order_signatures(
    script: &ScriptBuf,
    input: &psbt::Input,
) -> Result<Vec<bitcoin::ecdsa::Signature>, Vec<BlockageReason>> {
    let mut signatures = Vec::new();
    for item in anvil_script::disassemble(script) {
        let data = match item.payload {
            anvil_script::ItemPayload::Push { opcode: _, data } => data,
            // Only pushed pubkeys carry signature order.
            anvil_script::ItemPayload::Opcode(_)
            | anvil_script::ItemPayload::Truncated { opcode: _ } => {
                continue;
            }
        };
        let key = match key_parse::from_bytes(data) {
            Ok(key) => key,
            Err(_) => continue,
        };
        match input.partial_sigs.get(&key) {
            Some(signature) => signatures.push(*signature),
            None => {
                return Err(vec![BlockageReason::MissingField(
                    MissingField::PartialSignature,
                )]);
            }
        }
    }
    Ok(signatures)
}

/// Wrap bytes for the engine builder's push. Signature and pubkey byte
/// lengths are bounded (at most 72 and 65 bytes), far below the PushBytes
/// limit, so the extension cannot fail.
fn push_bytes(data: &[u8]) -> PushBytesBuf {
    let mut buffer = PushBytesBuf::with_capacity(data.len());
    buffer
        .extend_from_slice(data)
        .expect("signatures and pubkeys are far below the PushBytes limit");
    buffer
}

#[cfg(test)]
mod tests;
