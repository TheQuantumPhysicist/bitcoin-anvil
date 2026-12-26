//! Signing over `anvil-sign` (the engine's isolation layer for
//! private-key operations): deterministic ECDSA/Schnorr input signing,
//! PSBT partial signatures, message signing, and BIP 32 derivation.
//! Secret material enters as strings, is parsed by the engine's own
//! seams, and never re-enters any report: every returned fact is
//! public material.

use crate::error::WasmError;
use crate::psbt::{self, Readiness};
use crate::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use crate::support::{narrow, parse_tx_hex};
use crate::tx::{TxOutSpec, engine_prevouts, tx_validity_typed};
use crate::{SignatureLayer, SignatureStatus};
use anvil_chain::ChainProfile;
use anvil_core::SighashMode;
use anvil_sign::{
    EcdsaInputSignature, PsbtInputSignature, SchnorrInputSignature, ScriptPathSignature,
    decode_wif, derive_xprv, sign_ecdsa_input, sign_message, sign_psbt_input, sign_schnorr_input,
};
use bitcoin::bip32::DerivationPath;
use bitcoin::taproot::ControlBlock;
use serde::{Deserialize, Serialize};
use strum::IntoEnumIterator;

/// A sighash mode named as the engine spells it ("Default", "All",
/// "SingleAnyoneCanPay", ...). Parsed by matching the engine's own
/// Display names -- the mode set is closed and iterated, so an
/// unknown name is a rejected request, never a guess.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct SighashModeName(pub String);

pub fn parse_mode(name: &SighashModeName) -> Result<SighashMode, WasmError> {
    SighashMode::iter()
        .find(|mode| mode.to_string() == name.0)
        .ok_or_else(|| {
            WasmError::msg(format!(
                "unknown sighash type {:?}; the engine names them {}",
                name.0,
                SighashMode::iter()
                    .map(|mode| mode.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })
}

/// A signing key as it crosses the boundary: a WIF string. The
/// engine's `decode_wif` validates the chain prefix; the secret key
/// is consumed by the signer and never stored.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SignKeySpec {
    /// The WIF the UI collects in a password-style input (D-1-6).
    pub wif: String,
    /// The compressed flag must match the encoding the key entered
    /// through; a legacy UTXO paying an uncompressed key only
    /// accepts that form.
    pub compressed: bool,
}

fn parse_key(
    spec: &SignKeySpec,
    profile: ChainProfile,
) -> Result<bitcoin::secp256k1::SecretKey, WasmError> {
    let decoded = decode_wif(&spec.wif, profile).map_err(WasmError::rejected)?;
    Ok(decoded.secret)
}

/// The ECDSA signature view: digest, DER, the encoded witness/script
/// push, and the matching pubkey. Public material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EcdsaSignatureView {
    pub sighash_hex: String,
    pub der_hex: String,
    pub encoded_hex: String,
    pub pubkey_hex: String,
}

/// The Schnorr signature view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchnorrSignatureView {
    pub sighash_hex: String,
    pub signature_hex: String,
    pub pubkey_xonly_hex: String,
}

/// The script-path signature view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptPathSignatureView {
    pub sighash_hex: String,
    pub signature_hex: String,
}

/// The PSBT partial-signature view: the digest, the map key, the map
/// value, and the updated PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PsbtSignatureView {
    pub sighash_hex: String,
    pub pubkey_hex: String,
    pub signature_hex: String,
    pub psbt_base64: String,
}

/// The derivation view: the child xprv (the tool's purpose), plus its
/// public fingerprints. The xprv string is secret BY DESIGN (the
/// engine documents it: derivation output is the user's own copy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeriveView {
    pub xprv: String,
    pub fingerprint: String,
    pub parent_fingerprint: String,
}

// --- typed doors -----------------------------------------------------------

/// Signs one input of a raw transaction (ECDSA: legacy + segwit v0).
pub fn sign_input_ecdsa_typed(
    tx_hex: &str,
    index: u64,
    mode: &SighashModeName,
    prevouts: &[Option<TxOutSpec>],
    key: &SignKeySpec,
    profile: ChainProfile,
) -> Result<EcdsaInputSignature, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let prevout_txouts = engine_prevouts(prevouts)?;
    let secret = parse_key(key, profile)?;
    sign_ecdsa_input(
        &tx,
        narrow(index)?,
        parse_mode(mode)?,
        &prevout_txouts,
        &secret,
        key.compressed,
    )
    .map_err(WasmError::rejected)
}

/// Assemble only single-key templates whose locking script matches this key.
/// Never overwrite unlocking data already supplied by another signer.
pub fn assemble_ecdsa(
    args: &crate::sighash::SighashVerifyArgs,
) -> Result<Option<String>, WasmError> {
    let mut tx = parse_tx_hex(&args.tx_hex)?;
    let index = narrow(args.input_index)?;
    let input = tx
        .input
        .get_mut(index)
        .ok_or_else(|| WasmError::msg("Input index out of range."))?;
    let outputs = engine_prevouts(&args.prevouts)?;
    let Some(Some(output)) = outputs.get(index) else {
        return Ok(None);
    };
    if !input.script_sig.is_empty() || !input.witness.is_empty() {
        return Ok(None);
    }
    let key = bitcoin::PublicKey::from_slice(&crate::support::hex_bytes(&args.pubkey_hex)?)
        .map_err(WasmError::rejected)?;
    let signature = crate::support::hex_bytes(&args.signature_hex)?;
    if output.script_pubkey == bitcoin::ScriptBuf::new_p2pkh(&key.pubkey_hash()) {
        let push =
            bitcoin::script::PushBytesBuf::try_from(signature).map_err(WasmError::rejected)?;
        input.script_sig = bitcoin::script::Builder::new()
            .push_slice(push)
            .push_key(&key)
            .into_script();
    } else if output.script_pubkey
        == bitcoin::ScriptBuf::new_p2wpkh(&key.wpubkey_hash().map_err(WasmError::rejected)?)
    {
        input.witness.push(signature);
        input.witness.push(key.to_bytes());
    } else {
        return Ok(None);
    }
    Ok(Some(crate::support::tx_to_hex(&tx)))
}

/// Signs one taproot key-path input (BIP 340).
pub fn sign_input_schnorr_typed(
    tx_hex: &str,
    index: u64,
    mode: &SighashModeName,
    prevouts: &[Option<TxOutSpec>],
    key: &SignKeySpec,
    profile: ChainProfile,
) -> Result<SchnorrInputSignature, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let prevout_txouts = engine_prevouts(prevouts)?;
    let secret = parse_key(key, profile)?;
    sign_schnorr_input(
        &tx,
        narrow(index)?,
        parse_mode(mode)?,
        &prevout_txouts,
        &secret,
        None,
    )
    .map_err(WasmError::rejected)
}

/// The taproot script-path material: the leaf script and its
/// inclusion proof, in one struct.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ScriptPathSpec {
    pub leaf_script_hex: String,
    pub control_block_hex: String,
}

impl ScriptPathSpec {
    fn decode(&self) -> Result<(bitcoin::ScriptBuf, ControlBlock), WasmError> {
        let script =
            bitcoin::ScriptBuf::from_hex(&self.leaf_script_hex).map_err(WasmError::rejected)?;
        let control = ControlBlock::decode(&crate::support::hex_bytes(&self.control_block_hex)?)
            .map_err(WasmError::rejected)?;
        Ok((script, control))
    }
}

/// The engine infers the script path from the last two witness elements.
pub fn explain_script_path(
    args: &crate::sighash::SighashExplainArgs,
    spec: &ScriptPathSpec,
) -> Result<anvil_core::SighashExplanation, WasmError> {
    let mut tx = parse_tx_hex(&args.tx_hex)?;
    let index = narrow(args.input_index)?;
    let prevouts = engine_prevouts(&args.prevouts)?;
    let spent = prevouts
        .get(index)
        .and_then(Option::as_ref)
        .ok_or_else(|| WasmError::msg("Supply the Taproot previous output."))?;
    let (script, control) = spec.decode()?;
    anvil_sign::validate_control_block(index, spent, &script, &control)
        .map_err(WasmError::rejected)?;
    let input = tx
        .input
        .get_mut(index)
        .ok_or_else(|| WasmError::msg("Input index out of range."))?;
    input.witness = bitcoin::Witness::from_slice(&[script.as_bytes(), &control.serialize()]);
    anvil_core::explain(&tx, index, args.sighash_type, &prevouts).map_err(WasmError::rejected)
}

/// Signs one taproot script-path input (BIP 341/342).
pub fn sign_input_script_path_typed(
    tx_hex: &str,
    index: u64,
    mode: &SighashModeName,
    prevouts: &[Option<TxOutSpec>],
    spec: &ScriptPathSpec,
    key: &SignKeySpec,
    profile: ChainProfile,
) -> Result<ScriptPathSignature, WasmError> {
    let tx = parse_tx_hex(tx_hex)?;
    let prevout_txouts = engine_prevouts(prevouts)?;
    let (leaf_script, control) = spec.decode()?;
    let secret = parse_key(key, profile)?;
    anvil_sign::sign_script_path_input(
        &tx,
        narrow(index)?,
        parse_mode(mode)?,
        &prevout_txouts,
        &leaf_script,
        &control,
        &secret,
    )
    .map_err(WasmError::rejected)
}

/// Signs one PSBT input into a partial signature; returns the
/// signature and the updated PSBT (base64).
pub fn sign_psbt_input_typed(
    psbt_base64: &str,
    index: u64,
    mode: &SighashModeName,
    key: &SignKeySpec,
    profile: ChainProfile,
) -> Result<(PsbtInputSignature, String), WasmError> {
    let parsed = anvil_psbt::parse_base64(psbt_base64).map_err(WasmError::rejected)?;
    let secret = parse_key(key, profile)?;
    let signature = sign_psbt_input(
        &parsed,
        narrow(index)?,
        parse_mode(mode)?,
        &secret,
        key.compressed,
    )
    .map_err(WasmError::rejected)?;
    let mut signed = parsed;
    let (pubkey, signature_value) = (signature.pubkey, signature.signature);
    signed
        .inputs
        .get_mut(narrow(index)?)
        .ok_or_else(|| WasmError::msg("the input vanished while signing"))?
        .partial_sigs
        .insert(pubkey, signature_value);
    let encoded = anvil_psbt::to_base64(&signed);
    Ok((signature, encoded))
}

/// Signs a message in Core's `signmessage` format; returns the base64
/// signature string (public material).
pub fn sign_message_typed(
    message: &str,
    key: &SignKeySpec,
    profile: ChainProfile,
) -> Result<String, WasmError> {
    let secret = parse_key(key, profile)?;
    Ok(sign_message(message, &secret, key.compressed))
}

/// The WIF encoding of a carried derived leaf key (compressed): the
/// Sign page's derived-key (session) mode converts the xprv its
/// session carry holds through this seam, so the ONE signing path
/// below it (the WIF parse in `parse_key`) stays the only signing
/// path. The returned WIF is SECRET material: the UI hands it
/// straight to the signing doors and never persists it or renders it
/// unmasked (D-1-6, D-2-9).
pub fn derived_key_wif_typed(xprv: &str, profile: ChainProfile) -> Result<String, WasmError> {
    let info = anvil_keys::bip32::inspect(xprv, profile).map_err(|error| {
        WasmError::msg(format!("the carried derived key did not parse: {error}"))
    })?;
    let secret = match info.key {
        anvil_keys::bip32::XKey::Private(secret) => secret,
        anvil_keys::bip32::XKey::Public(_) => {
            return Err(WasmError::msg(
                "the carried key is an extended PUBLIC key: a watch-only key cannot sign",
            ));
        }
    };
    Ok(anvil_keys::wif::encode(&secret, true, profile))
}

/// Derives a child xprv along an explicit BIP 32 path.
pub fn key_derive_xprv_typed(xprv: &str, path: &str) -> Result<DeriveView, WasmError> {
    let derivation = path
        .parse::<DerivationPath>()
        .map_err(|_| WasmError::msg(format!("invalid BIP 32 derivation path {path:?}")))?;
    let child = derive_xprv(xprv, &derivation).map_err(WasmError::rejected)?;
    let secp = bitcoin::secp256k1::Secp256k1::signing_only();
    Ok(DeriveView {
        xprv: child.to_string(),
        fingerprint: child.fingerprint(&secp).to_string(),
        parent_fingerprint: child.parent_fingerprint.to_string(),
    })
}

// --- report formation ------------------------------------------------------

/// An input signature as an inspection report (the sign page's
/// post-signing panel).
pub fn signature_report(
    sighash_hex: &str,
    encoded_hex: &str,
    pubkey_hex: &str,
    input_index: u64,
) -> InspectionReport {
    InspectionReport {
        heading: format!("Signature for input {input_index}"),
        badge: Badge::new(BadgeKind::Decoded, "Signed"),
        rows: vec![
            Row::hex("Signature hash", sighash_hex.to_string()),
            Row::hex("Signature (encoded)", encoded_hex.to_string()),
            Row::hex("Public key", pubkey_hex.to_string()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "Standalone signature only. No transaction was assembled or verified.".into(),
            reason: "The nonce is deterministic (RFC 6979/BIP 340), so re-signing reproduces it; nothing random leaked into the signature.".into(),
            evidence: vec![format!("digest {sighash_hex}")],
            next_action: "Check the script and key, assemble the unlocking data and validate the spend separately.".into(),
        },
    }
}

/// A message signature as an inspection report.
pub fn message_signature_report(message: &str, signature_base64: &str) -> InspectionReport {
    InspectionReport {
        heading: "Message signature".into(),
        badge: Badge::new(BadgeKind::Decoded, "Signed"),
        rows: vec![
            Row::text("Message", message.to_string()),
            Row::text("Signature (base64, Core format)", signature_base64.to_string()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The message is signed in Bitcoin Core's signmessage format.".into(),
            reason: "The digest is the engine's message hash over the legacy prefix; the nonce is deterministic.".into(),
            evidence: vec![format!("Core-format signature: {} Base64 characters.", signature_base64.len())],
            next_action: "Share the message and signature; verify them on the Verify page first.".into(),
        },
    }
}

/// A derivation as an inspection report.
pub fn derive_report(view: &DeriveView) -> InspectionReport {
    InspectionReport {
        heading: "Derived child key".into(),
        badge: Badge::new(BadgeKind::Decoded, "Derived"),
        rows: vec![
            Row::text("Child xprv", view.xprv.clone()),
            Row::text("Child fingerprint", view.fingerprint.clone()),
            Row::text("Parent fingerprint", view.parent_fingerprint.clone()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The child key was derived along the exact path supplied.".into(),
            reason: "Derivation is the engine's BIP 32 seam; the child carries the parent's version bytes.".into(),
            evidence: vec![format!("child fingerprint {fingerprint}", fingerprint = view.fingerprint)],
            next_action: "Keep the child xprv secret like the parent; inspect it to see its addresses.".into(),
        },
    }
}

/// The first input a signature can land on: the PSBT's earliest
/// unsigned input per the readiness door, else the raw transaction's
/// earliest unsigned input. `None` when the artifact names nothing
/// signable: fully signed, unsigned in neither form, or unparsable
/// (the PSBT parse's refusal reads as no pick, the same verdict the
/// artifact render gives it). The Sign page's input-index default;
/// the UI calls it and stamps the field.
pub fn first_signable_input(artifact: &str) -> Option<usize> {
    if artifact.starts_with("cHNidP") {
        psbt::psbt_finalizability_typed(artifact)
            .ok()
            .and_then(|report| match psbt::readiness(&report) {
                Readiness::Sign(indices) => indices.first().copied(),
                Readiness::Finalize | Readiness::Blocked(_) => None,
            })
    } else if let SignatureLayer::PerInput(inputs) = tx_validity_typed(artifact).signatures {
        inputs.iter().position(|status| match status {
            SignatureStatus::Unsigned => true,
            SignatureStatus::Signed { evidence: _ } | SignatureStatus::Unknown { reason: _ } => {
                false
            }
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support::tx_to_hex;
    use anvil_psbt::to_base64;
    use bitcoin::absolute::LockTime;
    use bitcoin::psbt;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use std::str::FromStr as _;

    /// An unsigned one-input transaction in the builder's own forms:
    /// the pick lands on input 0 (the only one).
    #[test]
    fn the_first_signable_input_of_an_unsigned_transaction_is_its_first() {
        let tx = Transaction {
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
                sequence: Sequence(0xff_ff_ff_ff),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::builder()
                    .push_opcode(bitcoin::opcodes::all::OP_RETURN)
                    .push_slice([0x61])
                    .into_script(),
            }],
        };
        assert_eq!(first_signable_input(&tx_to_hex(&tx)), Some(0));
    }

    /// The captured signed-mainnet fixture (demo/fixtures/tx-decode/
    /// signed-mainnet.json, the Coinbin capture): its input is fully
    /// signed, so nothing is signable and the pick is none.
    #[test]
    fn a_fully_signed_transaction_names_no_signable_input() {
        let signed = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";
        assert_eq!(first_signable_input(signed), None);
    }

    /// An unparsable artifact names nothing signable: the pick is
    /// none, never a guess at an index.
    #[test]
    fn an_unparsable_artifact_names_no_signable_input() {
        assert_eq!(first_signable_input("not a transaction"), None);
        assert_eq!(first_signable_input(""), None);
    }

    /// A PSBT with one unsigned input (the witness UTXO set, the
    /// shape the finalize door needs) picks input 0; the pick rides
    /// the readiness door's own classification.
    #[test]
    fn a_psbt_with_an_unsigned_input_picks_its_first() {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(
                    bitcoin::Txid::from_str(
                        "2222222222222222222222222222222222222222222222222222222222222222",
                    )
                    .expect("a txid"),
                    0,
                ),
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xff_ff_ff_ff),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::from_hex(
                    "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac",
                )
                .expect("the fixture's scriptPubKey"),
            }],
        };
        let mut unsigned = psbt::Psbt::from_unsigned_tx(tx).expect("an unsigned tx makes a PSBT");
        unsigned.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_hex(
                "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac",
            )
            .expect("the fixture's scriptPubKey"),
        });
        assert_eq!(first_signable_input(&to_base64(&unsigned)), Some(0));
    }

    /// Text that wears the PSBT magic but is not a PSBT names
    /// nothing signable (the parse refusal reads as no pick).
    #[test]
    fn a_psbt_shaped_garbage_names_no_signable_input() {
        assert_eq!(first_signable_input("cHNidPnot-a-psbt"), None);
    }
}
