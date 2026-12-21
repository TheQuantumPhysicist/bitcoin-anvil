//! Signing over `anvil-sign` (the engine's isolation layer for
//! private-key operations): deterministic ECDSA/Schnorr input signing,
//! PSBT partial signatures, message signing, and BIP 32 derivation.
//! Secret material enters as strings, is parsed by the engine's own
//! seams, and never re-enters any report: every returned fact is
//! public material.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use crate::support::{narrow, parse_tx_hex};
use crate::tx::{TxOutSpec, engine_prevouts};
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
    let leaf_script =
        bitcoin::ScriptBuf::from_hex(&spec.leaf_script_hex).map_err(WasmError::rejected)?;
    let control_bytes = crate::support::hex_bytes(&spec.control_block_hex)?;
    let control = ControlBlock::decode(&control_bytes).map_err(WasmError::rejected)?;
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
            conclusion: "The input is signed; the encoded signature goes into its witness or scriptSig.".into(),
            reason: "The nonce is deterministic (RFC 6979/BIP 340), so re-signing reproduces it; nothing random leaked into the signature.".into(),
            evidence: vec![format!("digest {sighash_hex}")],
            next_action: "Verify the signature with the sighash tool, then finalize or broadcast.".into(),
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
            evidence: vec![],
            next_action: "Share the message and signature; verify them with `anvil verify message` first.".into(),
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
