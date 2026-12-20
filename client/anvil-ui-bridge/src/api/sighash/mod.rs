//! Sighash laboratory tools over `anvil-core`: digest explanation and
//! signature verification for one input.
//!
//! - `sighash_explain` recomputes the digest and reports everything
//!   about it: algorithm, decomposed sighash type, per-field coverage,
//!   and the script code where the algorithm hashes one.
//! - `sighash_verify` recomputes the digest and renders the verdict of
//!   one supplied signature under one supplied key. The verdict is
//!   signature-layer only: not a consensus- or policy-validity claim.
//! - Prevouts travel as plain (value, script) pairs; entries may be
//!   absent where the algorithm does not need them.

use crate::api::{BridgeError, narrow, parse_raw, widen};
use anvil_core::{
    FieldCoverage, InvalidReason, NotVerifiableReason, SighashAlgorithm, SighashCoverage,
    SighashExplanation, SighashMode, SignatureValidity, explain, verify,
};
use bitcoin::hex::FromHex;
use bitcoin::{Amount, ScriptBuf, TxOut};
use strum::Display as StrumDisplay;

/// A prevout as the UI supplies it: value and scriptPubKey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevoutFrb {
    /// The output's value in satoshis.
    pub value_sat: u64,
    /// The output's scriptPubKey, hex.
    pub script_pubkey_hex: String,
}

impl TryFrom<&PrevoutFrb> for TxOut {
    type Error = BridgeError;

    fn try_from(prevout: &PrevoutFrb) -> Result<Self, Self::Error> {
        Ok(Self {
            value: Amount::from_sat(prevout.value_sat),
            script_pubkey: ScriptBuf::from_hex(&prevout.script_pubkey_hex)
                .map_err(BridgeError::rejected)?,
        })
    }
}

/// Narrows the supplied prevout list to the engine's shape.
fn engine_prevouts(prevouts: &[Option<PrevoutFrb>]) -> Result<Vec<Option<TxOut>>, BridgeError> {
    prevouts
        .iter()
        .map(|prevout| prevout.as_ref().map(TxOut::try_from).transpose())
        .collect()
}

/// Mirror of the engine's `SighashAlgorithm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum SighashAlgorithmFrb {
    /// Pre-segwit legacy algorithm (Core `SignatureHash`).
    Legacy,
    /// BIP 143 segwit v0.
    SegwitV0,
    /// BIP 341 taproot.
    Taproot,
}

impl From<SighashAlgorithm> for SighashAlgorithmFrb {
    fn from(algorithm: SighashAlgorithm) -> Self {
        match algorithm {
            SighashAlgorithm::Legacy => Self::Legacy,
            SighashAlgorithm::SegwitV0 => Self::SegwitV0,
            SighashAlgorithm::Taproot => Self::Taproot,
        }
    }
}

/// Mirror of the engine's decomposed `SighashMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum SighashModeFrb {
    /// `SIGHASH_DEFAULT` (0): taproot only, covers outputs like ALL.
    Default,
    /// `SIGHASH_ALL` (1).
    All,
    /// `SIGHASH_NONE` (2).
    None,
    /// `SIGHASH_SINGLE` (3).
    Single,
    /// `SIGHASH_ALL` + `SIGHASH_ANYONECANPAY` (0x81).
    AllAnyoneCanPay,
    /// `SIGHASH_NONE` + `SIGHASH_ANYONECANPAY` (0x82).
    NoneAnyoneCanPay,
    /// `SIGHASH_SINGLE` + `SIGHASH_ANYONECANPAY` (0x83).
    SingleAnyoneCanPay,
}

impl From<SighashMode> for SighashModeFrb {
    fn from(mode: SighashMode) -> Self {
        match mode {
            SighashMode::Default => Self::Default,
            SighashMode::All => Self::All,
            SighashMode::None => Self::None,
            SighashMode::Single => Self::Single,
            SighashMode::AllAnyoneCanPay => Self::AllAnyoneCanPay,
            SighashMode::NoneAnyoneCanPay => Self::NoneAnyoneCanPay,
            SighashMode::SingleAnyoneCanPay => Self::SingleAnyoneCanPay,
        }
    }
}

/// Mirror of the engine's `FieldCoverage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum FieldCoverageFrb {
    /// Committed for every position.
    All,
    /// Committed only for positions `start..end`.
    Range {
        /// First committed position.
        start: u64,
        /// One past the last committed position.
        end: u64,
    },
    /// Not committed: the field can change without invalidating the
    /// signature.
    None,
}

impl From<&FieldCoverage> for FieldCoverageFrb {
    fn from(coverage: &FieldCoverage) -> Self {
        match coverage {
            FieldCoverage::All => Self::All,
            FieldCoverage::Range { start, end } => Self::Range {
                start: widen(*start),
                end: widen(*end),
            },
            FieldCoverage::None => Self::None,
        }
    }
}

/// Mirror of the engine's `SighashCoverage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SighashCoverageFrb {
    /// Which inputs' outpoints the digest commits to.
    pub inputs: FieldCoverageFrb,
    /// Which outputs (value + scriptPubKey) the digest commits to.
    pub outputs: FieldCoverageFrb,
    /// Which inputs' sequence fields the digest commits to.
    pub sequences: FieldCoverageFrb,
    /// The transaction version, when the digest commits to it.
    pub version: FieldCoverageFrb,
    /// The locktime, when the digest commits to it.
    pub locktime: FieldCoverageFrb,
}

impl From<&SighashCoverage> for SighashCoverageFrb {
    fn from(coverage: &SighashCoverage) -> Self {
        Self {
            inputs: FieldCoverageFrb::from(&coverage.inputs),
            outputs: FieldCoverageFrb::from(&coverage.outputs),
            sequences: FieldCoverageFrb::from(&coverage.sequences),
            version: FieldCoverageFrb::from(&coverage.version),
            locktime: FieldCoverageFrb::from(&coverage.locktime),
        }
    }
}

/// Mirror of the engine's `SighashExplanation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SighashExplanationFrb {
    /// The signature hash, hex.
    pub digest_hex: String,
    /// Which sighash algorithm produced the digest.
    pub algorithm: SighashAlgorithmFrb,
    /// The decomposed sighash type.
    pub sighash_type: SighashModeFrb,
    /// Which parts of the transaction the signature commits to.
    pub coverage: SighashCoverageFrb,
    /// The script code hashed into the digest, hex, where the
    /// algorithm has one.
    pub script_code_hex: Option<String>,
    /// The prevout amount committed to the digest, satoshis, where the
    /// algorithm does.
    pub prevout_amount_sat: Option<u64>,
    /// The prevout scriptPubKey committed to the digest, hex, where
    /// the algorithm does.
    pub prevout_script_hex: Option<String>,
}

impl From<&SighashExplanation> for SighashExplanationFrb {
    fn from(explanation: &SighashExplanation) -> Self {
        Self {
            digest_hex: explanation.digest_hex.clone(),
            algorithm: explanation.algorithm.into(),
            sighash_type: explanation.sighash_type.into(),
            coverage: SighashCoverageFrb::from(&explanation.coverage),
            script_code_hex: explanation.script_code_hex.clone(),
            prevout_amount_sat: explanation.prevout_amount.map(Amount::to_sat),
            prevout_script_hex: explanation.prevout_script_hex.clone(),
        }
    }
}

/// Mirror of the engine's `InvalidReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum InvalidReasonFrb {
    /// The ECDSA signature fails under the recomputed digest and key.
    EcdsaMismatch,
    /// The Schnorr signature fails under the recomputed digest and key.
    SchnorrMismatch,
    /// The signature encodes a different sighash type than requested.
    SighashTypeMismatch {
        /// The sighash type the signature itself carries.
        signature_type: u32,
        /// The sighash type the digest was computed for.
        requested: u32,
    },
}

impl From<&InvalidReason> for InvalidReasonFrb {
    fn from(reason: &InvalidReason) -> Self {
        match reason {
            InvalidReason::EcdsaMismatch => Self::EcdsaMismatch,
            InvalidReason::SchnorrMismatch => Self::SchnorrMismatch,
            InvalidReason::SighashTypeMismatch {
                signature_type,
                requested,
            } => Self::SighashTypeMismatch {
                signature_type: *signature_type,
                requested: *requested,
            },
        }
    }
}

/// Mirror of the engine's `NotVerifiableReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum NotVerifiableReasonFrb {
    /// The signature is not hex, not strict-DER with a consensus
    /// sighash suffix, or not a valid 64/65-byte BIP 340 encoding.
    SignatureEncoding,
    /// The public key is not a valid 33/65-byte ECDSA key or 32-byte
    /// x-only key for the algorithm.
    PubkeyEncoding,
}

impl From<&NotVerifiableReason> for NotVerifiableReasonFrb {
    fn from(reason: &NotVerifiableReason) -> Self {
        match reason {
            NotVerifiableReason::SignatureEncoding => Self::SignatureEncoding,
            NotVerifiableReason::PubkeyEncoding => Self::PubkeyEncoding,
        }
    }
}

/// Mirror of the engine's `SignatureValidity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureValidityFrb {
    /// The signature verifies against the recomputed digest under the
    /// key.
    Valid,
    /// The digest was recomputed, but the signature does not verify.
    Invalid {
        /// Why the signature does not verify.
        reason: InvalidReasonFrb,
    },
    /// The signature or key material cannot be interpreted.
    NotVerifiable {
        /// Why the material cannot be verified.
        why: NotVerifiableReasonFrb,
    },
}

impl From<&SignatureValidity> for SignatureValidityFrb {
    fn from(validity: &SignatureValidity) -> Self {
        match validity {
            SignatureValidity::Valid => Self::Valid,
            SignatureValidity::Invalid { reason } => Self::Invalid {
                reason: reason.into(),
            },
            SignatureValidity::NotVerifiable { why } => Self::NotVerifiable { why: why.into() },
        }
    }
}

/// Explains the signature hash of one input: recomputed digest,
/// algorithm, decomposed type, and per-field coverage.
pub fn sighash_explain(
    tx_hex: String,
    index: u64,
    sighash_type: u32,
    prevouts: Vec<Option<PrevoutFrb>>,
) -> Result<SighashExplanationFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let engine_prevouts = engine_prevouts(&prevouts)?;
    let explanation = explain(&tx, narrow(index)?, sighash_type, &engine_prevouts)
        .map_err(BridgeError::rejected)?;
    Ok(SighashExplanationFrb::from(&explanation))
}

/// Verifies one supplied signature against the recomputed signature
/// hash of one input.
pub fn sighash_verify(
    tx_hex: String,
    index: u64,
    sighash_type: u32,
    signature_hex: String,
    pubkey_hex: String,
    prevouts: Vec<Option<PrevoutFrb>>,
) -> Result<SignatureValidityFrb, BridgeError> {
    let (tx, _raw) = parse_raw(&tx_hex)?;
    let engine_prevouts = engine_prevouts(&prevouts)?;
    // The signature hex travels verbatim: the engine's own policy maps
    // an uninterpretable signature onto the not-verifiable verdict.
    // The pubkey crosses as bytes; its hex is paste-format, so a bad
    // one is a boundary error, not a verdict.
    let pubkey_bytes = Vec::from_hex(&pubkey_hex).map_err(BridgeError::rejected)?;
    let verdict = verify(
        &tx,
        narrow(index)?,
        sighash_type,
        &signature_hex,
        &pubkey_bytes,
        &engine_prevouts,
    )
    .map_err(BridgeError::rejected)?;
    Ok(SignatureValidityFrb::from(&verdict))
}

#[cfg(test)]
mod tests;
