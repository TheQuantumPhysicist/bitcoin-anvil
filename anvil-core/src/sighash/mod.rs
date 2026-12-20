//! Signature-hash analysis: engine-computed digests, coverage reports,
//! signature verification, and before/after coverage diffs.
//!
//! - Digests are computed by the engine (`bitcoin::sighash::SighashCache`):
//!   legacy, BIP 143 segwit v0, and BIP 341 taproot. This crate does not
//!   reimplement sighash algorithms.
//! - No script execution is simulated: the script code reported is the one
//!   the digest used, taken from supplied prevout data or reconstructed from
//!   scriptSig pushes where that reconstruction is unambiguous. This is NOT a
//!   claim of consensus-equivalent script execution (spec section 11).
//! - A `SignatureValidity` verdict is a signature-layer fact (spec section 7):
//!   it says whether the signature verifies against the recomputed digest
//!   under the given key. It is never a consensus- or policy-validity claim;
//!   BIP 146 low-S standardness is not applied (a high-S signature that
//!   verifies is `Valid`).
//! - Missing metadata is a typed error or `NotVerifiable`, never guessed:
//!   taproot without prevout data is `TaprootNeedsPrevouts`, and
//!   SIGHASH_SINGLE with `index >= outputs` is a typed error, never the
//!   one-hash behavior the legacy algorithm's consensus code carries (spec
//!   section 20).
//!
//! Script-code resolution, in order of authority:
//! - A supplied prevout scriptPubKey is authoritative for non-witness
//!   programs (P2PK, P2PKH, P2SH-multisig) and for witness programs
//!   (P2WPKH/P2WSH programs drive the BIP 143 script code).
//! - A P2SH prevout takes its script code from the last scriptSig push (the
//!   redeem script), without the `FindAndDelete` subtleties full consensus
//!   script evaluation would apply.
//! - Without prevout data, a push-only scriptSig whose last push parses as a
//!   secp256k1 public key is read as P2PKH (signature + pubkey pushes, the
//!   only standard input shape with that scriptSig); a P2PK-style signature
//!   or any other scriptSig is underdetermined and refused.

use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::{PubkeyHash, XOnlyPublicKey};
use bitcoin::sighash::{
    Annex, EcdsaSighashType, LegacySighash, Prevouts, SegwitV0Sighash, SighashCache, TapSighash,
    TapSighashType,
};
use bitcoin::transaction::InputsIndexError;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, hashes};
use serde::Serialize;
use strum::EnumIter;
use thiserror::Error;

/// Signature-hash failures. Request-shaped mistakes (bad indices, invalid
/// type values, prevout slice mismatch) and unavailable metadata are errors;
/// unparsable signature or key material surfaces in `verify` as
/// `SignatureValidity::NotVerifiable` instead.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SighashError {
    /// The input index is beyond the transaction's input count.
    #[error("input index {index} beyond {inputs} input(s)")]
    InputIndex {
        /// Requested input index.
        index: usize,
        /// Number of inputs in the transaction.
        inputs: usize,
    },
    /// The prevout slice length does not match the input count.
    #[error("supplied {supplied} prevout slot(s) for {inputs} input(s)")]
    PrevoutCountMismatch {
        /// Length of the supplied prevout slice.
        supplied: usize,
        /// Number of transaction inputs.
        inputs: usize,
    },
    /// The sighash type value is not a consensus-valid combination
    /// (spec section 20, "invalid sighash combinations").
    #[error("{value:#x} is not a consensus-valid sighash type")]
    InvalidSighashType {
        /// The rejected raw sighash type value.
        value: u32,
    },
    /// SIGHASH_DEFAULT (0) exists only for taproot inputs.
    #[error("SIGHASH_DEFAULT (0) applies only to taproot inputs")]
    DefaultSighashTypeRequiresTaproot,
    /// SIGHASH_SINGLE for an input with no output at the same index. The
    /// legacy algorithm's consensus behavior in this case hashes a constant
    /// one; this analysis layer refuses it rather than produce a meaningless
    /// digest (spec section 20).
    #[error("SIGHASH_SINGLE input {index} has no output at the same index ({outputs} output(s))")]
    SingleIndexBeyondOutputs {
        /// Requested input index.
        index: usize,
        /// Number of outputs in the transaction.
        outputs: usize,
    },
    /// The input's script code cannot be determined from the data supplied:
    /// the prevout script was not given and the scriptSig does not identify
    /// it unambiguously (a bare P2PK signature push or a multi-push scriptSig,
    /// for example).
    #[error("input {input}: scriptCode underdetermined; supply the prevout scriptPubKey")]
    PrevoutUnavailable {
        /// The input whose script code could not be determined.
        input: usize,
    },
    /// The scriptSig contains non-push opcodes, so its pushes cannot be
    /// located by shape alone.
    #[error("input {input}: scriptSig is not push-only; scriptCode cannot be located")]
    ScriptSigNotPushOnly {
        /// The input with the non-push-only scriptSig.
        input: usize,
    },
    /// A segwit v0 input needs its prevout amount for the BIP 143 digest and
    /// none was supplied.
    #[error(
        "segwit v0 input {input} needs its prevout amount (and script) for BIP 143; none was supplied"
    )]
    SegwitV0NeedsPrevouts {
        /// The segwit v0 input missing its prevout.
        input: usize,
    },
    /// A P2WSH input's script code is the witness script, which lives in the
    /// input's witness stack; it was empty.
    #[error("input {input}: P2WSH scriptCode is the witness script and the witness stack is empty")]
    WitnessScriptUnavailable {
        /// The P2WSH input with an empty witness.
        input: usize,
    },
    /// Taproot commits to prevout amounts and scriptPubKeys; the prevout
    /// data needed for this sighash type was not supplied.
    #[error(
        "taproot input {input} commits to prevout amounts and scriptPubKeys; {missing} needed prevout(s) were not supplied"
    )]
    TaprootNeedsPrevouts {
        /// The taproot input being analyzed.
        input: usize,
        /// How many prevouts the digest needs that were not supplied.
        missing: usize,
    },
    /// The control block names a tapscript leaf version other than the
    /// default 0xC0, which the engine's script-path digest cannot express
    /// through this analysis; refused rather than guessed.
    #[error("input {input}: tapscript leaf version not usable: {version:?}")]
    TaprootUnsupportedLeafVersion {
        /// The taproot input.
        input: usize,
        /// The leaf version byte from the control block; `None` when the
        /// control block is empty.
        version: Option<u8>,
    },
    /// Engine legacy or P2WSH digest failure (index errors are pre-checked;
    /// this surfaces anything else the engine reports).
    #[error("engine sighash failure: {0}")]
    EngineInputsIndex(#[from] InputsIndexError),
    /// Engine P2WPKH digest failure.
    #[error("engine p2wpkh sighash failure: {0}")]
    EngineP2wpkh(#[from] bitcoin::sighash::P2wpkhError),
    /// Engine taproot digest failure.
    #[error("engine taproot sighash failure: {0}")]
    EngineTaproot(#[from] bitcoin::sighash::TaprootError),
}

/// Which sighash algorithm a digest was computed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, EnumIter, strum::Display)]
pub enum SighashAlgorithm {
    /// Pre-segwit legacy algorithm (Core `SignatureHash`).
    Legacy,
    /// BIP 143 segwit v0.
    SegwitV0,
    /// BIP 341 taproot.
    Taproot,
}

/// Consensus-valid sighash types, decomposed. One variant per combination:
/// no flag booleans, so an unknown combination is unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, EnumIter, strum::Display)]
pub enum SighashMode {
    /// SIGHASH_DEFAULT (0): taproot only, covers outputs like ALL.
    Default,
    /// SIGHASH_ALL (1).
    All,
    /// SIGHASH_NONE (2).
    None,
    /// SIGHASH_SINGLE (3).
    Single,
    /// SIGHASH_ALL | SIGHASH_ANYONECANPAY (0x81).
    AllAnyoneCanPay,
    /// SIGHASH_NONE | SIGHASH_ANYONECANPAY (0x82).
    NoneAnyoneCanPay,
    /// SIGHASH_SINGLE | SIGHASH_ANYONECANPAY (0x83).
    SingleAnyoneCanPay,
}

impl SighashMode {
    /// The decomposed type for a consensus sighash value; anything else is
    /// `InvalidSighashType`.
    pub fn from_consensus(value: u32) -> Result<Self, SighashError> {
        match value {
            0x00 => Ok(SighashMode::Default),
            0x01 => Ok(SighashMode::All),
            0x02 => Ok(SighashMode::None),
            0x03 => Ok(SighashMode::Single),
            0x81 => Ok(SighashMode::AllAnyoneCanPay),
            0x82 => Ok(SighashMode::NoneAnyoneCanPay),
            0x83 => Ok(SighashMode::SingleAnyoneCanPay),
            _ => Err(SighashError::InvalidSighashType { value }),
        }
    }

    /// The consensus sighash type value.
    pub const fn to_consensus_u32(self) -> u32 {
        match self {
            SighashMode::Default => 0x00,
            SighashMode::All => 0x01,
            SighashMode::None => 0x02,
            SighashMode::Single => 0x03,
            SighashMode::AllAnyoneCanPay => 0x81,
            SighashMode::NoneAnyoneCanPay => 0x82,
            SighashMode::SingleAnyoneCanPay => 0x83,
        }
    }

    /// The ECDSA sighash type, when this mode has one (SIGHASH_DEFAULT has
    /// none; `compute` rejects that combination before conversion).
    fn ecdsa_type(self) -> Result<EcdsaSighashType, SighashError> {
        match self {
            SighashMode::All => Ok(EcdsaSighashType::All),
            SighashMode::None => Ok(EcdsaSighashType::None),
            SighashMode::Single => Ok(EcdsaSighashType::Single),
            SighashMode::AllAnyoneCanPay => Ok(EcdsaSighashType::AllPlusAnyoneCanPay),
            SighashMode::NoneAnyoneCanPay => Ok(EcdsaSighashType::NonePlusAnyoneCanPay),
            SighashMode::SingleAnyoneCanPay => Ok(EcdsaSighashType::SinglePlusAnyoneCanPay),
            // Exhaustiveness arm only: compute() rejects Default on
            // legacy/segwit v0 before converting.
            SighashMode::Default => Err(SighashError::DefaultSighashTypeRequiresTaproot),
        }
    }

    /// The taproot sighash type; SIGHASH_DEFAULT is taproot-only but valid here.
    fn tap_type(self) -> TapSighashType {
        match self {
            SighashMode::Default => TapSighashType::Default,
            SighashMode::All => TapSighashType::All,
            SighashMode::None => TapSighashType::None,
            SighashMode::Single => TapSighashType::Single,
            SighashMode::AllAnyoneCanPay => TapSighashType::AllPlusAnyoneCanPay,
            SighashMode::NoneAnyoneCanPay => TapSighashType::NonePlusAnyoneCanPay,
            SighashMode::SingleAnyoneCanPay => TapSighashType::SinglePlusAnyoneCanPay,
        }
    }
}

/// Commitment of the digest to a field, as an explicit index range.
///
/// Ranges are half-open `[start, end)` over input or output positions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FieldCoverage {
    /// Committed for every position.
    All,
    /// Committed only for positions `start..end`.
    Range {
        /// First committed position.
        start: usize,
        /// One past the last committed position.
        end: usize,
    },
    /// Not committed: the field can change without invalidating the signature.
    None,
}

/// Which parts of a transaction a signature commits to, per field group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SighashCoverage {
    /// Which inputs' outpoints the digest commits to. Segwit v0 and taproot
    /// additionally commit to the covered inputs' amounts and scriptPubKeys;
    /// legacy hashes the signing input's script code in their place. No
    /// algorithm commits to any scriptSig: legacy zeroes other inputs'
    /// scriptSigs, and the signing input's is replaced by the script code.
    pub inputs: FieldCoverage,
    /// Which outputs (value + scriptPubKey) the digest commits to.
    pub outputs: FieldCoverage,
    /// Which inputs' sequence fields the digest commits to.
    pub sequences: FieldCoverage,
    /// The transaction version, when the digest commits to it.
    pub version: FieldCoverage,
    /// The locktime, when the digest commits to it.
    pub locktime: FieldCoverage,
}

/// The digest kind matching the algorithm that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SighashDigest {
    Legacy(LegacySighash),
    SegwitV0(SegwitV0Sighash),
    Taproot(TapSighash),
}

impl SighashDigest {
    fn to_hex(&self) -> String {
        self.to_byte_array()[..].as_hex().to_string()
    }

    fn to_byte_array(&self) -> [u8; 32] {
        match self {
            SighashDigest::Legacy(h) => h.to_byte_array(),
            SighashDigest::SegwitV0(h) => h.to_byte_array(),
            SighashDigest::Taproot(h) => h.to_byte_array(),
        }
    }
}

/// Everything `explain` reports about one computed digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SighashExplanation {
    /// The signature hash, computed by the engine's `SighashCache`, hex.
    pub digest_hex: String,
    /// Which sighash algorithm produced the digest.
    pub algorithm: SighashAlgorithm,
    /// The decomposed sighash type.
    pub sighash_type: SighashMode,
    /// Which parts of the transaction the signature commits to.
    pub coverage: SighashCoverage,
    /// The script code hashed into the digest, hex, where the algorithm has
    /// one. `None` for taproot key-path spends (no script is hashed; BIP 341
    /// commits to the prevout scriptPubKey instead, reported below).
    pub script_code_hex: Option<String>,
    /// The prevout amount committed to the digest, where the algorithm does
    /// (segwit v0 and taproot; legacy never commits amounts).
    #[serde(serialize_with = "crate::serde_sats::option_amount_as_sat")]
    pub prevout_amount: Option<Amount>,
    /// The prevout scriptPubKey committed to the digest, where the algorithm
    /// does (segwit v0 through the script code, taproot directly), hex.
    pub prevout_script_hex: Option<String>,
}

/// Verdict of a signature against a recomputed digest. A cryptographic
/// verdict only: not a consensus- or policy-validity claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SignatureValidity {
    /// The signature verifies against the recomputed digest under the key.
    Valid,
    /// The digest was recomputed, but the signature does not verify.
    Invalid {
        /// Why the signature does not verify.
        reason: InvalidReason,
    },
    /// The signature or key material cannot be interpreted, so no verdict
    /// about the digest is possible; nothing is guessed.
    NotVerifiable {
        /// Why the material cannot be verified.
        why: NotVerifiableReason,
    },
}

/// Why a signature does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::Display)]
pub enum InvalidReason {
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

/// Why signature or key material cannot be verified at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, strum::Display)]
pub enum NotVerifiableReason {
    /// The signature is not hex, not strict-DER with a consensus sighash
    /// suffix, or not a valid 64/65-byte BIP 340 encoding.
    SignatureEncoding,
    /// The public key is not a valid 33/65-byte ECDSA key or 32-byte
    /// x-only key for the algorithm.
    PubkeyEncoding,
}

/// How one signature's commitments changed between two transaction versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedCoverage {
    /// The decomposed sighash type both sides were analyzed with.
    pub sighash_type: SighashMode,
    /// Version commitment change.
    pub version: CommitmentChange,
    /// Locktime commitment change.
    pub locktime: CommitmentChange,
    /// Sequence commitment change over the covered inputs.
    pub sequences: CommitmentChange,
    /// Input commitment change (outpoints, and scriptSigs where committed).
    pub inputs: CommitmentChange,
    /// Output commitment change over the covered outputs.
    pub outputs: CommitmentChange,
    /// Script-code change between the two digests.
    pub script_code: CommitmentChange,
    /// The digest of the before-transaction, hex.
    pub digest_before_hex: String,
    /// The digest of the after-transaction, hex, when computable against the
    /// supplied prevouts: if a covered outpoint changed, the caller's
    /// prevout slice describes the before-transaction only and no honest
    /// after-digest exists without new prevout data.
    pub digest_after_hex: Option<String>,
}

/// Whether one committed field group changed between two tx versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CommitmentChange {
    /// The signature does not commit to this group; changes are free.
    NotCommitted,
    /// Committed and identical between the two transactions.
    CommittedUnchanged,
    /// Committed and different: a signature of this type over this input no
    /// longer verifies.
    CommittedChanged,
}

/// Which digest path the input takes.
enum SighashPath<'a> {
    /// Legacy: the script code is known.
    Legacy { script_code: ScriptBuf },
    /// Segwit v0 pay-to-witness-pubkey-hash: the 22-byte `0014..` program
    /// (native prevout script or P2SH redeem script) drives the engine's
    /// script-code derivation.
    P2wpkh { program: ScriptBuf },
    /// Segwit v0 pay-to-witness-script-hash: the script code is the witness
    /// script from the input's witness stack.
    P2wsh { witness_script: ScriptBuf },
    /// Taproot, key path or script path (with the leaf script).
    Taproot {
        script_path: Option<ScriptBuf>,
        annex: Option<Annex<'a>>,
    },
}

impl SighashPath<'_> {
    fn algorithm(&self) -> SighashAlgorithm {
        match self {
            SighashPath::Legacy { script_code: _ } => SighashAlgorithm::Legacy,
            SighashPath::P2wpkh { program: _ } | SighashPath::P2wsh { witness_script: _ } => {
                SighashAlgorithm::SegwitV0
            }
            SighashPath::Taproot {
                script_path: _,
                annex: _,
            } => SighashAlgorithm::Taproot,
        }
    }
}

/// Explains the signature hash of one input: engine-computed digest, the
/// decomposed sighash type, and which parts of the transaction the signature
/// commits to.
///
/// `prevouts[index]` is the output spent by input `index`, when known:
/// - Legacy inputs need no prevouts when the scriptSig identifies the script
///   code (P2PKH pubkey push); supplying the prevout script is authoritative
///   for every legacy shape.
/// - Segwit v0 inputs need their prevout (amount, and script to locate the
///   program) or the digest is a typed error.
/// - Taproot inputs need prevout amounts and scriptPubKeys; without them the
///   error is `TaprootNeedsPrevouts`, never a guessed digest.
///
/// The slice length must equal the input count; entries may be `None` where
/// the algorithm does not need them.
pub fn explain(
    tx: &Transaction,
    index: usize,
    sighash_type: u32,
    prevouts: &[Option<TxOut>],
) -> Result<SighashExplanation, SighashError> {
    let outcome = compute(tx, index, sighash_type, prevouts)?;
    Ok(SighashExplanation {
        digest_hex: outcome.digest.to_hex(),
        algorithm: outcome.algorithm,
        sighash_type: outcome.mode,
        coverage: outcome.coverage,
        script_code_hex: outcome.script_code_hex,
        prevout_amount: outcome.prevout_amount,
        prevout_script_hex: outcome.prevout_script_hex,
    })
}

/// Verifies one signature against the recomputed signature hash.
///
/// For legacy and segwit v0 the signature is strict-DER with a consensus
/// sighash-type suffix (the scriptSig encoding); for taproot it is a 64-byte
/// BIP 340 signature (SIGHASH_DEFAULT) or 65 bytes with a non-zero type
/// suffix. The verdict is signature-layer only: a verifying high-S ECDSA
/// signature is `Valid` (BIP 146 low-S is standardness, not validity).
pub fn verify(
    tx: &Transaction,
    index: usize,
    sighash_type: u32,
    signature_hex: &str,
    pubkey: &[u8],
    prevouts: &[Option<TxOut>],
) -> Result<SignatureValidity, SighashError> {
    let outcome = compute(tx, index, sighash_type, prevouts)?;
    let signature_bytes = match Vec::from_hex(signature_hex) {
        Ok(bytes) => bytes,
        // Any hex failure (bad characters, odd length) is an encoding problem
        // with caller-supplied material, not a request error.
        Err(_) => {
            return Ok(SignatureValidity::NotVerifiable {
                why: NotVerifiableReason::SignatureEncoding,
            });
        }
    };
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    match &outcome.digest {
        SighashDigest::Legacy(_) | SighashDigest::SegwitV0(_) => {
            let requested = outcome.mode.ecdsa_type()?;
            let parsed = match bitcoin::ecdsa::Signature::from_slice(&signature_bytes) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            };
            if parsed.sighash_type.to_u32() != requested.to_u32() {
                return Ok(SignatureValidity::Invalid {
                    reason: InvalidReason::SighashTypeMismatch {
                        signature_type: parsed.sighash_type.to_u32(),
                        requested: requested.to_u32(),
                    },
                });
            }
            let key = match bitcoin::secp256k1::PublicKey::from_slice(pubkey) {
                Ok(key) => key,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::PubkeyEncoding,
                    });
                }
            };
            let message = bitcoin::secp256k1::Message::from_digest(outcome.digest.to_byte_array());
            match secp.verify_ecdsa(&message, &parsed.signature, &key) {
                Ok(()) => Ok(SignatureValidity::Valid),
                Err(_) => Ok(SignatureValidity::Invalid {
                    reason: InvalidReason::EcdsaMismatch,
                }),
            }
        }
        SighashDigest::Taproot(_) => {
            let (signature, implied_type) = match signature_bytes.len() {
                64 => {
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&signature_bytes);
                    (sig, SighashMode::Default)
                }
                // A 65-byte BIP 340 signature's last byte is the sighash type;
                // SIGHASH_DEFAULT must use the 64-byte form, so a zero suffix
                // is not an encoding of anything. Any suffix parse failure is
                // caller material, not a request error.
                65 => match SighashMode::from_consensus(u32::from(signature_bytes[64])) {
                    Ok(SighashMode::Default) | Err(_) => {
                        return Ok(SignatureValidity::NotVerifiable {
                            why: NotVerifiableReason::SignatureEncoding,
                        });
                    }
                    Ok(mode) => {
                        let mut sig = [0u8; 64];
                        sig.copy_from_slice(&signature_bytes[..64]);
                        (sig, mode)
                    }
                },
                _ => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            };
            if implied_type != outcome.mode {
                return Ok(SignatureValidity::Invalid {
                    reason: InvalidReason::SighashTypeMismatch {
                        signature_type: implied_type.to_consensus_u32(),
                        requested: outcome.mode.to_consensus_u32(),
                    },
                });
            }
            let key = if pubkey.len() == 32 {
                match XOnlyPublicKey::from_slice(pubkey) {
                    Ok(key) => key,
                    Err(_) => {
                        return Ok(SignatureValidity::NotVerifiable {
                            why: NotVerifiableReason::PubkeyEncoding,
                        });
                    }
                }
            } else {
                return Ok(SignatureValidity::NotVerifiable {
                    why: NotVerifiableReason::PubkeyEncoding,
                });
            };
            let signature = match bitcoin::secp256k1::schnorr::Signature::from_slice(&signature) {
                Ok(signature) => signature,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            };
            let message = bitcoin::secp256k1::Message::from_digest(outcome.digest.to_byte_array());
            match secp.verify_schnorr(&signature, &message, &key) {
                Ok(()) => Ok(SignatureValidity::Valid),
                Err(_) => Ok(SignatureValidity::Invalid {
                    reason: InvalidReason::SchnorrMismatch,
                }),
            }
        }
    }
}

/// Explains which commitments of the signature over `index` changed between
/// two transaction versions, for the same sighash type and prevouts.
///
/// The coverage groups reflect the before-transaction (the signature that
/// exists). Digests are computed for both sides when the prevout slice
/// describes both (no covered outpoint changed); otherwise
/// `digest_after_hex` is `None` rather than computed against wrong prevout
/// data.
pub fn diff_coverage(
    tx_before: &Transaction,
    tx_after: &Transaction,
    index: usize,
    sighash_type: u32,
    prevouts: &[Option<TxOut>],
) -> Result<ChangedCoverage, SighashError> {
    let before = compute(tx_before, index, sighash_type, prevouts)?;
    let after = compute(tx_after, index, sighash_type, prevouts)?;

    // The shared prevout slice stays valid for the after-digest only while
    // every covered outpoint is unchanged.
    let covered_outpoints_stable = !covered_range(&before.coverage.inputs, tx_before.input.len())
        .any(|i| input_changed_outpoint(tx_before, tx_after, i));
    let sequences = committed(
        before.coverage.sequences,
        covered_range(&before.coverage.sequences, tx_before.input.len()).any(|i| {
            field_changed(
                tx_before.input.get(i).map(|tx_in| tx_in.sequence),
                tx_after.input.get(i).map(|tx_in| tx_in.sequence),
            )
        }),
    );
    let inputs = committed(
        before.coverage.inputs,
        covered_range(&before.coverage.inputs, tx_before.input.len()).any(|i| {
            match tx_after.input.get(i) {
                Some(_) => {
                    // No algorithm commits to any scriptSig: legacy zeroes
                    // other inputs' scriptSigs and replaces the signing
                    // input's with the script code; BIP 143 and BIP 341 omit
                    // scriptSigs entirely.
                    input_changed_outpoint(tx_before, tx_after, i)
                }
                // A removed input at a covered position changed the commitment.
                None => true,
            }
        }),
    );
    let outputs = committed(
        before.coverage.outputs,
        covered_range(&before.coverage.outputs, tx_before.output.len()).any(|i| {
            match tx_after.output.get(i) {
                Some(after_output) => {
                    tx_before.output[i].value != after_output.value
                        || tx_before.output[i].script_pubkey != after_output.script_pubkey
                }
                None => true,
            }
        }),
    );
    let version = committed(
        before.coverage.version,
        tx_before.version != tx_after.version,
    );
    let locktime = committed(
        before.coverage.locktime,
        tx_before.lock_time != tx_after.lock_time,
    );
    let script_code = match (&before.script_code_hex, &after.script_code_hex) {
        (None, None) => CommitmentChange::NotCommitted,
        (Some(before_code), Some(after_code)) if before_code == after_code => {
            CommitmentChange::CommittedUnchanged
        }
        _ => CommitmentChange::CommittedChanged,
    };
    Ok(ChangedCoverage {
        sighash_type: before.mode,
        version,
        locktime,
        sequences,
        inputs,
        outputs,
        script_code,
        digest_before_hex: before.digest.to_hex(),
        digest_after_hex: covered_outpoints_stable.then(|| after.digest.to_hex()),
    })
}

/// Whether a covered input's outpoint changed; a removed input counts as
/// changed.
fn input_changed_outpoint(before: &Transaction, after: &Transaction, index: usize) -> bool {
    match after.input.get(index) {
        Some(after_input) => before.input[index].previous_output != after_input.previous_output,
        None => true,
    }
}

/// Folds an Option-wrapped per-position comparison into a bool; a missing
/// position on either side counts as changed.
fn field_changed<T: PartialEq>(before: Option<T>, after: Option<T>) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => before != after,
        (Some(_), None) | (None, Some(_)) => true,
        (None, None) => false,
    }
}

/// Turns a coverage and a within-coverage change flag into a tri-state.
fn committed(coverage: FieldCoverage, changed: bool) -> CommitmentChange {
    match coverage {
        FieldCoverage::None => CommitmentChange::NotCommitted,
        FieldCoverage::All => commit_bool(changed),
        FieldCoverage::Range { start: _, end: _ } => commit_bool(changed),
    }
}

fn commit_bool(changed: bool) -> CommitmentChange {
    if changed {
        CommitmentChange::CommittedChanged
    } else {
        CommitmentChange::CommittedUnchanged
    }
}

/// The half-open index range a coverage commits to, bounded by `total`.
fn covered_range(coverage: &FieldCoverage, total: usize) -> core::ops::Range<usize> {
    match coverage {
        FieldCoverage::None => 0..0,
        FieldCoverage::All => 0..total,
        FieldCoverage::Range { start, end } => (*start).min(total)..(*end).min(total),
    }
}

/// The computed digest plus everything `explain` and `verify` need around it.
struct DigestOutcome {
    algorithm: SighashAlgorithm,
    mode: SighashMode,
    digest: SighashDigest,
    coverage: SighashCoverage,
    script_code_hex: Option<String>,
    prevout_amount: Option<Amount>,
    prevout_script_hex: Option<String>,
}

/// Classifies the input, checks the request, and computes the digest through
/// the engine's `SighashCache`.
fn compute(
    tx: &Transaction,
    index: usize,
    sighash_type: u32,
    prevouts: &[Option<TxOut>],
) -> Result<DigestOutcome, SighashError> {
    if index >= tx.input.len() {
        return Err(SighashError::InputIndex {
            index,
            inputs: tx.input.len(),
        });
    }
    if prevouts.len() != tx.input.len() {
        return Err(SighashError::PrevoutCountMismatch {
            supplied: prevouts.len(),
            inputs: tx.input.len(),
        });
    }
    let mode = SighashMode::from_consensus(sighash_type)?;
    match mode {
        SighashMode::Single | SighashMode::SingleAnyoneCanPay => {
            if index >= tx.output.len() {
                return Err(SighashError::SingleIndexBeyondOutputs {
                    index,
                    outputs: tx.output.len(),
                });
            }
        }
        SighashMode::All
        | SighashMode::None
        | SighashMode::AllAnyoneCanPay
        | SighashMode::NoneAnyoneCanPay
        | SighashMode::Default => {}
    }
    let path = classify(tx, index, prevouts[index].as_ref())?;
    let algorithm = path.algorithm();
    let default_allowed = match algorithm {
        SighashAlgorithm::Taproot => true,
        SighashAlgorithm::Legacy | SighashAlgorithm::SegwitV0 => false,
    };
    if mode == SighashMode::Default && !default_allowed {
        return Err(SighashError::DefaultSighashTypeRequiresTaproot);
    }
    let coverage = coverage(algorithm, mode, index);
    // The script code is read off the classification before the path is
    // consumed by the digest computation.
    let script_code_hex = path_script_code(&path);
    let mut cache = SighashCache::new(tx);
    let digest = match path {
        SighashPath::Legacy { script_code } => {
            // The engine replicates consensus's one-hash behavior for a
            // SIGHASH_SINGLE input beyond the outputs; that shape is
            // rejected above, so the replication path cannot fire here.
            SighashDigest::Legacy(cache.legacy_signature_hash(
                index,
                &script_code,
                mode.to_consensus_u32(),
            )?)
        }
        SighashPath::P2wpkh { program } => {
            let amount = prevout_value(prevouts, index)?;
            let sighash_type = mode.ecdsa_type()?;
            SighashDigest::SegwitV0(cache.p2wpkh_signature_hash(
                index,
                &program,
                amount,
                sighash_type,
            )?)
        }
        SighashPath::P2wsh { witness_script } => {
            let amount = prevout_value(prevouts, index)?;
            let sighash_type = mode.ecdsa_type()?;
            SighashDigest::SegwitV0(cache.p2wsh_signature_hash(
                index,
                witness_script.as_script(),
                amount,
                sighash_type,
            )?)
        }
        SighashPath::Taproot { script_path, annex } => {
            let sighash_type = mode.tap_type();
            // Script path: the leaf hash comes from the witness script under
            // the default tapscript leaf version (enforced during
            // classification); the code-separator position is the engine's
            // default meaning no separator was executed.
            const NO_CODESEPARATOR_POS: u32 = 0xFFFFFFFF;
            let leaf_hash_code_separator = script_path.as_ref().map(|script| {
                (
                    bitcoin::taproot::TapLeafHash::from_script(
                        script.as_script(),
                        bitcoin::taproot::LeafVersion::TapScript,
                    ),
                    NO_CODESEPARATOR_POS,
                )
            });
            let prevout_refs = taproot_prevout_refs(mode, prevouts, index)?;
            // Bound the Prevouts view to this frame: the refs vector lives
            // in compute, the TxOut references it holds outlive it (they
            // borrow the caller's prevout slice).
            let engine_prevouts = match prevout_refs.as_deref() {
                None => Prevouts::One(
                    index,
                    prevouts[index]
                        .as_ref()
                        .expect("checked: a missing ACP prevout returned an error above"),
                ),
                Some(refs) => Prevouts::All(refs),
            };
            SighashDigest::Taproot(cache.taproot_signature_hash(
                index,
                &engine_prevouts,
                annex,
                leaf_hash_code_separator,
                sighash_type,
            )?)
        }
    };
    let prevout = prevouts[index].as_ref();
    let (prevout_amount, prevout_script_hex) = if algorithm == SighashAlgorithm::Legacy {
        // Legacy sighash commits neither amounts nor prevout scripts.
        (None, None)
    } else {
        (
            prevout.map(|out| out.value),
            prevout.map(|out| out.script_pubkey.as_bytes().as_hex().to_string()),
        )
    };
    Ok(DigestOutcome {
        algorithm,
        mode,
        digest,
        coverage,
        script_code_hex,
        prevout_amount,
        prevout_script_hex,
    })
}

/// The script code the digest hashes, from the classification. `None` only
/// for a taproot key-path spend, which hashes no script.
fn path_script_code(path: &SighashPath<'_>) -> Option<String> {
    match path {
        SighashPath::Legacy { script_code } => Some(script_code.as_bytes().as_hex().to_string()),
        SighashPath::P2wpkh { program } => program
            .p2wpkh_script_code()
            .map(|code| code.as_bytes().as_hex().to_string()),
        SighashPath::P2wsh { witness_script } => {
            Some(witness_script.as_bytes().as_hex().to_string())
        }
        SighashPath::Taproot {
            script_path,
            annex: _,
        } => script_path
            .as_ref()
            .map(|script| script.as_bytes().as_hex().to_string()),
    }
}

/// The prevout value for a BIP 143 digest; the classification guarantees the
/// path was only reached with prevout data, and a missing entry is exactly
/// the typed needs-prevouts error.
fn prevout_value(prevouts: &[Option<TxOut>], index: usize) -> Result<Amount, SighashError> {
    match &prevouts[index] {
        Some(out) => Ok(out.value),
        None => Err(SighashError::SegwitV0NeedsPrevouts { input: index }),
    }
}

/// The taproot prevouts the digest needs: `None` under ANYONECANPAY (only
/// the signing input's prevout is hashed; it must be supplied), or the full
/// prevout list otherwise.
fn taproot_prevout_refs(
    mode: SighashMode,
    prevouts: &[Option<TxOut>],
    index: usize,
) -> Result<Option<Vec<&TxOut>>, SighashError> {
    let anyone_can_pay = match mode {
        SighashMode::AllAnyoneCanPay
        | SighashMode::NoneAnyoneCanPay
        | SighashMode::SingleAnyoneCanPay => true,
        SighashMode::All | SighashMode::None | SighashMode::Single | SighashMode::Default => false,
    };
    if anyone_can_pay {
        if prevouts[index].is_none() {
            return Err(SighashError::TaprootNeedsPrevouts {
                input: index,
                missing: 1,
            });
        }
        return Ok(None);
    }
    let missing = prevouts.iter().filter(|slot| slot.is_none()).count();
    if missing > 0 {
        return Err(SighashError::TaprootNeedsPrevouts {
            input: index,
            missing,
        });
    }
    Ok(Some(
        prevouts
            .iter()
            .map(|slot| {
                slot.as_ref()
                    .expect("checked above: no None prevouts remain")
            })
            .collect(),
    ))
}

/// Decides which digest path the input takes, from the prevout script when
/// supplied and from scriptSig shape otherwise. Never guesses: every
/// underdetermined shape is a typed error.
fn classify<'a>(
    tx: &'a Transaction,
    index: usize,
    prevout: Option<&'a TxOut>,
) -> Result<SighashPath<'a>, SighashError> {
    match prevout {
        Some(out) => classify_with_prevout(tx, index, out),
        None => classify_without_prevout(tx, index),
    }
}

fn classify_with_prevout<'a>(
    tx: &'a Transaction,
    index: usize,
    out: &'a TxOut,
) -> Result<SighashPath<'a>, SighashError> {
    let spk = &out.script_pubkey;
    let bytes = spk.as_bytes();
    if spk.is_p2tr() {
        Ok(SighashPath::Taproot {
            script_path: taproot_script_path(tx, index)?,
            annex: witness_annex(tx, index),
        })
    } else if is_p2wpkh_program(bytes) {
        Ok(SighashPath::P2wpkh {
            program: spk.clone(),
        })
    } else if is_p2wsh_program(bytes) {
        Ok(SighashPath::P2wsh {
            witness_script: witness_script(tx, index)?,
        })
    } else if spk.is_p2sh() {
        let pushes = script_sig_pushes(tx, index)?;
        match pushes.last().map(|payload| &payload[..]) {
            Some(payload) if is_p2wpkh_program(payload) => Ok(SighashPath::P2wpkh {
                program: ScriptBuf::from_bytes(payload.to_vec()),
            }),
            Some(payload) if is_p2wsh_program(payload) => Ok(SighashPath::P2wsh {
                witness_script: witness_script(tx, index)?,
            }),
            // P2SH spends sign the redeem script (the last scriptSig push).
            // FindAndDelete nuances of full evaluation are not replicated.
            Some(payload) => Ok(SighashPath::Legacy {
                script_code: ScriptBuf::from_bytes(payload.to_vec()),
            }),
            // A P2SH prevout with an empty scriptSig: the redeem script is
            // unknown and unknowable here.
            None => Err(SighashError::PrevoutUnavailable { input: index }),
        }
    } else {
        Ok(SighashPath::Legacy {
            script_code: spk.clone(),
        })
    }
}

fn classify_without_prevout<'a>(
    tx: &'a Transaction,
    index: usize,
) -> Result<SighashPath<'a>, SighashError> {
    let pushes = script_sig_pushes(tx, index)?;
    // A P2PKH scriptSig ends in the pubkey being signed for; the script code
    // is that pubkey's P2PKH script. Any other last push is ambiguous between
    // a P2PK signature and a P2SH redeem script without the prevout script.
    match pushes.last().map(|payload| &payload[..]) {
        Some(payload) if bitcoin::secp256k1::PublicKey::from_slice(payload).is_ok() => {
            Ok(SighashPath::Legacy {
                script_code: p2pkh_script_code(payload),
            })
        }
        // A wrapped-segwit scriptSig identifies the program, but BIP 143
        // also needs the prevout amount, which only prevout data provides.
        Some(payload) if is_p2wpkh_program(payload) || is_p2wsh_program(payload) => {
            Err(SighashError::SegwitV0NeedsPrevouts { input: index })
        }
        _ => Err(SighashError::PrevoutUnavailable { input: index }),
    }
}

/// A witness program script as it appears in a prevout scriptPubKey:
/// OP_0 followed by a 20-byte (P2WPKH) or 32-byte (P2WSH) push.
fn is_p2wpkh_program(bytes: &[u8]) -> bool {
    bytes.len() == 22 && bytes[0] == 0x00 && bytes[1] == 0x14
}

fn is_p2wsh_program(bytes: &[u8]) -> bool {
    bytes.len() == 34 && bytes[0] == 0x00 && bytes[1] == 0x20
}

/// The P2PKH script for a pubkey, hashed over the pubkey's own bytes
/// (compressed or uncompressed form as pushed).
fn p2pkh_script_code(pubkey: &[u8]) -> ScriptBuf {
    let pubkey_hash = PubkeyHash::from_raw_hash(hashes::hash160::Hash::hash(pubkey));
    ScriptBuf::new_p2pkh(&pubkey_hash)
}

/// The witness script (last witness item) of an input, for P2WSH.
fn witness_script(tx: &Transaction, index: usize) -> Result<ScriptBuf, SighashError> {
    match tx.input[index].witness.iter().last() {
        Some(script_bytes) => Ok(ScriptBuf::from_bytes(script_bytes.to_vec())),
        None => Err(SighashError::WitnessScriptUnavailable { input: index }),
    }
}

/// A trailing witness item starting with 0x50 is the annex; anything else
/// means no annex.
fn witness_annex<'a>(tx: &'a Transaction, index: usize) -> Option<Annex<'a>> {
    let last = tx.input[index].witness.iter().last()?;
    match last {
        // Annex::new only fails on empty or a non-0x50 prefix; both are
        // excluded by the shape check.
        item if !item.is_empty() && item[0] == 0x50 => {
            Some(Annex::new(item).expect("checked: non-empty 0x50-prefixed item"))
        }
        _ => None,
    }
}

/// Taproot script-path leaf script from the witness layout
/// `[args..., script, control_block]` (annex already stripped), refusing
/// leaf versions the engine's default script-path digest cannot express.
fn taproot_script_path(tx: &Transaction, index: usize) -> Result<Option<ScriptBuf>, SighashError> {
    let items: Vec<&[u8]> = tx.input[index].witness.iter().collect();
    let without_annex: &[&[u8]] = match items.split_last() {
        Some((last, rest)) if !last.is_empty() && last[0] == 0x50 => rest,
        _ => &items,
    };
    match without_annex {
        // Unsigned input or key-path spend: no script is hashed.
        [] | [_] => Ok(None),
        [.., script, control] => match control.first() {
            // Low bit of the control byte is the output-key parity, not the
            // leaf version; mask it before comparing.
            Some(version_byte) if version_byte & 0xFE == 0xC0 => {
                Ok(Some(ScriptBuf::from_bytes((*script).to_vec())))
            }
            Some(version_byte) => Err(SighashError::TaprootUnsupportedLeafVersion {
                input: index,
                version: Some(*version_byte),
            }),
            None => Err(SighashError::TaprootUnsupportedLeafVersion {
                input: index,
                version: None,
            }),
        },
    }
}

/// The scriptSig's data pushes; non-push opcodes and malformed scripts make
/// the push sequence undefined.
fn script_sig_pushes(tx: &Transaction, index: usize) -> Result<Vec<Vec<u8>>, SighashError> {
    use bitcoin::blockdata::script::Instruction;
    let mut pushes = Vec::new();
    for item in tx.input[index].script_sig.instructions() {
        match item {
            Ok(Instruction::PushBytes(data)) => pushes.push(data.as_bytes().to_vec()),
            // OP_0/OP_n opcodes and undecodable bytes: the push sequence
            // cannot be located by shape.
            Ok(Instruction::Op(_)) | Err(_) => {
                return Err(SighashError::ScriptSigNotPushOnly { input: index });
            }
        }
    }
    Ok(pushes)
}

/// Coverage of each field group for one algorithm and mode.
fn coverage(algorithm: SighashAlgorithm, mode: SighashMode, index: usize) -> SighashCoverage {
    use FieldCoverage as F;
    use SighashMode as Mode;
    // Outpoints: all inputs, except under ANYONECANPAY which narrows every
    // algorithm to the signing input.
    let inputs = match mode {
        Mode::AllAnyoneCanPay | Mode::NoneAnyoneCanPay | Mode::SingleAnyoneCanPay => F::Range {
            start: index,
            end: index + 1,
        },
        Mode::All | Mode::None | Mode::Single | Mode::Default => F::All,
    };
    // Sequences: legacy commits to all sequences except under SINGLE, which
    // zeroes the sequences of later inputs; BIP 143 commits to all sequences
    // unless ANYONECANPAY zeroes the whole hash; BIP 341 behaves like BIP 143
    // but keeps a single-input sequence hash under ANYONECANPAY.
    // Sequences: legacy hashes every input's sequence only for SIGHASH_ALL
    // (SINGLE and NONE zero every other input's sequence, and the
    // ANYONECANPAY digest contains only the signing input); BIP 143 zeroes
    // the other-inputs sequence hash for SINGLE, NONE, and every
    // ANYONECANPAY combination, but always hashes the signing input's own
    // sequence in the per-input section; BIP 341 commits to all sequences
    // except under ANYONECANPAY, which keeps only the signing input's.
    let sequences = match algorithm {
        SighashAlgorithm::Legacy => match mode {
            Mode::All => F::All,
            Mode::AllAnyoneCanPay
            | Mode::None
            | Mode::NoneAnyoneCanPay
            | Mode::Single
            | Mode::SingleAnyoneCanPay => F::Range {
                start: index,
                end: index + 1,
            },
            // Unreachable: compute() rejects Default for legacy before
            // coverage is consulted; the arm mirrors ALL for exhaustiveness.
            Mode::Default => F::All,
        },
        SighashAlgorithm::SegwitV0 => match mode {
            Mode::All => F::All,
            Mode::None
            | Mode::Single
            | Mode::AllAnyoneCanPay
            | Mode::NoneAnyoneCanPay
            | Mode::SingleAnyoneCanPay => F::Range {
                start: index,
                end: index + 1,
            },
            // Unreachable: same Default rejection as above.
            Mode::Default => F::All,
        },
        SighashAlgorithm::Taproot => match mode {
            Mode::AllAnyoneCanPay | Mode::NoneAnyoneCanPay | Mode::SingleAnyoneCanPay => F::Range {
                start: index,
                end: index + 1,
            },
            Mode::All | Mode::None | Mode::Single | Mode::Default => F::All,
        },
    };
    // Outputs: ALL (and taproot's DEFAULT) covers everything, NONE (with or
    // without ANYONECANPAY) covers nothing, SINGLE covers the output at the
    // same index.
    let outputs = match mode {
        Mode::None | Mode::NoneAnyoneCanPay => F::None,
        Mode::Single | Mode::SingleAnyoneCanPay => F::Range {
            start: index,
            end: index + 1,
        },
        Mode::All | Mode::AllAnyoneCanPay | Mode::Default => F::All,
    };
    SighashCoverage {
        inputs,
        outputs,
        sequences,
        // Version and locktime are committed by all three algorithms.
        version: F::All,
        locktime: F::All,
    }
}

#[cfg(test)]
mod tests;
