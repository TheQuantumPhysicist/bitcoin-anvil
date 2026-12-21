//! BKIP-0001 section 7: the unified signature hash.
//!
//! - Opt-in: `SIGHASH_UNIFIED = 0x20` is a bit in the signature's
//!   hash-type byte. [`unified_opt_in`] reads it; a verifier computes the
//!   unified message only when the bit is set, and the script type's
//!   existing message (anvil-core's explain/verify paths) applies
//!   unchanged otherwise. The bit rides the signature's last byte and
//!   nowhere else: it cannot ride on SIGHASH_DEFAULT, which appends no
//!   byte, so an opted-in taproot signature names SIGHASH_ALL and the two
//!   mean the same thing (BKIP-0001 section 7.1).
//! - Replay meaning (BKIP-0001 section 7.5): the message is not
//!   chain-separated -- BTC does not define 0x20, so a chain without this
//!   rule verifies an opted-in signature against its own message and
//!   fails. A transaction whose signatures all opt in is therefore not
//!   replayable onto BTC. Two limits, stated because the property is easy
//!   to over-read: the protection covers transactions, not coins (a
//!   pre-fork UTXO stays spendable on BTC by a different transaction
//!   signed the old way), and it runs one direction only (a legacy-signed
//!   transaction is valid on both chains). Never display more replay
//!   resistance than that evidence supports.
//! - Activation (BKIP-0001 section 7.4) is a documented boundary here, not
//!   code: below the activation height consensus may not carry an
//!   opted-in signature, while relay is not height-gated (the signature
//!   is the same signature at every height). This module computes the
//!   message whenever the bit is set; height gating belongs to the caller
//!   (anvil-chain owns activation heights), and a producer must key its
//!   own opt-in to the height, not to the deployment being scheduled.
//! - The legacy collision rule (BKIP-0001 section 7.6): a legacy signature
//!   whose hash-type byte already sets 0x20 stops being legacy at
//!   activation. Before, the legacy algorithm read such a byte by its low
//!   bits and treated it as ALL; after, the byte means the signature
//!   opted in, so it is checked against the unified message and stops
//!   verifying. [`unified_opt_in`] implements that fork point: the bit,
//!   not the low bits, decides which message a signature is checked
//!   against.
//! - Engine-backed only: the message is engine serialization
//!   (`Encodable`) into the engine's SHA256 tagged writer
//!   (`TaggedHash("UnifiedSighash")`), and signatures verify through the
//!   reviewed secp256k1 crate. No primitive is implemented here.

use crate::SignError;
use anvil_core::{InvalidReason, NotVerifiableReason, SignatureValidity};
use bitcoin::consensus::Encodable;
use bitcoin::hashes::sha256::{self, Midstate};
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::ecdsa;
use bitcoin::secp256k1::schnorr;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, XOnlyPublicKey};
use bitcoin::{Script, Transaction, TxOut};

/// The hash-type byte bit that opts a signature into the unified message
/// (BKIP-0001 section 7.1).
pub const UNIFIED_HASH_TYPE_BIT: u8 = 0x20;

/// The tagged writer's tag (BKIP-0001 section 7.2): the message is
/// SHA256(SHA256(tag) || SHA256(tag) || data).
const UNIFIED_TAG: &[u8] = b"UnifiedSighash";

/// BIP 341's epoch, kept so a later revision has the same room to move
/// that BIP 341 left itself (BKIP-0001 section 7.2).
const EPOCH: u8 = 0;

/// The ANYONECANPAY flag bit.
const ANYONECANPAY_BIT: u8 = 0x80;

/// The low-five-bits value selecting no outputs.
const OUTPUT_TYPE_NONE: u8 = 0x02;

/// The low-five-bits value selecting one output per input.
const OUTPUT_TYPE_SINGLE: u8 = 0x03;

/// The low-five-bits value selecting all outputs; every other low value
/// reads as ALL under the legacy reading.
const OUTPUT_TYPE_ALL: u8 = 0x01;

/// The taproot reading's allowed set {ALL, NONE, SINGLE} x ANYONECANPAY x
/// UNIFIED: the low five bits plus the two flag bits (BKIP-0001 section
/// 7.1 keeps BIP 341's strictness at consensus).
const TAPROOT_ALLOWED_MASK: u8 = 0x1f | ANYONECANPAY_BIT | UNIFIED_HASH_TYPE_BIT;

/// Whether a signature's hash-type byte opts into the unified message.
///
/// The byte is the one consensus reads from the signature's last byte, so
/// the answer for a byte value is final. SIGHASH_DEFAULT (0x00) carries no
/// bit, and the 64-byte taproot form appends no byte at all: it can never
/// opt in, and a taproot opt-in names SIGHASH_ALL instead (BKIP-0001
/// section 7.1).
pub const fn unified_opt_in(hash_type_byte: u8) -> bool {
    hash_type_byte & UNIFIED_HASH_TYPE_BIT != 0
}

/// The output-selection meaning of a hash type's low five bits: the
/// legacy reading takes NONE and SINGLE by value and everything else as
/// ALL, and the taproot reading allows exactly those three values
/// (BKIP-0001 section 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputType {
    All,
    None,
    Single,
}

/// A hash-type byte that opts in, decomposed the way the message consumes
/// it: the byte itself (serialized verbatim into the message), the output
/// selection, and the ANYONECANPAY flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnifiedHashType {
    byte: u8,
    output_type: OutputType,
    anyonecanpay: bool,
}

impl UnifiedHashType {
    /// The legacy reading (bare, P2SH and segwit v0): the low bits select
    /// the output type, anything else means ALL, and no bit outside the
    /// flag positions is refused (BKIP-0001 section 7.1). The byte must
    /// still carry the opt-in bit: without it the script type's existing
    /// message applies and no unified message exists.
    fn parse_legacy(byte: u8) -> Result<Self, SignError> {
        if !unified_opt_in(byte) {
            return Err(SignError::UnifiedNotOptedIn { hash_type: byte });
        }
        Ok(Self {
            byte,
            output_type: legacy_output_type(byte & 0x1f),
            anyonecanpay: byte & ANYONECANPAY_BIT != 0,
        })
    }

    /// The taproot reading (taproot and tapscript): a byte outside {ALL,
    /// NONE, SINGLE} x ANYONECANPAY x UNIFIED is rejected, BIP 341's
    /// strictness kept at consensus (BKIP-0001 section 7.1).
    fn parse_taproot(byte: u8) -> Result<Self, SignError> {
        if !unified_opt_in(byte) {
            return Err(SignError::UnifiedNotOptedIn { hash_type: byte });
        }
        let low = byte & 0x1f;
        if byte & !TAPROOT_ALLOWED_MASK != 0
            || (low != OUTPUT_TYPE_ALL && low != OUTPUT_TYPE_NONE && low != OUTPUT_TYPE_SINGLE)
        {
            return Err(SignError::UnifiedTaprootHashtype { hash_type: byte });
        }
        // After the rejection the low bits are exactly {ALL, NONE, SINGLE}.
        let output_type = match low {
            OUTPUT_TYPE_NONE => OutputType::None,
            OUTPUT_TYPE_SINGLE => OutputType::Single,
            _ => OutputType::All,
        };
        Ok(Self {
            byte,
            output_type,
            anyonecanpay: byte & ANYONECANPAY_BIT != 0,
        })
    }
}

/// The legacy reading of the low five bits: NONE and SINGLE by value,
/// everything else as ALL (BKIP-0001 section 7.1). The catch-all absorbs
/// every low value that is neither 2 nor 3, e.g. 0 and 0x1f; the vectors
/// cover both ends (hash types 0x20 and 0x3f).
fn legacy_output_type(low: u8) -> OutputType {
    match low {
        OUTPUT_TYPE_NONE => OutputType::None,
        OUTPUT_TYPE_SINGLE => OutputType::Single,
        _ => OutputType::All,
    }
}

/// The per-input context the unified message is computed for, per script
/// type: the message carries a script code for bare and segwit v0, and
/// the taproot context (annex, and for tapscript the leaf hash and the
/// executed OP_CODESEPARATOR position) otherwise (BKIP-0001 section 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnifiedScriptContext<'a> {
    /// A bare (non-segwit) input.
    Bare {
        /// The executed script the signature is checked against.
        script_code: &'a Script,
    },
    /// A segwit v0 input: the witness script, or the P2WPKH template
    /// script the engine's BIP 143 path derives.
    WitnessV0 {
        /// The executed script the signature is checked against.
        script_code: &'a Script,
    },
    /// A taproot key-path input (BIP 341).
    Taproot {
        /// The annex witness item including its mandatory 0x50 prefix,
        /// when the witness carries one.
        annex: Option<&'a Script>,
    },
    /// A taproot script-path input (BIP 342).
    TapScript {
        /// The annex witness item including its mandatory 0x50 prefix,
        /// when the witness carries one.
        annex: Option<&'a Script>,
        /// BIP 341's tapleaf hash, TapLeaf(leaf_version || script), for
        /// the leaf being executed.
        tapleaf_hash: [u8; 32],
        /// The position of the most recently executed OP_CODESEPARATOR,
        /// 0xFFFFFFFF when none executed.
        codeseparator_pos: u32,
    },
}

/// The message's script-type byte (BKIP-0001 section 7.2 pins the values:
/// a script version added later must be given its own value, never
/// silently share the bare input's, which is the cross-type collision the
/// byte exists to prevent).
fn script_type_byte(context: &UnifiedScriptContext) -> u8 {
    match context {
        UnifiedScriptContext::Bare { script_code: _ } => 0,
        UnifiedScriptContext::WitnessV0 { script_code: _ } => 1,
        UnifiedScriptContext::Taproot { annex: _ } => 2,
        UnifiedScriptContext::TapScript {
            annex: _,
            tapleaf_hash: _,
            codeseparator_pos: _,
        } => 3,
    }
}

/// Writes one engine-serialized field into the hash engine. The engine's
/// `Write` impl cannot fail (bitcoin_hashes), so the write is an
/// invariant, not a fallible call.
fn write_consensus<T: Encodable + ?Sized>(engine: &mut sha256::HashEngine, value: &T) {
    value
        .consensus_encode(engine)
        .expect("sha256 engine writes are infallible");
}

/// SHA256 over every input's outpoint, in input order.
fn sha256_prevouts(tx: &Transaction) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    for input in &tx.input {
        write_consensus(&mut engine, &input.previous_output);
    }
    sha256::Hash::from_engine(engine)
}

/// SHA256 over every input's spent amount, in input order (the aggregate
/// the engine's BIP 341 cache names sha_amounts).
fn sha256_spent_amounts(spent_outputs: &[TxOut]) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    for output in spent_outputs {
        write_consensus(&mut engine, &output.value);
    }
    sha256::Hash::from_engine(engine)
}

/// SHA256 over every input's spent scriptPubKey, compact-size prefixed as
/// a script, in input order (sha_scriptpubkeys).
fn sha256_spent_scripts(spent_outputs: &[TxOut]) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    for output in spent_outputs {
        write_consensus(&mut engine, &output.script_pubkey);
    }
    sha256::Hash::from_engine(engine)
}

/// SHA256 over every input's sequence, in input order (sha_sequences).
fn sha256_sequences(tx: &Transaction) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    for input in &tx.input {
        write_consensus(&mut engine, &input.sequence);
    }
    sha256::Hash::from_engine(engine)
}

/// SHA256 over every output in CTxOut format, in output order
/// (sha_outputs).
fn sha256_outputs(tx: &Transaction) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    for output in &tx.output {
        write_consensus(&mut engine, output);
    }
    sha256::Hash::from_engine(engine)
}

/// SHA256 over one output in CTxOut format (the SIGHASH_SINGLE output).
fn sha256_single_output(output: &TxOut) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    write_consensus(&mut engine, output);
    sha256::Hash::from_engine(engine)
}

/// SHA256 over the annex as a witness item carries it: compact-size
/// length prefix plus the item, mandatory 0x50 prefix included (BIP 341's
/// sha_annex).
fn sha256_annex(annex: &Script) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    write_consensus(&mut engine, annex);
    sha256::Hash::from_engine(engine)
}

/// Computes the unified signature hash of one input (BKIP-0001 section
/// 7.2): SHA256 over the tagged writer `TaggedHash("UnifiedSighash")`.
///
/// - `hash_type` is the byte as it rides in the signature's last byte;
///   it must carry the opt-in bit (gate with [`unified_opt_in`] first:
///   without it the script type's existing message applies, unchanged,
///   and this function refuses).
/// - `script` carries the per-script-type context.
/// - `spent_outputs` must supply one spent output (amount, scriptPubKey)
///   per input, in input order: the message commits to all of them
///   (BKIP-0001 section 7.3), which is what closes CVE-2013-2292 and
///   CVE-2020-14199.
pub fn unified_sighash(
    tx: &Transaction,
    input_index: usize,
    hash_type: u8,
    script: UnifiedScriptContext<'_>,
    spent_outputs: &[TxOut],
) -> Result<[u8; 32], SignError> {
    if input_index >= tx.input.len() {
        return Err(SignError::InputIndex {
            index: input_index,
            inputs: tx.input.len(),
        });
    }
    if spent_outputs.len() != tx.input.len() {
        return Err(SignError::UnifiedSpentOutputsMismatch {
            inputs: tx.input.len(),
            supplied: spent_outputs.len(),
        });
    }
    // The hash type is decomposed under the script type's own reading
    // before anything is written: an undefined message is refused, never
    // approximated.
    let hash_type = match &script {
        UnifiedScriptContext::Bare { script_code: _ }
        | UnifiedScriptContext::WitnessV0 { script_code: _ } => {
            UnifiedHashType::parse_legacy(hash_type)?
        }
        UnifiedScriptContext::Taproot { annex: _ }
        | UnifiedScriptContext::TapScript {
            annex: _,
            tapleaf_hash: _,
            codeseparator_pos: _,
        } => UnifiedHashType::parse_taproot(hash_type)?,
    };

    // The tagged writer: the engine pre-hashes the tag twice (64 bytes
    // consumed) and the message continues from that midstate.
    let mut ss =
        sha256::HashEngine::from_midstate(Midstate::hash_tag(UNIFIED_TAG), 2 * sha256::Hash::LEN);

    ss.input(&[EPOCH]);
    // One byte, as the signature carries it: consensus reads the hash
    // type from the signature's last byte, so a wider field could hold a
    // value no verifier would ever reconstruct.
    ss.input(&[hash_type.byte]);

    write_consensus(&mut ss, &tx.version);
    write_consensus(&mut ss, &tx.lock_time);
    // The locktime is committed as five bytes, not the four it occupies:
    // four run out on 2106-02-07, and a later hardfork widening the field
    // would otherwise have to change this message (BKIP-0001 section
    // 7.3). The fifth byte is zero until something sets it.
    ss.input(&[0]);

    if !hash_type.anyonecanpay {
        ss.input(sha256_prevouts(tx).as_byte_array());
        ss.input(sha256_spent_amounts(spent_outputs).as_byte_array());
        ss.input(sha256_spent_scripts(spent_outputs).as_byte_array());
        ss.input(sha256_sequences(tx).as_byte_array());
    }
    match hash_type.output_type {
        OutputType::All => ss.input(sha256_outputs(tx).as_byte_array()),
        // NONE commits to no outputs; SINGLE commits to the one output
        // hashed below.
        OutputType::None | OutputType::Single => {}
    }

    ss.input(&[script_type_byte(&script)]);

    // Under ANYONECANPAY the aggregates are absent, so this input's own
    // prevout, spent output and sequence are committed to directly and
    // its position is deliberately not committed to: the input can still
    // be moved into another transaction, which is the reason the flag
    // exists (BKIP-0001 section 7.3).
    if hash_type.anyonecanpay {
        write_consensus(&mut ss, &tx.input[input_index].previous_output);
        write_consensus(&mut ss, &spent_outputs[input_index]);
        write_consensus(&mut ss, &tx.input[input_index].sequence);
    } else {
        // Consensus serializes the index as u32; an input vector longer
        // than u32::MAX is unreachable in practice, and the conversion
        // stays checked rather than truncating.
        let index = u32::try_from(input_index).map_err(|_| SignError::InputIndex {
            index: input_index,
            inputs: tx.input.len(),
        })?;
        write_consensus(&mut ss, &index);
    }

    match script {
        UnifiedScriptContext::Bare { script_code }
        | UnifiedScriptContext::WitnessV0 { script_code } => {
            write_consensus(&mut ss, script_code);
        }
        // The annex is committed to, or it would be malleable (BKIP-0001
        // section 7.3).
        UnifiedScriptContext::Taproot { annex }
        | UnifiedScriptContext::TapScript {
            annex,
            tapleaf_hash: _,
            codeseparator_pos: _,
        } => match annex {
            Some(annex) => {
                ss.input(&[1]);
                ss.input(sha256_annex(annex).as_byte_array());
            }
            None => ss.input(&[0]),
        },
    }

    match hash_type.output_type {
        OutputType::Single => {
            // Fails when the named output does not exist; the legacy
            // sentinel-1 behavior (the SIGHASH_SINGLE bug) is not carried
            // over.
            let output =
                tx.output
                    .get(input_index)
                    .ok_or(SignError::UnifiedSingleOutputMissing {
                        index: input_index,
                        outputs: tx.output.len(),
                    })?;
            ss.input(sha256_single_output(output).as_byte_array());
        }
        OutputType::All | OutputType::None => {}
    }

    match script {
        // Without the leaf hash a signature for one script leaf would be
        // valid for any other leaf under the same key (BKIP-0001 section
        // 7.3).
        UnifiedScriptContext::TapScript {
            tapleaf_hash,
            codeseparator_pos,
            annex: _,
        } => {
            ss.input(&tapleaf_hash);
            ss.input(&[0]);
            write_consensus(&mut ss, &codeseparator_pos);
        }
        UnifiedScriptContext::Bare { script_code: _ }
        | UnifiedScriptContext::WitnessV0 { script_code: _ }
        | UnifiedScriptContext::Taproot { annex: _ } => {}
    }

    Ok(sha256::Hash::from_engine(ss).to_byte_array())
}

/// Verifies one signature that opts into the unified message (BKIP-0001
/// section 7.1), against the message [`unified_sighash`] computes.
///
/// - `signature` is the exact scriptSig push or witness item: strict-DER
///   plus the hash-type suffix byte for bare and segwit v0 inputs, the
///   65-byte BIP 340 form (64-byte signature plus hash-type byte) for
///   taproot key- and script-path inputs. The hash type is read from the
///   signature's last byte, as consensus reads it; a 64-byte taproot
///   signature (SIGHASH_DEFAULT) carries no byte and cannot opt in.
/// - `pubkey` is the verification key: a 33- or 65-byte ECDSA public key
///   for the bare and segwit v0 families, a 32-byte x-only key for the
///   taproot families.
///
/// The verdict is signature-layer only: a verifying high-S ECDSA
/// signature is Valid (BIP 146 low-S is standardness, not validity).
pub fn verify_unified(
    tx: &Transaction,
    input_index: usize,
    signature: &[u8],
    pubkey: &[u8],
    script: UnifiedScriptContext<'_>,
    spent_outputs: &[TxOut],
) -> Result<SignatureValidity, SignError> {
    // The hash type is the signature's own last byte, as consensus reads
    // it: one source, so the digest and the byte cannot disagree.
    let hash_type = match &script {
        UnifiedScriptContext::Bare { script_code: _ }
        | UnifiedScriptContext::WitnessV0 { script_code: _ } => {
            match signature.last() {
                Some(byte) => *byte,
                // An empty signature is a valid encoding only for the
                // CHECK(MULTI)SIG fail path, not a unified candidate.
                None => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            }
        }
        UnifiedScriptContext::Taproot { annex: _ }
        | UnifiedScriptContext::TapScript {
            annex: _,
            tapleaf_hash: _,
            codeseparator_pos: _,
        } => {
            match signature.len() {
                65 => signature[64],
                // SIGHASH_DEFAULT carries no hash-type byte, so the
                // signature cannot opt in; verification belongs on the
                // BIP 341 path.
                64 => return Err(SignError::UnifiedSignatureHasNoHashType),
                _ => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            }
        }
    };
    let digest = unified_sighash(tx, input_index, hash_type, script, spent_outputs)?;
    let secp = Secp256k1::verification_only();
    match &script {
        UnifiedScriptContext::Bare { script_code: _ }
        | UnifiedScriptContext::WitnessV0 { script_code: _ } => {
            let der = &signature[..signature.len() - 1];
            let parsed = match ecdsa::Signature::from_der(der) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            };
            let key = match PublicKey::from_slice(pubkey) {
                Ok(key) => key,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::PubkeyEncoding,
                    });
                }
            };
            match secp.verify_ecdsa(&Message::from_digest(digest), &parsed, &key) {
                Ok(()) => Ok(SignatureValidity::Valid),
                Err(_) => Ok(SignatureValidity::Invalid {
                    reason: InvalidReason::EcdsaMismatch,
                }),
            }
        }
        UnifiedScriptContext::Taproot { annex: _ }
        | UnifiedScriptContext::TapScript {
            annex: _,
            tapleaf_hash: _,
            codeseparator_pos: _,
        } => {
            let parsed = match schnorr::Signature::from_slice(&signature[..64]) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::SignatureEncoding,
                    });
                }
            };
            let key = match XOnlyPublicKey::from_slice(pubkey) {
                Ok(key) => key,
                Err(_) => {
                    return Ok(SignatureValidity::NotVerifiable {
                        why: NotVerifiableReason::PubkeyEncoding,
                    });
                }
            };
            match secp.verify_schnorr(&parsed, &Message::from_digest(digest), &key) {
                Ok(()) => Ok(SignatureValidity::Valid),
                Err(_) => Ok(SignatureValidity::Invalid {
                    reason: InvalidReason::SchnorrMismatch,
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests;
