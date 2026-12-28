//! Sighash-type signature facts and per-input edit verdicts.
//!
//! The user's order: when an edit touches a transaction that carries
//! signatures, the report must say, PER INPUT, whether the edit
//! invalidates that input's signature - and when it does not, WHAT
//! the signature commits to instead. No blanket "the edit invalidates
//! everything": a SIGHASH_NONE signature survives an output edit, an
//! ANYONECANPAY signature survives an input-set edit, and the report
//! that hides either fact lies.
//!
//! The sighash type of one signature is the type byte (the value the
//! verifier appended to the digest): the low 2 bits name the base
//! (ALL, NONE, SINGLE), bit 7 adds ANYONECANPAY. A 64-byte taproot
//! key-path signature carries NO type byte and means SIGHASH_DEFAULT
//! (BIP 341: the ALL-like default). Detection from raw transaction
//! bytes is best-effort by shape: a DER-shaped push is a signature
//! and its last byte is the type; a P2SH redeem script riding in the
//! same scriptSig is not, and the detector skips non-DER pushes.
//! The PSBT layer gets the types exactly (the sighash fields), so the
//! best-effort rule only ever governs the raw-transaction path.

use bitcoin::Transaction;
use serde::Serialize;

#[cfg(test)]
pub use fixtures::{
    P2SH_P2WPKH_BIP143, P2SH_P2WPKH_SECOND_BIP143, P2WPKH_BIP143, P2WSH_SINGLE_BIP143,
    P2WSH_SIX_SIGHASH_BIP143, TAPROOT_SCRIPT_PATH_REAL,
};

/// The sighash base a signature commits under (the type byte's low
/// bits), plus the ANYONECANPAY modifier (bit 7) and whether the
/// signature came from a taproot input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SighashKind {
    /// What the signature commits to among the outputs.
    pub base: SighashBase,
    /// The signature commits to only THIS input's outpoint, script
    /// and amount - not to the input vector (bit 7 of the type byte).
    pub anyonecanpay: bool,
}

/// The output-commitment half of a sighash type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SighashBase {
    /// Commits to EVERY output (the type byte's low bits = 01).
    All,
    /// Commits to NO outputs (the type byte's low bits = 02); the
    /// signature still commits to this input's own sequence and the
    /// prevout's scriptPubKey.
    None,
    /// Commits to the output AT THE SAME INDEX as the input (the type
    /// byte's low bits = 03).
    Single,
    /// Taproot's SIGHASH_DEFAULT (a 64-byte key-path signature): the
    /// ALL-like commitment with no type byte present.
    TaprootDefault,
}

/// One signature's per-edit verdict: the edit either invalidates the
/// signature or leaves it standing, and the report names which.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SignatureVerdict {
    /// The edit changed data this signature commits to: the signature
    /// no longer verifies against the edited transaction.
    Invalidated {
        /// What the signature committed to that the edit changed.
        reason: CommitmentBreak,
    },
    /// The edit did not touch what this signature commits to: the
    /// signature still verifies. The sentence names the commitment
    /// (the user's order: "this signature commits to this and that").
    Unaffected {
        /// What the signature commits to.
        commitment: Commitment,
    },
}

/// One input's detected signatures and their verdicts under one edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputSignatureReport {
    /// The input's index in the transaction.
    pub input_index: usize,
    /// The preimage era the input signs under (decides the version and
    /// the sequence cells).
    pub era: SigEra,
    /// Every signature detected on the input, each with its verdict.
    pub signatures: Vec<SignatureReport>,
}

/// One signature's sighash type and its verdict under the edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReport {
    /// The sighash type read from the signature's own bytes.
    pub kind: SighashKind,
    /// Whether the edit invalidates it, or what it commits to.
    pub verdict: SignatureVerdict,
}

/// Every signature in the transaction, per input, with its verdict under
/// one edit kind. Unsigned inputs produce no entry: the report speaks
/// only about signatures the serialization actually carries.
pub fn signature_verdicts(tx: &Transaction, edit: EditKind) -> Vec<InputSignatureReport> {
    let mut reports = Vec::new();
    for index in 0..tx.input.len() {
        let (kinds, era) = input_signatures(tx, index);
        if kinds.is_empty() {
            continue;
        }
        reports.push(InputSignatureReport {
            input_index: index,
            era,
            signatures: kinds
                .into_iter()
                .map(|kind| SignatureReport {
                    kind,
                    verdict: verdict_for(kind, era, edit, index),
                })
                .collect(),
        });
    }
    reports
}

/// Which sighash preimage era the input signs under, derived from the
/// input's own serialization: a Schnorr-shaped witness means taproot,
/// any other witness means segwit v0, no witness means legacy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SigEra {
    /// No witness: the preimage is the legacy full-transaction copy
    /// (which includes every sequence but NO version field).
    Legacy,
    /// A DER-shaped witness: the BIP 143 preimage (commits to the
    /// version and to the hash of ALL sequences for non-ACP types).
    SegwitV0,
    /// A Schnorr-shaped witness: the BIP 341 preimage (commits to the
    /// version and to the hash of ALL sequences for non-ACP types).
    Taproot,
}

/// Why an edit invalidated a signature: the commitment the edit broke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum CommitmentBreak {
    /// The signature commits to every output (or the same-indexed
    /// output) and the output the signature covers changed or moved.
    OutputCommitmentChanged,
    /// The signature commits to the input vector (the outpoints' order
    /// and count) and the vector changed.
    InputVectorChanged,
    /// The signature commits to this input's own outpoint and it was
    /// replaced, removed, or moved.
    OwnOutpointChanged,
    /// The signature commits to the transaction field that was edited
    /// (the version for the segwit v0 and the taproot; the locktime
    /// for every era).
    FieldChanged {
        /// The field's name for the sentence.
        field: &'static str,
    },
    /// The signature commits to this input's own sequence and the
    /// sequence changed.
    OwnSequenceChanged,
}

/// What an UNAFFECTED signature commits to (the honest sentence's
/// data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Commitment {
    /// Which outputs the signature covers ("all", "none", "the
    /// output at its own index").
    pub outputs: &'static str,
    /// Whether the signature covers only its own input (ANYONECANPAY)
    /// or the whole input vector.
    pub inputs: &'static str,
    /// Anything the signature additionally commits to that this edit
    /// left alone (the own sequence, the scripts).
    pub also: &'static str,
}

/// The type byte's values (the BIP 62 flags; the taproot's explicit
/// forms reuse them).
const SIGHASH_ALL: u8 = 0x01;
const SIGHASH_NONE: u8 = 0x02;
const SIGHASH_SINGLE: u8 = 0x03;
const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// Parses one signature's type byte. The 0x00 byte never occurs on a
/// real signature (it would mean an explicit taproot DEFAULT, which
/// the consensus encodes as the byte's ABSENCE): the byteless form
/// surfaces through [`taproot_default_kind`] instead.
pub fn kind_from_hash_byte(byte: u8) -> Option<SighashKind> {
    let base = match byte & 0x1f {
        SIGHASH_ALL => SighashBase::All,
        SIGHASH_NONE => SighashBase::None,
        SIGHASH_SINGLE => SighashBase::Single,
        _ => return None,
    };
    Some(SighashKind {
        base,
        anyonecanpay: byte & SIGHASH_ANYONECANPAY != 0,
    })
}

/// The taproot key-path's default: a 64-byte signature (no type
/// byte). The ALL-like commitment with the cheapest size.
pub fn taproot_default_kind() -> SighashKind {
    SighashKind {
        base: SighashBase::TaprootDefault,
        anyonecanpay: false,
    }
}

/// Whether a byte vector looks like a DER-encoded ECDSA signature:
/// the 0x30 tag, the length (which counts the two integer bodies
/// but NOT the trailing sighash byte), and a valid sighash byte at
/// the end. The shape test is deliberately loose (it gates detection,
/// not verification).
fn looks_like_der_signature(bytes: &[u8]) -> bool {
    bytes.len() >= 11
        && bytes[0] == 0x30
        && usize::from(bytes[1]) == bytes.len() - 3
        && kind_from_hash_byte(*bytes.last().expect("nonempty above")).is_some()
}

/// The taproot's script-path signature shape: a 64/65-byte witness
/// item (the BIP 340 Schnorr form), not DER.
fn looks_like_schnorr_signature(bytes: &[u8]) -> bool {
    bytes.len() == 64 || bytes.len() == 65
}

/// Reads the sighash kinds of the signatures carried by one input's
/// scriptSig (the legacy/P2SH path): every DER-shaped push contributes
/// its last byte's kind. A redeem script in the same scriptSig parses
/// as non-DER pushes and is skipped. An input with no signature-shaped
/// push carries no signatures: the empty vector.
fn script_sig_kinds(script: &bitcoin::Script) -> Vec<SighashKind> {
    let mut kinds = Vec::new();
    for step in script.instructions() {
        let Ok(instruction) = step else { continue };
        let Some(push) = instruction.push_bytes() else {
            continue;
        };
        let bytes = push.as_bytes();
        if looks_like_der_signature(bytes)
            && let Some(kind) = kind_from_hash_byte(*bytes.last().expect("nonempty above"))
        {
            kinds.push(kind);
        }
    }
    kinds
}

/// Reads the sighash kinds from one input's witness: item 0 (or every
/// signature-shaped item for the multisig) as DER; the taproot's
/// 64/65-byte items as the key-path or the explicit-byte signatures.
fn witness_kinds(witness: &bitcoin::Witness) -> Vec<SighashKind> {
    let mut kinds = Vec::new();
    for item in witness.iter() {
        if looks_like_der_signature(item) {
            if let Some(kind) = kind_from_hash_byte(*item.last().expect("nonempty above")) {
                kinds.push(kind);
            }
        } else if looks_like_schnorr_signature(item) {
            if item.len() == 64 {
                kinds.push(taproot_default_kind());
            } else if let Some(kind) = kind_from_hash_byte(item[64]) {
                kinds.push(kind);
            }
        }
    }
    kinds
}

/// Every signature's sighash kind carried by one transaction input,
/// in order (a multisig's scriptSig or witness may carry several).
/// Best-effort on raw bytes by shape; exact on the PSBT path. An
/// unsigned input yields an empty vector - the report never invents a
/// signature where the serialization carries none.
pub fn input_signature_kinds(tx: &Transaction, index: usize) -> Vec<SighashKind> {
    input_signatures(tx, index).0
}

/// The signatures AND the era of one input: the era decides the
/// sequence and the version cells of the invalidation matrix (the
/// preimage's shape differs per era, not per signature).
pub fn input_signatures(tx: &Transaction, index: usize) -> (Vec<SighashKind>, SigEra) {
    let Some(input) = tx.input.get(index) else {
        return (Vec::new(), SigEra::Legacy);
    };
    let schnorr_sigs = witness_kinds(&input.witness)
        .into_iter()
        .any(|kind| kind.base == SighashBase::TaprootDefault);
    let der_witness_sigs = witness_kinds(&input.witness).len();
    let kinds = script_sig_kinds(&input.script_sig);
    let (kinds, era) = if kinds.is_empty() {
        let witness = witness_kinds(&input.witness);
        if schnorr_sigs {
            (witness, SigEra::Taproot)
        } else if der_witness_sigs > 0 {
            (witness, SigEra::SegwitV0)
        } else {
            (witness, SigEra::Legacy)
        }
    } else {
        (kinds, SigEra::Legacy)
    };
    (kinds, era)
}

/// The verdicts for one tracked input's signatures under one edit
/// kind, against the input's position. `edit` names what the edit
/// changed; the matrix applies the signature's own commitments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditKind {
    /// The outputs changed: an append at the END, an insert before
    /// index `at`, a remove/replace at `at`, or a reorder.
    OutputsEdited {
        /// The edit's shape decides which output commitments break.
        shape: OutputEditShape,
    },
    /// The input vector changed (an add, a remove, a replace, a
    /// reorder).
    InputSetEdited {
        /// The index of the input whose OUTPOINT was replaced or
        /// removed (a replacement, a removal): that input's own
        /// signatures die with it. A reorder or an add moves no
        /// outpoint, so this stays empty there.
        changed_outpoint_index: Option<usize>,
    },
    /// The version was edited.
    VersionEdited,
    /// The locktime was edited.
    LockTimeEdited,
    /// The sequence of the input at `edited_index` was changed: the
    /// edited input's own signatures always break; for the others,
    /// whether the sequence breaks a signature depends on the era
    /// (the BIP 143/341 preimages hash every sequence together) and
    /// on ANYONECANPAY.
    SequenceEdited {
        /// The index of the input whose sequence was edited.
        edited_index: usize,
    },
}

/// The output edit's shape: which output commitments break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputEditShape {
    /// The new output went LAST: nothing an existing signature
    /// commits to moved (the SIGHASH_SINGLE pairs keep their
    /// indexes).
    Appended,
    /// The new output went BEFORE an existing one: the same-indexed
    /// output for every input at or after the insert position is now
    /// a different output.
    /// TODO(shortcut): no production insert-output operation exists
    /// yet -- only the tests build this shape. It lands with the
    /// planned insert-output edit (the TRACKS parity list's output
    /// insertion entry); if that operation is dropped, delete this
    /// variant and its test half with it.
    InsertedBefore {
        /// The insert position.
        at: usize,
    },
    /// An output at index `at` was removed, replaced, or the outputs
    /// reordered: the SINGLE pairs may re-pair and the ALL hashes
    /// change.
    OutputSetReshaped,
}

/// The verdict for one signature under one edit (the invalidation
/// matrix, one cell). `era` and `input_index` place the signature in
/// the transaction; `edit` names what changed. The cells reflect each
/// era's actual preimage contents:
///
/// - the legacy preimage is a modified full serialization: it carries
///   the version, every outpoint, every sequence, and the lock time
///   (Core interpreter.cpp CTransactionSignatureSerializer);
/// - the BIP 143 (segwit v0) and BIP 341 (taproot) preimages carry the
///   version explicitly and hash ALL sequences together (except under
///   ANYONECANPAY, which zeroes those hashes and commits to only this
///   input's outpoint, script and amount);
/// - NONE still commits to its own sequence in every era; SINGLE still
///   commits to the output at its own index.
pub fn verdict_for(
    kind: SighashKind,
    era: SigEra,
    edit: EditKind,
    input_index: usize,
) -> SignatureVerdict {
    match edit {
        EditKind::OutputsEdited { shape } => match shape {
            OutputEditShape::Appended => match kind.base {
                // The ALL-like types commit to the whole output
                // vector's serialization: one more output changes
                // the hash.
                SighashBase::All | SighashBase::TaprootDefault => SignatureVerdict::Invalidated {
                    reason: CommitmentBreak::OutputCommitmentChanged,
                },
                SighashBase::None => SignatureVerdict::Unaffected {
                    commitment: Commitment {
                        outputs: "no outputs",
                        inputs: input_scope_sentence(kind.anyonecanpay),
                        also: "this input's own sequence and the prevout's scriptPubKey",
                    },
                },
                SighashBase::Single => SignatureVerdict::Unaffected {
                    commitment: Commitment {
                        outputs: "the output at the same index as this input",
                        inputs: input_scope_sentence(kind.anyonecanpay),
                        also: "this input's own sequence and the prevout's scriptPubKey",
                    },
                },
            },
            OutputEditShape::InsertedBefore { at } => match kind.base {
                SighashBase::All | SighashBase::TaprootDefault => SignatureVerdict::Invalidated {
                    reason: CommitmentBreak::OutputCommitmentChanged,
                },
                SighashBase::None => SignatureVerdict::Unaffected {
                    commitment: Commitment {
                        outputs: "no outputs",
                        inputs: input_scope_sentence(kind.anyonecanpay),
                        also: "this input's own sequence and the prevout's scriptPubKey",
                    },
                },
                // The insert shifts the same-indexed pairing only
                // when it lands at or before the signature's own
                // index: an insert after it leaves output[nIn] where
                // it was, in every era's preimage.
                SighashBase::Single => {
                    if at <= input_index {
                        SignatureVerdict::Invalidated {
                            reason: CommitmentBreak::OutputCommitmentChanged,
                        }
                    } else {
                        SignatureVerdict::Unaffected {
                            commitment: Commitment {
                                outputs: "the output at the same index as this input",
                                inputs: input_scope_sentence(kind.anyonecanpay),
                                also: "this input's own sequence and the prevout's scriptPubKey",
                            },
                        }
                    }
                }
            },
            OutputEditShape::OutputSetReshaped => match kind.base {
                SighashBase::All | SighashBase::TaprootDefault | SighashBase::Single => {
                    SignatureVerdict::Invalidated {
                        reason: CommitmentBreak::OutputCommitmentChanged,
                    }
                }
                SighashBase::None => SignatureVerdict::Unaffected {
                    commitment: Commitment {
                        outputs: "no outputs",
                        inputs: input_scope_sentence(kind.anyonecanpay),
                        also: "this input's own sequence and the prevout's scriptPubKey",
                    },
                },
            },
        },
        EditKind::InputSetEdited {
            changed_outpoint_index,
        } => {
            // This signature's own outpoint is gone only when the
            // edit replaced or removed ITS input: a signature whose
            // input no longer exists describes nothing.
            let own_outpoint_changed = changed_outpoint_index == Some(input_index);
            match kind.anyonecanpay {
                // ANYONECANPAY commits to only this input's outpoint,
                // script and amount: the input VECTOR is not in the
                // preimage, so another input's add/remove/move leaves
                // the signature standing.
                true => {
                    if own_outpoint_changed {
                        SignatureVerdict::Invalidated {
                            reason: CommitmentBreak::OwnOutpointChanged,
                        }
                    } else {
                        SignatureVerdict::Unaffected {
                            commitment: Commitment {
                                outputs: outputs_sentence(kind.base),
                                inputs: "only this input's outpoint, script and amount",
                                also: "this input's own sequence and the prevout's scriptPubKey",
                            },
                        }
                    }
                }
                false => SignatureVerdict::Invalidated {
                    reason: CommitmentBreak::InputVectorChanged,
                },
            }
        }
        EditKind::VersionEdited => SignatureVerdict::Invalidated {
            // Every era's preimage serializes nVersion: the legacy
            // preimage is the modified full serialization (version,
            // vin, vout, lock time, hash type -- Core interpreter.cpp
            // CTransactionSignatureSerializer), BIP 143 and BIP 341
            // hash it explicitly. No type in any era survives a
            // version edit.
            reason: CommitmentBreak::FieldChanged { field: "version" },
        },
        EditKind::LockTimeEdited => {
            // Every era's preimage commits to nLockTime (the legacy's
            // full-transaction copy, the BIP 143's and BIP 341's
            // explicit fields).
            SignatureVerdict::Invalidated {
                reason: CommitmentBreak::FieldChanged { field: "locktime" },
            }
        }
        EditKind::SequenceEdited { edited_index } => {
            if input_index == edited_index {
                // NONE and SINGLE still commit to the input's OWN
                // sequence (the preimage's transaction-out data), so
                // the sequence edit invalidates the edited input's
                // own signatures in every era.
                SignatureVerdict::Invalidated {
                    reason: CommitmentBreak::OwnSequenceChanged,
                }
            } else if kind.anyonecanpay {
                // Another input's sequence is not in an ANYONECANPAY
                // preimage.
                SignatureVerdict::Unaffected {
                    commitment: Commitment {
                        outputs: outputs_sentence(kind.base),
                        inputs: "only this input's outpoint, script and amount",
                        also: "this input's own sequence and the prevout's scriptPubKey",
                    },
                }
            } else {
                match era {
                    // The legacy preimage carries every input's
                    // sequence in its transaction copy.
                    SigEra::Legacy => match kind.base {
                        SighashBase::None | SighashBase::Single => SignatureVerdict::Unaffected {
                            commitment: Commitment {
                                outputs: outputs_sentence(kind.base),
                                inputs: input_scope_sentence(kind.anyonecanpay),
                                also: "the legacy preimage carries only this input's own sequence",
                            },
                        },
                        SighashBase::All | SighashBase::TaprootDefault => {
                            SignatureVerdict::Invalidated {
                                reason: CommitmentBreak::InputVectorChanged,
                            }
                        }
                    },
                    // BIP 143 zeroes hash_sequences under NONE and
                    // SINGLE (only the own sequence rides the per-input
                    // section), so another input's sequence is free --
                    // the same cells the legacy era gives.
                    SigEra::SegwitV0 => match kind.base {
                        SighashBase::None | SighashBase::Single => SignatureVerdict::Unaffected {
                            commitment: Commitment {
                                outputs: outputs_sentence(kind.base),
                                inputs: input_scope_sentence(kind.anyonecanpay),
                                also: "BIP 143 commits only this input's own sequence under NONE and SINGLE",
                            },
                        },
                        SighashBase::All => SignatureVerdict::Invalidated {
                            reason: CommitmentBreak::InputVectorChanged,
                        },
                        // The era is read from the input's own shape
                        // (a Schnorr witness marks the taproot era), so
                        // a segwit-v0-era signature cannot be a
                        // taproot-default one.
                        SighashBase::TaprootDefault => {
                            unreachable!(
                                "a SegwitV0-era signature never carries the taproot default kind"
                            )
                        }
                    },
                    // BIP 341 commits all four input arrays under every
                    // non-ANYONECANPAY type: NONE and SINGLE change the
                    // OUTPUTS' freedom only, never the inputs' (BIP 341
                    // design note 4).
                    SigEra::Taproot => SignatureVerdict::Invalidated {
                        reason: CommitmentBreak::InputVectorChanged,
                    },
                }
            }
        }
    }
}

fn outputs_sentence(base: SighashBase) -> &'static str {
    match base {
        SighashBase::All | SighashBase::TaprootDefault => "all outputs",
        SighashBase::None => "no outputs",
        SighashBase::Single => "the output at the same index as this input",
    }
}

fn input_scope_sentence(anyonecanpay: bool) -> &'static str {
    if anyonecanpay {
        "only this input's outpoint, script and amount"
    } else {
        "the whole input vector (every outpoint, in order)"
    }
}

/// Real fixture transactions for the tests (BIP 143 vectors and a
/// live taproot spend, provenance on each constant).
#[cfg(test)]
mod fixtures;

#[cfg(test)]
mod tests;
