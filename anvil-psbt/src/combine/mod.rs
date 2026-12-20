//! Combine compatible PSBTs per BIP 174.
//!
//! - The engine's `Psbt::combine` is the merge itself, but it silently
//!   keeps one side's value where maps overlap with different values
//!   (`combine!` keeps `self`, `extend` overwrites). Spec section 10
//!   forbids silently picking: this module scans for every conflict FIRST
//!   and refuses the merge when any exists, then delegates the clean merge
//!   to the engine.
//! - Per-signer data that agrees exactly (the same signature from two
//!   signers), and disjoint data, merges; conflicts are typed errors
//!   naming scope and field.

use bitcoin::bip32::{ChildNumber, KeySource, Xpub};
use bitcoin::psbt;
use bitcoin::psbt::raw::Key;
use std::collections::BTreeMap;
use thiserror::Error;

/// Combine failures.
#[derive(Debug, Error)]
pub enum CombineError {
    /// The two PSBTs describe different unsigned transactions; there is
    /// nothing to combine.
    #[error("PSBTs describe different transactions: expected {expected_txid}, got {actual_txid}")]
    DifferentTransactions {
        /// TXID of the first PSBT's unsigned transaction.
        expected_txid: String,
        /// TXID of the second PSBT's unsigned transaction.
        actual_txid: String,
    },
    /// The two PSBTs have differently shaped input or output maps.
    #[error("PSBT maps have different shapes: {detail}")]
    MismatchedShape {
        /// Static detail of the mismatch.
        detail: &'static str,
    },
    /// Overlapping data with different values. Merging would silently pick
    /// one side, which spec section 10 forbids.
    #[error("conflicting PSBT data: {:?}", conflicts)]
    Conflicts {
        /// Every conflict found, ordered by scope then field.
        conflicts: Vec<Conflict>,
    },
    /// A conflict the engine detected that the pre-scan cannot express
    /// (inconsistent xpub key sources).
    #[error("engine combine rejected the merge: {0}")]
    Engine(#[source] psbt::Error),
}

/// One conflicting field, with its scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
pub enum Conflict {
    /// A global-map conflict.
    #[strum(serialize = "global {field}")]
    Global {
        /// Which field conflicts.
        field: ConflictingField,
    },
    /// An input-map conflict.
    #[strum(serialize = "input {index} {field}")]
    Input {
        /// Conflicting input index.
        index: usize,
        /// Which field conflicts.
        field: ConflictingField,
    },
    /// An output-map conflict.
    #[strum(serialize = "output {index} {field}")]
    Output {
        /// Conflicting output index.
        index: usize,
        /// Which field conflicts.
        field: ConflictingField,
    },
}

/// Which field carries conflicting data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
pub enum ConflictingField {
    /// The full previous transaction differs.
    NonWitnessUtxo,
    /// The witness UTXO differs.
    WitnessUtxo,
    /// The two UTXO forms (witness and non-witness) disagree on the
    /// output spent; BIP 174 requires UTXO data provided in both forms
    /// to be identical.
    UtxoMismatch,
    /// The same xpub carries different key origins (master fingerprint
    /// or derivation path).
    Xpub,
    /// Sighash type differs.
    SighashType,
    /// Redeem script differs.
    RedeemScript,
    /// Witness script differs.
    WitnessScript,
    /// The same key carries different partial signatures.
    PartialSig,
    /// The same key has different derivation sources.
    Bip32Derivation,
    /// Hash preimages differ for the same hash.
    HashPreimage,
    /// Finalized scriptSig differs.
    FinalScriptSig,
    /// Finalized scriptWitness differs.
    FinalScriptWitness,
    /// Taproot key-spend signature differs.
    TapKeySig,
    /// Taproot script-spend signature differs for the same key and leaf.
    TapScriptSig,
    /// Taproot leaf scripts differ for the same control block.
    TapScript,
    /// Taproot key origins differ for the same key.
    TapKeyOrigin,
    /// Taproot internal key differs.
    TapInternalKey,
    /// Taproot merkle root differs.
    TapMerkleRoot,
    /// Taproot tree differs.
    TapTree,
    /// The same unknown key carries different values.
    Unknown,
    /// The same proprietary key carries different values.
    Proprietary,
}

/// Merge two PSBTs per BIP 174. Pure: returns a new PSBT, never mutates.
///
/// Disjoint per-signer data (different signers' signatures, key origins,
/// unknown fields) merges; any field where both sides carry different
/// values is returned as a typed conflict list, never resolved silently.
pub fn combine(a: &psbt::Psbt, b: &psbt::Psbt) -> Result<psbt::Psbt, CombineError> {
    if a.unsigned_tx != b.unsigned_tx {
        return Err(CombineError::DifferentTransactions {
            expected_txid: a.unsigned_tx.compute_txid().to_string(),
            actual_txid: b.unsigned_tx.compute_txid().to_string(),
        });
    }
    if a.inputs.len() != b.inputs.len() || a.outputs.len() != b.outputs.len() {
        return Err(CombineError::MismatchedShape {
            detail: "input or output map counts differ between the PSBTs",
        });
    }
    let mut conflicts = global_conflicts(a, b);
    for (index, (input_a, input_b)) in a.inputs.iter().zip(b.inputs.iter()).enumerate() {
        // Both sides share the unsigned transaction (checked above), so
        // the prevout naming a non-witness UTXO's spent output is the
        // same on both sides.
        let vout = a
            .unsigned_tx
            .input
            .get(index)
            .map(|txin| txin.previous_output.vout);
        conflicts.extend(input_conflicts(input_a, input_b, index, vout));
    }
    for (index, (output_a, output_b)) in a.outputs.iter().zip(b.outputs.iter()).enumerate() {
        conflicts.extend(output_conflicts(output_a, output_b, index));
    }
    if !conflicts.is_empty() {
        return Err(CombineError::Conflicts { conflicts });
    }
    let mut merged = a.clone();
    merged.combine(b.clone()).map_err(CombineError::Engine)?;
    Ok(merged)
}

fn global_conflicts(a: &psbt::Psbt, b: &psbt::Psbt) -> Vec<Conflict> {
    let mut conflicts = raw_conflicts(
        &a.unknown,
        &b.unknown,
        Conflict::Global {
            field: ConflictingField::Unknown,
        },
    );
    conflicts.extend(proprietary_conflicts(
        &a.proprietary,
        &b.proprietary,
        Conflict::Global {
            field: ConflictingField::Proprietary,
        },
    ));
    conflicts.extend(xpub_conflicts(&a.xpub, &b.xpub));
    // A version difference is not scanned: the engine's max() is BIP
    // 174's "higher version wins" combiner rule, not a silent pick.
    conflicts
}

/// Same-xpub different-origin conflicts. The engine's combine silently
/// keeps the longer derivation path when one path is a strict suffix of
/// the other, without comparing fingerprints, and overwrites an equal
/// path with the other side's fingerprint; the pre-scan refuses both
/// (BIP 174: the same xpub must carry consistent origins). Suffix paths
/// with the SAME fingerprint are the legitimate partial-knowledge merge:
/// the longer derivation wins.
fn xpub_conflicts(
    mine: &BTreeMap<Xpub, KeySource>,
    other: &BTreeMap<Xpub, KeySource>,
) -> Vec<Conflict> {
    mine.iter()
        .filter(|(xpub, mine_source)| {
            other
                .get(*xpub)
                .is_some_and(|other_source| !sources_agree(mine_source, other_source))
        })
        .map(|_| Conflict::Global {
            field: ConflictingField::Xpub,
        })
        .collect()
}

/// Two key origins agree when the fingerprints match and the derivation
/// paths match, or one path is a strict suffix of the other (a shorter
/// derivation the longer path passes through).
fn sources_agree(mine: &KeySource, other: &KeySource) -> bool {
    if mine.0 != other.0 {
        return false;
    }
    let mine_children: Vec<ChildNumber> = mine.1.clone().into();
    let other_children: Vec<ChildNumber> = other.1.clone().into();
    mine_children == other_children
        || is_strict_suffix(&mine_children, &other_children)
        || is_strict_suffix(&other_children, &mine_children)
}

/// True when `short` is a strict suffix of `long`.
fn is_strict_suffix(short: &[ChildNumber], long: &[ChildNumber]) -> bool {
    short.len() < long.len() && &long[long.len() - short.len()..] == short
}

fn input_conflicts(
    a: &psbt::Input,
    b: &psbt::Input,
    index: usize,
    vout: Option<u32>,
) -> Vec<Conflict> {
    let conflict = |field| Conflict::Input { index, field };
    let mut conflicts = Vec::new();
    if both_some_differ(&a.non_witness_utxo, &b.non_witness_utxo) {
        conflicts.push(conflict(ConflictingField::NonWitnessUtxo));
    }
    if both_some_differ(&a.witness_utxo, &b.witness_utxo) {
        conflicts.push(conflict(ConflictingField::WitnessUtxo));
    }
    // BIP 174 validator rule: UTXO data provided in both forms must
    // agree. When the sides carry different forms, the engine keeps the
    // witness form and silently clears the non-witness form, hiding the
    // disagreement; the pre-scan compares the outputs the two forms name
    // and refuses on mismatch. An unresolvable prevout (misaligned maps)
    // leaves nothing to compare; the shape is refused elsewhere.
    let forms_differ = a.witness_utxo.is_some() != b.witness_utxo.is_some();
    let both_have_utxo = (a.witness_utxo.is_some() || a.non_witness_utxo.is_some())
        && (b.witness_utxo.is_some() || b.non_witness_utxo.is_some());
    if forms_differ
        && both_have_utxo
        && let (Some(spent_a), Some(spent_b)) = (spent_output(a, vout), spent_output(b, vout))
        && spent_a != spent_b
    {
        conflicts.push(conflict(ConflictingField::UtxoMismatch));
    }
    if both_some_differ(&a.sighash_type, &b.sighash_type) {
        conflicts.push(conflict(ConflictingField::SighashType));
    }
    if both_some_differ(&a.redeem_script, &b.redeem_script) {
        conflicts.push(conflict(ConflictingField::RedeemScript));
    }
    if both_some_differ(&a.witness_script, &b.witness_script) {
        conflicts.push(conflict(ConflictingField::WitnessScript));
    }
    if both_some_differ(&a.final_script_sig, &b.final_script_sig) {
        conflicts.push(conflict(ConflictingField::FinalScriptSig));
    }
    if both_some_differ(&a.final_script_witness, &b.final_script_witness) {
        conflicts.push(conflict(ConflictingField::FinalScriptWitness));
    }
    if both_some_differ(&a.tap_key_sig, &b.tap_key_sig) {
        conflicts.push(conflict(ConflictingField::TapKeySig));
    }
    if both_some_differ(&a.tap_internal_key, &b.tap_internal_key) {
        conflicts.push(conflict(ConflictingField::TapInternalKey));
    }
    if both_some_differ(&a.tap_merkle_root, &b.tap_merkle_root) {
        conflicts.push(conflict(ConflictingField::TapMerkleRoot));
    }
    conflicts.extend(map_conflicts(
        &a.partial_sigs,
        &b.partial_sigs,
        conflict(ConflictingField::PartialSig),
    ));
    conflicts.extend(map_conflicts(
        &a.bip32_derivation,
        &b.bip32_derivation,
        conflict(ConflictingField::Bip32Derivation),
    ));
    conflicts.extend(map_conflicts(
        &a.ripemd160_preimages,
        &b.ripemd160_preimages,
        conflict(ConflictingField::HashPreimage),
    ));
    conflicts.extend(map_conflicts(
        &a.sha256_preimages,
        &b.sha256_preimages,
        conflict(ConflictingField::HashPreimage),
    ));
    conflicts.extend(map_conflicts(
        &a.hash160_preimages,
        &b.hash160_preimages,
        conflict(ConflictingField::HashPreimage),
    ));
    conflicts.extend(map_conflicts(
        &a.hash256_preimages,
        &b.hash256_preimages,
        conflict(ConflictingField::HashPreimage),
    ));
    conflicts.extend(map_conflicts(
        &a.tap_script_sigs,
        &b.tap_script_sigs,
        conflict(ConflictingField::TapScriptSig),
    ));
    conflicts.extend(map_conflicts(
        &a.tap_scripts,
        &b.tap_scripts,
        conflict(ConflictingField::TapScript),
    ));
    conflicts.extend(map_conflicts(
        &a.tap_key_origins,
        &b.tap_key_origins,
        conflict(ConflictingField::TapKeyOrigin),
    ));
    conflicts.extend(raw_conflicts(
        &a.unknown,
        &b.unknown,
        conflict(ConflictingField::Unknown),
    ));
    conflicts.extend(proprietary_conflicts(
        &a.proprietary,
        &b.proprietary,
        conflict(ConflictingField::Proprietary),
    ));
    conflicts
}

fn output_conflicts(a: &psbt::Output, b: &psbt::Output, index: usize) -> Vec<Conflict> {
    let conflict = |field| Conflict::Output { index, field };
    let mut conflicts = Vec::new();
    if both_some_differ(&a.redeem_script, &b.redeem_script) {
        conflicts.push(conflict(ConflictingField::RedeemScript));
    }
    if both_some_differ(&a.witness_script, &b.witness_script) {
        conflicts.push(conflict(ConflictingField::WitnessScript));
    }
    if both_some_differ(&a.tap_internal_key, &b.tap_internal_key) {
        conflicts.push(conflict(ConflictingField::TapInternalKey));
    }
    if both_some_differ(&a.tap_tree, &b.tap_tree) {
        conflicts.push(conflict(ConflictingField::TapTree));
    }
    conflicts.extend(map_conflicts(
        &a.bip32_derivation,
        &b.bip32_derivation,
        conflict(ConflictingField::Bip32Derivation),
    ));
    conflicts.extend(map_conflicts(
        &a.tap_key_origins,
        &b.tap_key_origins,
        conflict(ConflictingField::TapKeyOrigin),
    ));
    conflicts.extend(raw_conflicts(
        &a.unknown,
        &b.unknown,
        conflict(ConflictingField::Unknown),
    ));
    conflicts.extend(proprietary_conflicts(
        &a.proprietary,
        &b.proprietary,
        conflict(ConflictingField::Proprietary),
    ));
    conflicts
}

/// True when both sides carry the field with different values. Value
/// equality for every compared engine type is structural, so `PartialEq`
/// is field equality.
fn both_some_differ<T: PartialEq>(mine: &Option<T>, other: &Option<T>) -> bool {
    match (mine, other) {
        (Some(mine), Some(other)) => mine != other,
        _ => false,
    }
}

/// The output an input spends, from whichever UTXO form carries it: the
/// witness UTXO is the output itself, the non-witness UTXO names it
/// through the transaction's prevout. No UTXO form or an unresolvable
/// prevout yields None (nothing to compare).
fn spent_output(input: &psbt::Input, vout: Option<u32>) -> Option<bitcoin::TxOut> {
    if let Some(txout) = &input.witness_utxo {
        return Some(txout.clone());
    }
    let tx = input.non_witness_utxo.as_ref()?;
    let vout = usize::try_from(vout?).ok()?;
    tx.output.get(vout).cloned()
}

/// Conflict detection over two maps: a key present on both sides with
/// different values is one conflict.
fn map_conflicts<K, V>(
    mine: &BTreeMap<K, V>,
    other: &BTreeMap<K, V>,
    conflict: Conflict,
) -> Vec<Conflict>
where
    K: Ord,
    V: PartialEq,
{
    mine.iter()
        .filter(|(key, value)| other.get(*key).is_some_and(|other| value != &other))
        .map(|_| conflict)
        .collect()
}

/// Conflict detection over proprietary maps: the BIP 174 wire key form
/// decides identity (the typed map splits keys differently).
fn proprietary_conflicts(
    mine: &BTreeMap<psbt::raw::ProprietaryKey, Vec<u8>>,
    other: &BTreeMap<psbt::raw::ProprietaryKey, Vec<u8>>,
    conflict: Conflict,
) -> Vec<Conflict> {
    mine.iter()
        .filter(|(key, value)| other.get(key).is_some_and(|other| other != *value))
        .map(|_| conflict)
        .collect()
}

fn raw_conflicts(
    mine: &BTreeMap<Key, Vec<u8>>,
    other: &BTreeMap<Key, Vec<u8>>,
    conflict: Conflict,
) -> Vec<Conflict> {
    mine.iter()
        .filter(|(key, value)| other.get(key).is_some_and(|other| other != *value))
        .map(|_| conflict)
        .collect()
}

#[cfg(test)]
mod tests;
