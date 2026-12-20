//! Unknown and proprietary field preservation (spec section 10).
//!
//! - The engine's `Psbt` keeps unknown and proprietary fields in plain
//!   maps, and every edit in this crate rebuilds the PSBT from untouched
//!   parts, so preservation holds by construction rather than by copying
//!   logic.
//! - This module makes that construction testable: it snapshots every
//!   unknown and proprietary field (global, inputs, outputs) as raw
//!   key/value hex, and checks a before/after pair for preservation on the
//!   scopes an edit did not touch. The pinning tests craft fields and run
//!   every edit op against them.

use bitcoin::hex::DisplayHex;
use bitcoin::psbt;
use bitcoin::psbt::raw::Key;
use serde::Serialize;
use std::collections::BTreeMap;

/// One raw key/value field: unknown or proprietary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct RawField {
    /// The key's type byte.
    pub key_type: u8,
    /// The key's data bytes, lowercase hex.
    pub key_hex: String,
    /// The value bytes, lowercase hex.
    pub value_hex: String,
}

/// Snapshot of all unknown and proprietary fields in a PSBT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldSnapshot {
    /// Global map fields.
    pub global: Vec<RawField>,
    /// Input map fields, in input order.
    pub inputs: Vec<Vec<RawField>>,
    /// Output map fields, in output order.
    pub outputs: Vec<Vec<RawField>>,
}

/// Snapshot every unknown and proprietary field of a PSBT.
pub fn snapshot(psbt: &psbt::Psbt) -> FieldSnapshot {
    FieldSnapshot {
        global: scope_fields(&psbt.unknown, &psbt.proprietary),
        inputs: psbt
            .inputs
            .iter()
            .map(|input| scope_fields(&input.unknown, &input.proprietary))
            .collect(),
        outputs: psbt
            .outputs
            .iter()
            .map(|output| scope_fields(&output.unknown, &output.proprietary))
            .collect(),
    }
}

/// Check that an edit preserved unknown and proprietary fields on the
/// scopes it did not touch.
///
/// - The global scope is untouched by edits (they change inputs and
///   outputs only), so it must be identical.
/// - Untouched input/output indices must be identical.
/// - Touched indices and appended entries are the edit's business and are
///   not checked here; the edit report owns them.
pub fn preserved_on_untouched(
    before: &FieldSnapshot,
    after: &FieldSnapshot,
    untouched_inputs: &[usize],
    untouched_outputs: &[usize],
) -> bool {
    before.global == after.global
        && untouched_inputs
            .iter()
            .all(|&index| scope_preserved(before.inputs.get(index), after.inputs.get(index)))
        && untouched_outputs
            .iter()
            .all(|&index| scope_preserved(before.outputs.get(index), after.outputs.get(index)))
}

/// One untouched scope: existing fields byte-identical, or a scope the
/// edit appended (absent before) must carry no fields.
fn scope_preserved(before: Option<&Vec<RawField>>, after: Option<&Vec<RawField>>) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => before == after,
        (None, Some(after)) => after.is_empty(),
        (None, None) => true,
        (Some(_), None) => false,
    }
}

/// Unknown and proprietary fields of one map scope, in wire key order.
/// Proprietary keys render through their BIP 174 wire form, so both map
/// kinds share one field shape. Shared with `inspect`, which renders the
/// same fields in its reports.
pub fn scope_fields(
    unknown: &BTreeMap<Key, Vec<u8>>,
    proprietary: &BTreeMap<psbt::raw::ProprietaryKey, Vec<u8>>,
) -> Vec<RawField> {
    let mut fields = unknown_fields(unknown);
    fields.extend(proprietary_fields(proprietary));
    fields
}

/// Unknown fields as raw fields, in wire key order.
pub fn unknown_fields(unknown: &BTreeMap<Key, Vec<u8>>) -> Vec<RawField> {
    unknown
        .iter()
        .map(|(key, value)| raw_field(key, value))
        .collect()
}

/// Proprietary fields as raw fields (wire key form), in wire key order.
pub fn proprietary_fields(
    proprietary: &BTreeMap<psbt::raw::ProprietaryKey, Vec<u8>>,
) -> Vec<RawField> {
    proprietary
        .iter()
        .map(|(key, value)| raw_field(&key.to_key(), value))
        .collect()
}

fn raw_field(key: &Key, value: &[u8]) -> RawField {
    RawField {
        key_type: key.type_value,
        key_hex: key.key.to_lower_hex_string(),
        value_hex: value.to_lower_hex_string(),
    }
}

#[cfg(test)]
mod tests;
