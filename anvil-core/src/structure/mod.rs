//! Byte-level structural view of a raw transaction (spec section 7).
//!
//! - `structure` re-walks the raw bytes with a cursor and records, for every
//!   field, its byte offset and length: version, marker/flag when segwit,
//!   count varints, per-input and per-output field offsets, script
//!   boundaries, witness stacks, locktime.
//! - Noncanonical varint encodings are noted as data (`VarInt::canonical` is
//!   `false`), not rejected: inspection reports what is there.
//! - Pure function: no state, no I/O; the parsed transaction is used only to
//!   cross-check the walk (counts), never mutated.
//! - Offsets index the raw byte slice, so a hex viewer indexes the same
//!   offsets in the hex string directly.

use crate::raw::{Cursor, RawError, VarInt};
use bitcoin::{Transaction, TxIn};
use serde::Serialize;
use thiserror::Error;

/// Byte-span record: where a field starts and how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ByteField {
    /// Offset of the field's first byte in the raw transaction.
    pub offset: usize,
    /// Field length in bytes.
    pub byte_len: usize,
}

/// The segwit marker (0x00) and flag (0x01) byte pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MarkerFlag {
    /// Offset of the marker byte (always 4, right after the version).
    pub marker_offset: usize,
    /// Offset of the flag byte (always 5).
    pub flag_offset: usize,
}

/// One input's byte layout: outpoint, scriptSig, sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct InputStructure {
    /// Previous txid bytes, little-endian wire order.
    pub previous_txid: ByteField,
    /// Previous output index.
    pub previous_vout: ByteField,
    /// scriptSig length varint.
    pub script_sig_len: VarInt,
    /// scriptSig bytes (the script boundary).
    pub script_sig: ByteField,
    /// Sequence bytes.
    pub sequence: ByteField,
}

/// One output's byte layout: value, scriptPubKey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OutputStructure {
    /// Value bytes, little-endian satoshis.
    pub value: ByteField,
    /// scriptPubKey length varint.
    pub script_pubkey_len: VarInt,
    /// scriptPubKey bytes (the script boundary).
    pub script_pubkey: ByteField,
}

/// One witness item's byte layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WitnessItemStructure {
    /// Item length varint.
    pub len: VarInt,
    /// Item bytes.
    pub data: ByteField,
}

/// One input's witness stack layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WitnessStackStructure {
    /// Item count varint.
    pub item_count: VarInt,
    /// Item layouts, in stack order.
    pub items: Vec<WitnessItemStructure>,
}

/// Full byte-level structure of one raw transaction. Offsets index the raw
/// byte slice passed to `structure`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructureReport {
    /// Version bytes (4, little-endian).
    pub version: ByteField,
    /// Marker/flag pair when the serialization is segwit (BIP 144).
    pub marker_flag: Option<MarkerFlag>,
    /// Input count varint.
    pub input_count: VarInt,
    /// Input layouts, in input order.
    pub inputs: Vec<InputStructure>,
    /// Output count varint.
    pub output_count: VarInt,
    /// Output layouts, in output order.
    pub outputs: Vec<OutputStructure>,
    /// Witness stack layouts, one per input, in input order; empty when the
    /// serialization is legacy.
    pub witnesses: Vec<WitnessStackStructure>,
    /// Locktime bytes (4, little-endian).
    pub lock_time: ByteField,
    /// Total length of the raw transaction in bytes.
    pub total_len: usize,
}

/// Structure-walk failures. Every variant means the raw bytes and the parsed
/// transaction disagree, or the walk ran off the end of the data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Error)]
pub enum StructureError {
    /// The raw data ended before the structure was complete.
    #[error("structure walk needed {needed} byte(s) at offset {offset}, data ends there")]
    TooShort {
        /// Offset where the missing bytes start.
        offset: usize,
        /// How many bytes the next field needs.
        needed: usize,
    },
    /// A length or count varint exceeds what the data can address on this
    /// platform (spec section 20: excessively large length prefixes).
    #[error("varint value {value} at offset {offset} exceeds usable range")]
    VarIntTooLarge {
        /// Offset of the varint's first byte.
        offset: usize,
        /// The encoded value.
        value: u64,
    },
    /// A count varint disagreed with the parsed transaction's actual count.
    #[error("{what} count mismatch: bytes say {reported}, parsed transaction has {actual}")]
    CountMismatch {
        /// Count encoded in the raw bytes.
        reported: u64,
        /// Count in the parsed transaction.
        actual: usize,
        /// Which count disagreed.
        what: CountKind,
    },
    /// Bytes remained after the complete structure (spec section 20:
    /// unexpected trailing bytes).
    #[error("unexpected trailing bytes starting at offset {offset}")]
    TrailingBytes {
        /// Offset of the first trailing byte.
        offset: usize,
    },
    /// A 0x00 marker byte was followed by a flag other than 0x01; the engine
    /// parses no such serialization, so the byte pair cannot belong to `tx`.
    #[error("unsupported segwit flag {flag:#04x} at offset {offset}")]
    UnsupportedSegwitFlag {
        /// Offset of the offending flag byte.
        offset: usize,
        /// The flag byte's value.
        flag: u8,
    },
}

/// Which count disagreed during a structure walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Error)]
pub enum CountKind {
    /// Input count varint.
    #[error("input")]
    Inputs,
    /// Output count varint.
    #[error("output")]
    Outputs,
    /// Witness item count of one input.
    #[error("witness items of input {input_index}")]
    WitnessItems {
        /// Index of the input whose witness disagreed.
        input_index: usize,
    },
}

/// Byte-level structure of a parsed transaction and its raw serialization.
///
/// `tx` and `raw` must be the same transaction: `tx` supplies the
/// authoritative counts, `raw` the byte positions. Pure function; errors on
/// disagreement.
pub fn structure(tx: &Transaction, raw: &[u8]) -> Result<StructureReport, StructureError> {
    let mut cursor = Cursor::new(raw);
    let version = ByteField {
        offset: 0,
        byte_len: 4,
    };
    cursor.take(4).map_err(to_structure_error)?;

    // A 0x00 byte where the input count belongs is the segwit marker. The
    // engine disambiguates the same way when decoding (0 inputs -> read the
    // flag byte; anything but 0x01 is its `UnsupportedSegwitFlag`) and
    // serializes a zero-input transaction in BIP141 form (marker, flag, no
    // witnesses), so on bytes the engine produced, 0x00 here is always this
    // marker followed by flag 0x01.
    let (marker_flag, witness_present) = match cursor.peek_u8().map_err(to_structure_error)? {
        0x00 => {
            cursor.read_u8().map_err(to_structure_error)?;
            let flag_offset = cursor.position();
            let flag = cursor.read_u8().map_err(to_structure_error)?;
            if flag != 0x01 {
                return Err(StructureError::UnsupportedSegwitFlag {
                    offset: flag_offset,
                    flag,
                });
            }
            (
                Some(MarkerFlag {
                    marker_offset: 4,
                    flag_offset: 5,
                }),
                true,
            )
        }
        _ => (None, false),
    };

    let input_count = cursor.read_varint().map_err(to_structure_error)?;
    if input_count.value != count_of(tx.input.len()) {
        return Err(StructureError::CountMismatch {
            reported: input_count.value,
            actual: tx.input.len(),
            what: CountKind::Inputs,
        });
    }
    let inputs = walk_inputs(&mut cursor, tx)?;
    let output_count = cursor.read_varint().map_err(to_structure_error)?;
    if output_count.value != count_of(tx.output.len()) {
        return Err(StructureError::CountMismatch {
            reported: output_count.value,
            actual: tx.output.len(),
            what: CountKind::Outputs,
        });
    }
    let outputs = walk_outputs(&mut cursor, tx)?;
    let witnesses = if witness_present {
        walk_witnesses(&mut cursor, tx)?
    } else {
        Vec::new()
    };

    let lock_offset = cursor.position();
    cursor.take(4).map_err(to_structure_error)?;
    if cursor.remaining() != 0 {
        return Err(StructureError::TrailingBytes {
            offset: cursor.position(),
        });
    }
    Ok(StructureReport {
        version,
        marker_flag,
        input_count,
        inputs,
        output_count,
        outputs,
        witnesses,
        lock_time: ByteField {
            offset: lock_offset,
            byte_len: 4,
        },
        total_len: raw.len(),
    })
}

/// A `Vec` length is a `usize`; `usize` fits `u64` on every supported target,
/// so the conversion cannot fail.
fn count_of(len: usize) -> u64 {
    u64::try_from(len).expect("usize fits u64 on supported targets")
}

/// Convert a varint length to a `usize`, mapping overflow to a typed error
/// (spec section 20: excessively large length prefixes are reported, never
/// trusted and never silently clamped).
fn data_len_of(len: VarInt) -> Result<usize, StructureError> {
    usize::try_from(len.value).map_err(|_| StructureError::VarIntTooLarge {
        offset: len.offset,
        value: len.value,
    })
}

/// Adapter from cursor read failures to structure errors.
fn to_structure_error(raw_error: RawError) -> StructureError {
    match raw_error {
        RawError::TooShort { offset, needed } => StructureError::TooShort { offset, needed },
        RawError::VarIntTooLarge { offset, value } => {
            StructureError::VarIntTooLarge { offset, value }
        }
        RawError::FormTooSmall { value: _, form: _ } => {
            unreachable!("FormTooSmall is a write-side error; a walk only reads")
        }
    }
}

/// Record every input's layout.
fn walk_inputs(
    cursor: &mut Cursor,
    tx: &Transaction,
) -> Result<Vec<InputStructure>, StructureError> {
    (0..tx.input.len())
        .map(|_| input_structure(cursor))
        .collect()
}

/// Record one input's layout: outpoint, scriptSig, sequence.
fn input_structure(cursor: &mut Cursor) -> Result<InputStructure, StructureError> {
    let txid_offset = cursor.position();
    cursor.take(32).map_err(to_structure_error)?;
    let vout_offset = cursor.position();
    cursor.take(4).map_err(to_structure_error)?;
    let script_sig_len = cursor.read_varint().map_err(to_structure_error)?;
    let script_sig = take_bytes(cursor, script_sig_len)?;
    let sequence_offset = cursor.position();
    cursor.take(4).map_err(to_structure_error)?;
    Ok(InputStructure {
        previous_txid: ByteField {
            offset: txid_offset,
            byte_len: 32,
        },
        previous_vout: ByteField {
            offset: vout_offset,
            byte_len: 4,
        },
        script_sig_len,
        script_sig,
        sequence: ByteField {
            offset: sequence_offset,
            byte_len: 4,
        },
    })
}

/// Record every output's layout.
fn walk_outputs(
    cursor: &mut Cursor,
    tx: &Transaction,
) -> Result<Vec<OutputStructure>, StructureError> {
    (0..tx.output.len())
        .map(|_| output_structure(cursor))
        .collect()
}

/// Record one output's layout: value, scriptPubKey.
fn output_structure(cursor: &mut Cursor) -> Result<OutputStructure, StructureError> {
    let value_offset = cursor.position();
    cursor.take(8).map_err(to_structure_error)?;
    let script_pubkey_len = cursor.read_varint().map_err(to_structure_error)?;
    let script_pubkey = take_bytes(cursor, script_pubkey_len)?;
    Ok(OutputStructure {
        value: ByteField {
            offset: value_offset,
            byte_len: 8,
        },
        script_pubkey_len,
        script_pubkey,
    })
}

/// Record every input's witness stack layout.
fn walk_witnesses(
    cursor: &mut Cursor,
    tx: &Transaction,
) -> Result<Vec<WitnessStackStructure>, StructureError> {
    tx.input
        .iter()
        .enumerate()
        .map(|(input_index, txin)| witness_stack(cursor, input_index, txin))
        .collect()
}

/// Record one witness stack, cross-checking the item count with the parsed
/// transaction.
fn witness_stack(
    cursor: &mut Cursor,
    input_index: usize,
    txin: &TxIn,
) -> Result<WitnessStackStructure, StructureError> {
    let item_count = cursor.read_varint().map_err(to_structure_error)?;
    if item_count.value != count_of(txin.witness.len()) {
        return Err(StructureError::CountMismatch {
            reported: item_count.value,
            actual: txin.witness.len(),
            what: CountKind::WitnessItems { input_index },
        });
    }
    let mut items = Vec::with_capacity(txin.witness.len());
    for _ in 0..txin.witness.len() {
        let len = cursor.read_varint().map_err(to_structure_error)?;
        let data_offset = cursor.position();
        let data_len = data_len_of(len)?;
        cursor.take(data_len).map_err(to_structure_error)?;
        items.push(WitnessItemStructure {
            len,
            data: ByteField {
                offset: data_offset,
                byte_len: data_len,
            },
        });
    }
    Ok(WitnessStackStructure { item_count, items })
}

/// Take `len` script bytes starting at the cursor, recording the boundary.
fn take_bytes(cursor: &mut Cursor, len: VarInt) -> Result<ByteField, StructureError> {
    let data_len = data_len_of(len)?;
    let offset = cursor.position();
    cursor.take(data_len).map_err(to_structure_error)?;
    Ok(ByteField {
        offset,
        byte_len: data_len,
    })
}

#[cfg(test)]
mod tests;
