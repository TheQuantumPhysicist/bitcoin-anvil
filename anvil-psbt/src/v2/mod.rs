//! Minimal PSBT v2 (BIP 370): structural parse, validation, and
//! deterministic re-serialization of the v2 wire format.
//!
//! - Scope: the v2 structure and round trips. The signing, updating, and
//!   finalizing workflows stay on v0 through the engine (BIP 174); v2 is
//!   not routed through them. This boundary is recorded in
//!   docs/PARITY_MATRIX.md and docs/KNOWN_LIMITATIONS.md.
//! - The engine's `Psbt` is v0-only (it requires an unsigned transaction,
//!   which v2 forbids), so this module is the crate's own v2 codec. It
//!   needs no new dependencies.
//! - Every key-value pair is either modeled (a BIP 370 field with a typed
//!   accessor) or preserved verbatim in an `unknown` map, so a
//!   parse-then-serialize round trip reproduces the wire bytes exactly.
//!   Serialization is canonical (keys sorted by type then key data;
//!   compact sizes in shortest form), matching BIP 174's ordering rule,
//!   so canonical encodings round trip byte for byte and non-canonical
//!   encodings are normalized.
//! - Validation follows BIP 370's requirements: the version field must be
//!   present and equal 2, `PSBT_GLOBAL_UNSIGNED_TX` is forbidden, the
//!   required per-input and per-output fields must be present at their
//!   stated lengths, and the two locktime fields must sit in their valid
//!   ranges.

use crate::base64::{self, Base64Error};
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::psbt::raw;
use bitcoin::{Amount, ScriptBuf, Txid};
use std::collections::BTreeMap;
use thiserror::Error;

/// `PSBT_GLOBAL_TX_VERSION` (BIP 370): version of the transaction being
/// built.
pub const GLOBAL_TX_VERSION: u8 = 0x02;
/// `PSBT_GLOBAL_FALLBACK_LOCKTIME` (BIP 370).
pub const GLOBAL_FALLBACK_LOCKTIME: u8 = 0x03;
/// `PSBT_GLOBAL_INPUT_COUNT` (BIP 370).
pub const GLOBAL_INPUT_COUNT: u8 = 0x04;
/// `PSBT_GLOBAL_OUTPUT_COUNT` (BIP 370).
pub const GLOBAL_OUTPUT_COUNT: u8 = 0x05;
/// `PSBT_GLOBAL_TX_MODIFIABLE` (BIP 370).
pub const GLOBAL_TX_MODIFIABLE: u8 = 0x06;
/// `PSBT_GLOBAL_VERSION` (BIP 370): the PSBT version itself.
pub const GLOBAL_VERSION: u8 = 0xfb;
/// `PSBT_IN_PREVIOUS_TXID` (BIP 370).
pub const INPUT_PREVIOUS_TXID: u8 = 0x0e;
/// `PSBT_IN_OUTPUT_INDEX` (BIP 370).
pub const INPUT_OUTPUT_INDEX: u8 = 0x0f;
/// `PSBT_IN_SEQUENCE` (BIP 370).
pub const INPUT_SEQUENCE: u8 = 0x10;
/// `PSBT_IN_REQUIRED_TIME_LOCKTIME` (BIP 370).
pub const INPUT_REQUIRED_TIME_LOCKTIME: u8 = 0x11;
/// `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` (BIP 370).
pub const INPUT_REQUIRED_HEIGHT_LOCKTIME: u8 = 0x12;
/// `PSBT_OUT_AMOUNT` (BIP 370).
pub const OUTPUT_AMOUNT: u8 = 0x03;
/// `PSBT_OUT_SCRIPT` (BIP 370).
pub const OUTPUT_SCRIPT: u8 = 0x04;

/// A BIP 370 field, for naming fields in errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2Field {
    /// `PSBT_GLOBAL_TX_VERSION`.
    TxVersion,
    /// `PSBT_GLOBAL_FALLBACK_LOCKTIME`.
    FallbackLocktime,
    /// `PSBT_GLOBAL_INPUT_COUNT`.
    InputCount,
    /// `PSBT_GLOBAL_OUTPUT_COUNT`.
    OutputCount,
    /// `PSBT_GLOBAL_TX_MODIFIABLE`.
    TxModifiable,
    /// `PSBT_GLOBAL_VERSION`.
    Version,
    /// `PSBT_IN_PREVIOUS_TXID`.
    PreviousTxid,
    /// `PSBT_IN_OUTPUT_INDEX`.
    OutputIndex,
    /// `PSBT_IN_SEQUENCE`.
    Sequence,
    /// `PSBT_IN_REQUIRED_TIME_LOCKTIME`.
    RequiredTimeLocktime,
    /// `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME`.
    RequiredHeightLocktime,
    /// `PSBT_OUT_AMOUNT`.
    OutAmount,
    /// `PSBT_OUT_SCRIPT`.
    OutScript,
}

impl core::fmt::Display for V2Field {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let name = match self {
            V2Field::TxVersion => "PSBT_GLOBAL_TX_VERSION",
            V2Field::FallbackLocktime => "PSBT_GLOBAL_FALLBACK_LOCKTIME",
            V2Field::InputCount => "PSBT_GLOBAL_INPUT_COUNT",
            V2Field::OutputCount => "PSBT_GLOBAL_OUTPUT_COUNT",
            V2Field::TxModifiable => "PSBT_GLOBAL_TX_MODIFIABLE",
            V2Field::Version => "PSBT_GLOBAL_VERSION",
            V2Field::PreviousTxid => "PSBT_IN_PREVIOUS_TXID",
            V2Field::OutputIndex => "PSBT_IN_OUTPUT_INDEX",
            V2Field::Sequence => "PSBT_IN_SEQUENCE",
            V2Field::RequiredTimeLocktime => "PSBT_IN_REQUIRED_TIME_LOCKTIME",
            V2Field::RequiredHeightLocktime => "PSBT_IN_REQUIRED_HEIGHT_LOCKTIME",
            V2Field::OutAmount => "PSBT_OUT_AMOUNT",
            V2Field::OutScript => "PSBT_OUT_SCRIPT",
        };
        f.write_str(name)
    }
}

/// Which map of the PSBT a field sits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldMap {
    /// The global map.
    Global,
    /// The input map at this zero-based input index.
    Input(usize),
    /// The output map at this zero-based output index.
    Output(usize),
}

impl core::fmt::Display for FieldMap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FieldMap::Global => f.write_str("global"),
            FieldMap::Input(index) => write!(f, "input {index}"),
            FieldMap::Output(index) => write!(f, "output {index}"),
        }
    }
}

/// A PSBT version 2 (BIP 370).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Psbt {
    /// Version of the transaction being built (required).
    pub tx_version: i32,
    /// Locktime to use when no input requires one (optional; absent
    /// behaves as 0).
    pub fallback_locktime: Option<u32>,
    /// The transaction-modifiable bitfield (optional).
    pub tx_modifiable: Option<u8>,
    /// One map per input, in input order.
    pub inputs: Vec<V2Input>,
    /// One map per output, in output order.
    pub outputs: Vec<V2Output>,
    /// Unmodeled global pairs, preserved verbatim.
    pub unknown: BTreeMap<raw::Key, Vec<u8>>,
}

/// The BIP 370 fields of one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Input {
    /// `PSBT_IN_PREVIOUS_TXID` (required).
    pub previous_txid: Txid,
    /// `PSBT_IN_OUTPUT_INDEX` (required).
    pub output_index: u32,
    /// `PSBT_IN_SEQUENCE` (optional; absent means final, 0xFFFFFFFF).
    pub sequence: Option<u32>,
    /// `PSBT_IN_REQUIRED_TIME_LOCKTIME` (optional).
    pub required_time_locktime: Option<u32>,
    /// `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` (optional).
    pub required_height_locktime: Option<u32>,
    /// Unmodeled pairs (UTXOs, scripts, signatures, ...), preserved
    /// verbatim.
    pub unknown: BTreeMap<raw::Key, Vec<u8>>,
}

/// The BIP 370 fields of one output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Output {
    /// `PSBT_OUT_AMOUNT` (required).
    pub amount: Amount,
    /// `PSBT_OUT_SCRIPT` (required).
    pub script: ScriptBuf,
    /// Unmodeled pairs, preserved verbatim.
    pub unknown: BTreeMap<raw::Key, Vec<u8>>,
}

/// PSBT v2 failures, named by the rule that failed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum V2Error {
    /// The input is not valid base64 (after whitespace stripping).
    #[error("base64 layer: {0}")]
    Base64(
        #[source]
        #[from]
        Base64Error,
    ),
    /// The input is not valid hex.
    #[error("hex layer: {0}")]
    Hex(
        #[source]
        #[from]
        bitcoin::hex::HexToBytesError,
    ),
    /// The bytes do not start with the PSBT magic `psbt\xff`.
    #[error("magic layer: bytes do not start with the PSBT magic")]
    Magic,
    /// The wire encoding ends before the fields it declares are complete.
    #[error("wire layer: encoding ends at offset {offset}")]
    Truncated {
        /// Byte offset where more data was needed.
        offset: usize,
    },
    /// Well-formed PSBT data followed by extra bytes.
    #[error("wire layer: trailing bytes after the PSBT starting at offset {offset}")]
    TrailingBytes {
        /// Byte offset where the trailing data begins.
        offset: usize,
    },
    /// The same key appears twice in one map (BIP 174: parsers must
    /// refuse duplicates).
    #[error("wire layer: duplicate key at offset {offset}")]
    DuplicateKey {
        /// Byte offset just past the duplicated key.
        offset: usize,
    },
    /// A key's type varint does not fit one byte, which the engine's raw
    /// key type cannot represent and no defined type uses.
    #[error("wire layer: key type at offset {offset} does not fit one byte")]
    KeyTypeTooLarge {
        /// Byte offset of the key.
        offset: usize,
    },
    /// A modeled field's value has the wrong length.
    #[error("semantic layer: {field} in the {map} map has length {length}, expected {expected}")]
    LengthMismatch {
        /// The field whose value has the wrong length.
        field: V2Field,
        /// Which map the field sits in.
        map: FieldMap,
        /// The length the value actually has.
        length: usize,
        /// The length the field requires.
        expected: usize,
    },
    /// `PSBT_GLOBAL_VERSION` is absent.
    #[error("semantic layer: PSBT_GLOBAL_VERSION is required in PSBTv2")]
    VersionMissing,
    /// `PSBT_GLOBAL_VERSION` is not 2.
    #[error("semantic layer: PSBT_GLOBAL_VERSION is {actual}, expected 2")]
    VersionNotTwo {
        /// The version the wire carries.
        actual: u32,
    },
    /// `PSBT_GLOBAL_UNSIGNED_TX` is present; v2 forbids it (BIP 370:
    /// "PSBT_GLOBAL_UNSIGNED_TX must be excluded in PSBTv2").
    #[error("semantic layer: PSBT_GLOBAL_UNSIGNED_TX is forbidden in PSBTv2")]
    UnsignedTxPresent,
    /// `PSBT_GLOBAL_TX_VERSION` is absent.
    #[error("semantic layer: PSBT_GLOBAL_TX_VERSION is required in PSBTv2")]
    TxVersionMissing,
    /// `PSBT_GLOBAL_INPUT_COUNT` is absent.
    #[error("semantic layer: PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2")]
    InputCountMissing,
    /// `PSBT_GLOBAL_OUTPUT_COUNT` is absent.
    #[error("semantic layer: PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2")]
    OutputCountMissing,
    /// `PSBT_IN_PREVIOUS_TXID` is absent from an input map.
    #[error("semantic layer: input {input} is missing PSBT_IN_PREVIOUS_TXID")]
    PreviousTxidMissing {
        /// The input index.
        input: usize,
    },
    /// `PSBT_IN_OUTPUT_INDEX` is absent from an input map.
    #[error("semantic layer: input {input} is missing PSBT_IN_OUTPUT_INDEX")]
    OutputIndexMissing {
        /// The input index.
        input: usize,
    },
    /// `PSBT_OUT_AMOUNT` is absent from an output map.
    #[error("semantic layer: output {output} is missing PSBT_OUT_AMOUNT")]
    AmountMissing {
        /// The output index.
        output: usize,
    },
    /// `PSBT_OUT_SCRIPT` is absent from an output map.
    #[error("semantic layer: output {output} is missing PSBT_OUT_SCRIPT")]
    ScriptMissing {
        /// The output index.
        output: usize,
    },
    /// `PSBT_IN_REQUIRED_TIME_LOCKTIME` is below 500000000 (BIP 370
    /// invalid case).
    #[error(
        "semantic layer: input {input} has PSBT_IN_REQUIRED_TIME_LOCKTIME {value}, below 500000000"
    )]
    TimeLocktimeTooSmall {
        /// The input index.
        input: usize,
        /// The value the wire carries.
        value: u32,
    },
    /// `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` is 0 or 500000000 or more (BIP
    /// 370 invalid cases).
    #[error(
        "semantic layer: input {input} has PSBT_IN_REQUIRED_HEIGHT_LOCKTIME {value}, outside 1..=499999999"
    )]
    HeightLocktimeOutOfRange {
        /// The input index.
        input: usize,
        /// The value the wire carries.
        value: u32,
    },
}

/// Parse a base64 PSBT v2, tolerating embedded whitespace and newlines.
pub fn parse_base64(text: &str) -> Result<V2Psbt, V2Error> {
    let bytes = base64::decode(text)?;
    parse_wire(&bytes)
}

/// Parse a hex PSBT v2 (lower or upper case).
pub fn parse_hex(text: &str) -> Result<V2Psbt, V2Error> {
    let bytes = Vec::<u8>::from_hex(text)?;
    parse_wire(&bytes)
}

/// Parse the raw PSBT v2 wire encoding.
pub fn parse_wire(bytes: &[u8]) -> Result<V2Psbt, V2Error> {
    let magic = [0x70, 0x73, 0x62, 0x74, 0xff];
    if bytes.len() < magic.len() || bytes[..magic.len()] != magic {
        return Err(V2Error::Magic);
    }
    let mut reader = Reader {
        bytes,
        pos: magic.len(),
    };
    let global = reader.read_map()?;
    validate_global(&global)?;
    let input_count = declared_count(
        &global,
        GLOBAL_INPUT_COUNT,
        V2Field::InputCount,
        V2Error::InputCountMissing,
    )?;
    let output_count = declared_count(
        &global,
        GLOBAL_OUTPUT_COUNT,
        V2Field::OutputCount,
        V2Error::OutputCountMissing,
    )?;
    let mut inputs = Vec::new();
    for index in 0..input_count {
        let map = reader.read_map()?;
        inputs.push(parse_input(&map, index)?);
    }
    let mut outputs = Vec::new();
    for index in 0..output_count {
        let map = reader.read_map()?;
        outputs.push(parse_output(&map, index)?);
    }
    if reader.pos < bytes.len() {
        return Err(V2Error::TrailingBytes { offset: reader.pos });
    }
    let tx_version = match global.get(&key(GLOBAL_TX_VERSION)) {
        Some(value) => {
            let raw = read_fixed(value, 4, V2Field::TxVersion, FieldMap::Global)?;
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        }
        None => return Err(V2Error::TxVersionMissing),
    };
    let fallback_locktime =
        optional_global(&global, GLOBAL_FALLBACK_LOCKTIME, V2Field::FallbackLocktime)?;
    let tx_modifiable = match global.get(&key(GLOBAL_TX_MODIFIABLE)) {
        Some(value) => {
            let raw = read_fixed(value, 1, V2Field::TxModifiable, FieldMap::Global)?;
            Some(raw[0])
        }
        None => None,
    };
    Ok(V2Psbt {
        tx_version: i32::from_le_bytes(tx_version.to_le_bytes()),
        fallback_locktime,
        tx_modifiable,
        inputs,
        outputs,
        unknown: unmodeled(
            &global,
            &[
                GLOBAL_TX_VERSION,
                GLOBAL_FALLBACK_LOCKTIME,
                GLOBAL_INPUT_COUNT,
                GLOBAL_OUTPUT_COUNT,
                GLOBAL_TX_MODIFIABLE,
                GLOBAL_VERSION,
            ],
        ),
    })
}

/// Validate the required global structural fields: no unsigned
/// transaction, version present and equal to 2.
fn validate_global(global: &BTreeMap<raw::Key, Vec<u8>>) -> Result<(), V2Error> {
    if global.contains_key(&key(0x00)) {
        return Err(V2Error::UnsignedTxPresent);
    }
    let version = match global.get(&key(GLOBAL_VERSION)) {
        Some(value) => {
            let raw = read_fixed(value, 4, V2Field::Version, FieldMap::Global)?;
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        }
        None => return Err(V2Error::VersionMissing),
    };
    if version != 2 {
        return Err(V2Error::VersionNotTwo { actual: version });
    }
    Ok(())
}

/// Read a count field (a compact size value) from the global map; the
/// caller supplies the field and its missing-error, so no partial match
/// on the field enum is needed.
fn declared_count(
    global: &BTreeMap<raw::Key, Vec<u8>>,
    type_value: u8,
    field: V2Field,
    missing: V2Error,
) -> Result<usize, V2Error> {
    let value = match global.get(&key(type_value)) {
        Some(value) => value,
        None => return Err(missing),
    };
    let mut reader = Reader {
        bytes: value,
        pos: 0,
    };
    let count = reader.read_varint()?;
    if reader.pos != value.len() {
        return Err(V2Error::LengthMismatch {
            field,
            map: FieldMap::Global,
            length: value.len(),
            expected: reader.pos,
        });
    }
    // A count the input cannot back is refused by the map loop running
    // out of bytes; no cap is needed here.
    Ok(usize::try_from(count).expect("a 64-bit count fits usize on 64-bit targets"))
}

/// Read an optional fixed-length u32 global field.
fn optional_global(
    global: &BTreeMap<raw::Key, Vec<u8>>,
    type_value: u8,
    field: V2Field,
) -> Result<Option<u32>, V2Error> {
    match global.get(&key(type_value)) {
        Some(value) => {
            let raw = read_fixed(value, 4, field, FieldMap::Global)?;
            Ok(Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])))
        }
        None => Ok(None),
    }
}

/// Validate one input map into a [`V2Input`].
fn parse_input(map: &BTreeMap<raw::Key, Vec<u8>>, index: usize) -> Result<V2Input, V2Error> {
    let map_name = FieldMap::Input(index);
    let previous_txid = match map.get(&key(INPUT_PREVIOUS_TXID)) {
        Some(value) => {
            let raw = read_fixed(value, 32, V2Field::PreviousTxid, map_name)?;
            Txid::from_byte_array(raw.try_into().expect("32 bytes checked above"))
        }
        None => return Err(V2Error::PreviousTxidMissing { input: index }),
    };
    let output_index = match map.get(&key(INPUT_OUTPUT_INDEX)) {
        Some(value) => {
            let raw = read_fixed(value, 4, V2Field::OutputIndex, map_name)?;
            u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
        }
        None => return Err(V2Error::OutputIndexMissing { input: index }),
    };
    let sequence = optional_field(map, INPUT_SEQUENCE, V2Field::Sequence, map_name)?;
    let required_time_locktime = optional_field(
        map,
        INPUT_REQUIRED_TIME_LOCKTIME,
        V2Field::RequiredTimeLocktime,
        map_name,
    )?;
    if let Some(value) = required_time_locktime.filter(|value| *value < 500_000_000) {
        return Err(V2Error::TimeLocktimeTooSmall {
            input: index,
            value,
        });
    }
    let required_height_locktime = optional_field(
        map,
        INPUT_REQUIRED_HEIGHT_LOCKTIME,
        V2Field::RequiredHeightLocktime,
        map_name,
    )?;
    if let Some(value) =
        required_height_locktime.filter(|value| *value == 0 || *value >= 500_000_000)
    {
        return Err(V2Error::HeightLocktimeOutOfRange {
            input: index,
            value,
        });
    }
    Ok(V2Input {
        previous_txid,
        output_index,
        sequence,
        required_time_locktime,
        required_height_locktime,
        unknown: unmodeled(
            map,
            &[
                INPUT_PREVIOUS_TXID,
                INPUT_OUTPUT_INDEX,
                INPUT_SEQUENCE,
                INPUT_REQUIRED_TIME_LOCKTIME,
                INPUT_REQUIRED_HEIGHT_LOCKTIME,
            ],
        ),
    })
}

/// Validate one output map into a [`V2Output`].
fn parse_output(map: &BTreeMap<raw::Key, Vec<u8>>, index: usize) -> Result<V2Output, V2Error> {
    let map_name = FieldMap::Output(index);
    let amount = match map.get(&key(OUTPUT_AMOUNT)) {
        Some(value) => {
            let raw = read_fixed(value, 8, V2Field::OutAmount, map_name)?;
            Amount::from_sat(u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]))
        }
        None => return Err(V2Error::AmountMissing { output: index }),
    };
    let script = match map.get(&key(OUTPUT_SCRIPT)) {
        Some(value) => ScriptBuf::from_bytes(value.clone()),
        None => return Err(V2Error::ScriptMissing { output: index }),
    };
    Ok(V2Output {
        amount,
        script,
        unknown: unmodeled(map, &[OUTPUT_AMOUNT, OUTPUT_SCRIPT]),
    })
}

/// Read an optional fixed-length u32 field from a per-item map.
fn optional_field(
    map: &BTreeMap<raw::Key, Vec<u8>>,
    type_value: u8,
    field: V2Field,
    map_name: FieldMap,
) -> Result<Option<u32>, V2Error> {
    match map.get(&key(type_value)) {
        Some(value) => {
            let raw = read_fixed(value, 4, field, map_name)?;
            Ok(Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])))
        }
        None => Ok(None),
    }
}

/// A modeled field's value must have exactly this length.
fn read_fixed(
    value: &[u8],
    expected: usize,
    field: V2Field,
    map: FieldMap,
) -> Result<&[u8], V2Error> {
    if value.len() != expected {
        return Err(V2Error::LengthMismatch {
            field,
            map,
            length: value.len(),
            expected,
        });
    }
    Ok(value)
}

/// The pairs whose type is not one of the modeled ones, preserved
/// verbatim. A pair carrying a modeled type WITH key data is not that
/// field (modeled fields have no key data), so it is preserved too and
/// the required-field check reports the field as absent.
fn unmodeled(map: &BTreeMap<raw::Key, Vec<u8>>, modeled: &[u8]) -> BTreeMap<raw::Key, Vec<u8>> {
    map.iter()
        .filter(|(key, _)| !modeled.contains(&key.type_value) || !key.key.is_empty())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// Serialize a [`V2Psbt`] back to the wire encoding, canonically (keys
/// sorted by type then key data; compact sizes in shortest form).
pub fn serialize(psbt: &V2Psbt) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x70, 0x73, 0x62, 0x74, 0xff]);
    let mut global: BTreeMap<raw::Key, Vec<u8>> = psbt.unknown.clone();
    global.insert(
        key(GLOBAL_TX_VERSION),
        psbt.tx_version.to_le_bytes().to_vec(),
    );
    if let Some(fallback_locktime) = psbt.fallback_locktime {
        global.insert(
            key(GLOBAL_FALLBACK_LOCKTIME),
            fallback_locktime.to_le_bytes().to_vec(),
        );
    }
    global.insert(key(GLOBAL_INPUT_COUNT), compact_size(psbt.inputs.len()));
    global.insert(key(GLOBAL_OUTPUT_COUNT), compact_size(psbt.outputs.len()));
    if let Some(tx_modifiable) = psbt.tx_modifiable {
        global.insert(key(GLOBAL_TX_MODIFIABLE), vec![tx_modifiable]);
    }
    global.insert(key(GLOBAL_VERSION), 2u32.to_le_bytes().to_vec());
    write_map(&mut out, &global);
    for input in &psbt.inputs {
        let mut map: BTreeMap<raw::Key, Vec<u8>> = input.unknown.clone();
        map.insert(
            key(INPUT_PREVIOUS_TXID),
            input.previous_txid.to_byte_array().to_vec(),
        );
        map.insert(
            key(INPUT_OUTPUT_INDEX),
            input.output_index.to_le_bytes().to_vec(),
        );
        if let Some(sequence) = input.sequence {
            map.insert(key(INPUT_SEQUENCE), sequence.to_le_bytes().to_vec());
        }
        if let Some(locktime) = input.required_time_locktime {
            map.insert(
                key(INPUT_REQUIRED_TIME_LOCKTIME),
                locktime.to_le_bytes().to_vec(),
            );
        }
        if let Some(locktime) = input.required_height_locktime {
            map.insert(
                key(INPUT_REQUIRED_HEIGHT_LOCKTIME),
                locktime.to_le_bytes().to_vec(),
            );
        }
        write_map(&mut out, &map);
    }
    for output in &psbt.outputs {
        let mut map: BTreeMap<raw::Key, Vec<u8>> = output.unknown.clone();
        map.insert(
            key(OUTPUT_AMOUNT),
            output.amount.to_sat().to_le_bytes().to_vec(),
        );
        map.insert(key(OUTPUT_SCRIPT), output.script.to_bytes());
        write_map(&mut out, &map);
    }
    out
}

/// Write one key-value map with its 0x00 terminator.
fn write_map(out: &mut Vec<u8>, map: &BTreeMap<raw::Key, Vec<u8>>) {
    for (key, value) in map {
        let mut key_bytes = compact_size(usize::from(key.type_value));
        key_bytes.extend_from_slice(&key.key);
        out.extend(compact_size(key_bytes.len()));
        out.extend(key_bytes);
        out.extend(compact_size(value.len()));
        out.extend_from_slice(value);
    }
    out.push(0x00);
}

/// A compact size in shortest form.
fn compact_size(value: usize) -> Vec<u8> {
    if value < 0xfd {
        vec![u8::try_from(value).expect("values below 0xfd fit one byte")]
    } else if value <= usize::from(u16::MAX) {
        let mut out = vec![0xfd];
        out.extend(
            u16::try_from(value)
                .expect("values below 2^16 fit two bytes")
                .to_le_bytes(),
        );
        out
    } else if value <= usize::try_from(u32::MAX).expect("2^32 fits usize on 64-bit targets") {
        let mut out = vec![0xfe];
        out.extend(
            u32::try_from(value)
                .expect("values below 2^32 fit four bytes")
                .to_le_bytes(),
        );
        out
    } else {
        let mut out = vec![0xff];
        let value = u64::try_from(value).expect("usize is at most 64 bits");
        out.extend(value.to_le_bytes());
        out
    }
}

/// A modeled key: the type with no key data.
fn key(type_value: u8) -> raw::Key {
    raw::Key {
        type_value,
        key: Vec::new(),
    }
}

/// A byte reader over the wire encoding.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Read the next map (a 0x00-terminated key-value sequence).
    fn read_map(&mut self) -> Result<BTreeMap<raw::Key, Vec<u8>>, V2Error> {
        let mut map = BTreeMap::new();
        loop {
            let key_length = self.read_varint()?;
            if key_length == 0 {
                return Ok(map);
            }
            let key_length = self.bounded(key_length)?;
            let key_start = self.pos;
            let key_bytes = self.take(key_length)?;
            let (type_value, key_data) = split_key_type(key_bytes, key_start)?;
            let value_length = self.read_varint()?;
            let value_length = self.bounded(value_length)?;
            let value = self.take(value_length)?.to_vec();
            let psbt_key = raw::Key {
                type_value,
                key: key_data.to_vec(),
            };
            if map.contains_key(&psbt_key) {
                return Err(V2Error::DuplicateKey { offset: self.pos });
            }
            map.insert(psbt_key, value);
        }
    }

    /// Read a compact-size varint.
    fn read_varint(&mut self) -> Result<u64, V2Error> {
        let first = self.take(1)?[0];
        match first {
            0xfd => {
                let bytes = self.take(2)?;
                Ok(u64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
            }
            0xfe => {
                let bytes = self.take(4)?;
                Ok(u64::from(u32::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])))
            }
            0xff => {
                let bytes = self.take(8)?;
                Ok(u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]))
            }
            small => Ok(u64::from(small)),
        }
    }

    /// A length the remaining bytes cannot satisfy is a truncation, not
    /// an allocation.
    fn bounded(&self, length: u64) -> Result<usize, V2Error> {
        usize::try_from(length).map_err(|_| V2Error::Truncated { offset: self.pos })
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], V2Error> {
        let end = match self.bytes.len().checked_sub(self.pos) {
            Some(remaining) if remaining >= length => self.pos + length,
            _ => return Err(V2Error::Truncated { offset: self.pos }),
        };
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

/// Split a raw key into its varint type and the remaining key data.
fn split_key_type(key_bytes: &[u8], offset: usize) -> Result<(u8, &[u8]), V2Error> {
    match key_bytes {
        [first] => Ok((*first, &[])),
        [first, rest @ ..] if *first < 0xfd => Ok((*first, rest)),
        // The key type is a compact size, but every defined type fits one
        // byte and the engine's raw key type is one byte wide; longer
        // forms only appear in undefined encodings, which are refused
        // instead of guessed at.
        _ => Err(V2Error::KeyTypeTooLarge { offset }),
    }
}

#[cfg(test)]
mod tests;
