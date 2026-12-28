//! Domain layer for offline transaction work, layered over `bitcoin 0.32`:
//! structured decode reports, byte-level structural views, layered validity
//! status, fee arithmetic with explicit unknowns, typed pure edit operations,
//! and field-level comparison.
//!
//! - Offline and keyless: no I/O, no secrets, no network code.
//! - `bitcoin::Transaction` is the transaction type; this crate adds the
//!   domain surface the engine lacks, never parallel primitives.
//! - Decoding is not validation: every layer that has and has not been checked
//!   is named by the types in [`validity`].
#![forbid(unsafe_code)]

mod compare;
mod decode;
mod edit;
mod fee;
mod raw;
mod serde_sats;
mod sighash;
mod structure;
mod validity;

pub use compare::{
    InputChanged, InputListDiff, OutputChanged, OutputListDiff, TransactionDiff, diff,
};
pub use decode::{
    DecodeError, DecodeReport, InputReport, OutputReport, ScriptClass, classify, decode,
    decode_hex, parse_tx,
};
pub use edit::sighash::{
    Commitment, CommitmentBreak, EditKind, InputSignatureReport, OutputEditShape, SigEra,
    SighashBase, SighashKind, SignatureReport, SignatureVerdict, input_signature_kinds,
    input_signatures, signature_verdicts,
};
pub use edit::{
    EditError, EditOutcome, EditReport, EditWarning, EditedField, InvalidatedInput,
    InvalidationReason, OP_RETURN_PUSH_MAX, OP_RETURN_STANDARD_PAYLOAD_MAX,
    REPLAY_MARK_DEFAULT_PAYLOAD, add_input, add_op_return_with_value, add_output, op_return_output,
    remove_input, remove_output, reorder_input, reorder_output, replace_input, replace_output,
    replay_mark, set_locktime, set_sequence, set_version,
};
pub use fee::{DustCheck, FeeError, FeeEstimate, FeeRate, fee, fee_rate, standardness_dust};
pub use raw::{Cursor, RawError, VarInt, VarIntForm, write_varint, write_varint_form};
pub use sighash::{
    ChangedCoverage, CommitmentChange, FieldCoverage, InvalidReason, NotVerifiableReason,
    SighashAlgorithm, SighashCoverage, SighashError, SighashExplanation, SighashMode,
    SignatureValidity, diff_coverage, explain, verify,
};
pub use structure::{
    ByteField, InputStructure, MarkerFlag, OutputStructure, StructureError, StructureReport,
    WitnessItemStructure, WitnessStackStructure, structure,
};
pub use validity::{
    ParseStatus, SignatureEvidence, SignatureLayer, SignatureStatus, SignatureUnknownReason,
    StructuralIssue, StructuralStatus, ValidityReport, validity, validity_hex,
};

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod test_util;
