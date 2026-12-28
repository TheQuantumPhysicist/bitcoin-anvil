//! PSBT v0 workbench layered over `bitcoin 0.32`'s `bitcoin::psbt` engine:
//! layered parsing (base64/hex/wire/semantic), full-field inspection with
//! missing-information reports, pure edit operations with signature-metadata
//! invalidation reports, unknown/proprietary field preservation, BIP 174
//! combine with conflict detection, finalization of supported script types,
//! and serialization helpers.
//!
//! - Offline and keyless: no I/O, no secrets, no network code.
//! - The engine's `Psbt` is the only PSBT type; this crate adds the domain
//!   surface the engine lacks (strict layer classification, typed edit
//!   reports, conflict-preserving combine, finalization), never parallel
//!   primitives.
//! - Unknown and proprietary fields are preserved by construction on every
//!   edit; malformed, duplicate, and conflicting data are errors, never
//!   silently picked or dropped (spec section 10).
#![forbid(unsafe_code)]

mod base64;
mod combine;
mod construct;
mod edit;
mod finalize;
mod inspect;
mod metadata;
mod parse;
mod roundtrip;
mod signatures;
mod v2;

pub use anvil_core::EditWarning;
pub use combine::{CombineError, Conflict, ConflictingField, combine};
pub use construct::{CarryOutcome, ConstructError, carry_input_maps, from_unsigned_tx};
pub use edit::{
    EditError, InvalidatedSignature, PsbtEditOutcome, PsbtEditReport, SignatureMetadata, add_input,
    add_op_return, add_op_return_with_value, add_output, remove_input, remove_output, set_locktime,
    set_redeem_script, set_script_pubkey, set_sequence, set_value, set_witness_script,
};
pub use finalize::{
    BlockageReason, FinalizabilityReport, FinalizableStatus, FinalizeError, FinalizeOutcome,
    InputBlockage, InputStatus, finalizability, finalize,
};
pub use inspect::{
    GlobalReport, InputMissingReport, InputReport, InputType, InputWarning, InspectReport,
    MissingField, MissingReport, OutpointReport, OutputReport, ScriptReport, SighashReport,
    TaprootInputReport, TaprootOutputReport, UtxoReport, WitnessReport, inspect,
};
pub use metadata::{FieldSnapshot, RawField, preserved_on_untouched, snapshot};
pub use parse::{ParseError, parse_base64, parse_hex, parse_wire};
pub use roundtrip::{to_base64, to_hex};
pub use signatures::{
    PartialSignatureError, PartialSignatureOutcome, PartialSignatureWarning, set_partial_signature,
};
pub use v2::{
    FieldMap, V2Error, V2Field, V2Input, V2Output, V2Psbt, parse_base64 as parse_base64_v2,
    parse_hex as parse_hex_v2, parse_wire as parse_wire_v2, serialize as serialize_v2,
};

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod test_util;
