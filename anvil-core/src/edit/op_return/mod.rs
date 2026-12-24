//! OP_RETURN output construction and the replay mark (spec sections 9 and 15).
//!
//! - One canonical construction: `op_return_output` builds the output and
//!   computes its warnings; the transaction-layer op and the PSBT-layer op
//!   (anvil-psbt) both append exactly that output, so the two layers can
//!   never disagree on the script encoding or on which warnings fire.
//! - The minimal-push form is the engine's: data up to 75 bytes rides a
//!   direct push, up to 255 bytes an `OP_PUSHDATA1` (81 data bytes make the
//!   84-byte script of the spec's motivating workflow).
//! - `replay_mark` is the named convenience path for replay prevention
//!   (spec section 15): the zero-value OP_RETURN append with the user's
//!   payload. A zero value is the only value a mark can carry without
//!   burning satoshis on an unspendable output.

use super::{EditError, EditOutcome, EditWarning, add_output};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};

/// OP_RETURN payload size standard relay policy accepts; larger payloads are
/// consensus-valid but non-standard to relay (spec section 9: surface the
/// fact, never refuse the knowledgeable user).
pub const OP_RETURN_STANDARD_PAYLOAD_MAX: usize = 80;

/// Largest payload of a single `OP_PUSHDATA1` push; the direct-push forms
/// below it are inside the useful range and larger payloads are refused.
pub const OP_RETURN_PUSH_MAX: usize = 255;

/// The documented default replay-mark payload: an ASCII domain tag plus zero
/// padding to 81 bytes, so a mark is recognizable on-chain and the script is
/// the motivating workflow's 84-byte minimally pushed form. The content is
/// arbitrary; the 81-byte length is what the chain-restriction effect keys
/// on, and that effect must be verified against the pinned reference node
/// before any replay-protection claim (DESIGN.md Chain profiles).
pub const REPLAY_MARK_DEFAULT_PAYLOAD: [u8; 81] = {
    let mut payload = [0u8; 81];
    let tag = b"bitcoin-anvil replay-mark v1";
    let mut index = 0;
    while index < tag.len() {
        payload[index] = tag[index];
        index += 1;
    }
    payload
};

/// The OP_RETURN output carrying `data` at `value`, with the warnings its
/// shape raises. Canonical construction shared by the transaction layer and
/// the PSBT layer, so warnings and encoding cannot drift apart.
pub fn op_return_output(
    data: &[u8],
    value: Amount,
) -> Result<(TxOut, Vec<EditWarning>), EditError> {
    if data.len() > OP_RETURN_PUSH_MAX {
        return Err(EditError::OpReturnDataTooLong {
            len: data.len(),
            max: OP_RETURN_PUSH_MAX,
        });
    }
    let mut warnings = Vec::new();
    if value != Amount::ZERO {
        // An OP_RETURN output is unspendable by consensus; a nonzero value
        // assigned to it is unrecoverable (spec section 9).
        warnings.push(EditWarning::NonzeroOpReturnValue);
    }
    if data.len() > OP_RETURN_STANDARD_PAYLOAD_MAX {
        warnings.push(EditWarning::NonstandardOpReturnPayload);
    }
    Ok((
        TxOut {
            value,
            script_pubkey: op_return_script(data),
        },
        warnings,
    ))
}

/// Add an OP_RETURN output carrying `data` with an explicit value. Appends
/// through the shared add-output op; the report carries the output-set
/// invalidations plus the shape warnings.
///
/// Pure function.
pub fn add_op_return_with_value(
    tx: &Transaction,
    data: &[u8],
    value: Amount,
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    let (output, warnings) = op_return_output(data, value)?;
    let mut outcome = add_output(tx, output, signed)?;
    outcome.report.warnings = warnings;
    Ok(outcome)
}

/// The replay-prevention mark: append the zero-value OP_RETURN carrying
/// `payload`. The canonical implementation behind both CLI surfaces
/// (`tx replay-mark` and `psbt edit replay-mark`).
///
/// Pure function.
pub fn replay_mark(
    tx: &Transaction,
    payload: &[u8],
    signed: &[usize],
) -> Result<EditOutcome, EditError> {
    add_op_return_with_value(tx, payload, Amount::ZERO, signed)
}

/// OP_RETURN followed by the minimal push of `data`. The engine's builder
/// picks the minimal push form by length, which is exactly the spec's
/// acceptance criterion.
fn op_return_script(data: &[u8]) -> ScriptBuf {
    use bitcoin::opcodes::all::OP_RETURN;
    use bitcoin::script::{Builder, PushBytesBuf};
    let mut buffer = PushBytesBuf::with_capacity(data.len());
    // The caller caps data at 255 bytes, far below the PushBytes limit.
    buffer
        .extend_from_slice(data)
        .expect("OP_RETURN data capped at 255 bytes before this call");
    Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(buffer)
        .into_script()
}

#[cfg(test)]
mod tests;
