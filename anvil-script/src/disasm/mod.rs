//! Script disassembly: structured items and Bitcoin Core asm display.
//!
//! - Structured items come from bitcoin's `Script::instructions()` (the
//!   non-minimal iterator), augmented with each instruction's byte offset,
//!   the raw push form, and Core's minimality verdict.
//! - `to_asm_string` reproduces Core's `ScriptToAsmStr`: pushes of at most
//!   4 bytes show as script numbers, longer pushes show as hex, undefined
//!   opcodes show as "[error]", and a truncated push ends the output.
//! - `reassemble` inverts `disassemble` byte-exactly, nonminimal encodings
//!   included, and refuses to silently drop a truncated tail.

use crate::opcode::{DIRECT_PUSH_MAX, PUSHDATA1_MAX, PUSHDATA2_MAX, display_name, push_pushdata};
use crate::scriptnum::{self, DEFAULT_MAX_WIDTH};
use bitcoin::hex::DisplayHex;
use bitcoin::opcodes::Opcode;
use bitcoin::script::Instruction;
use bitcoin::{Script, ScriptBuf};
use thiserror::Error;

/// One parsed instruction with its byte offset in the script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptItem<'a> {
    /// Byte offset of the instruction's first byte within the script.
    pub offset: usize,
    /// What the instruction is.
    pub payload: ItemPayload<'a>,
}

/// The content of one parsed instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemPayload<'a> {
    /// A non-push opcode.
    Opcode(Opcode),
    /// A data push: the push opcode byte (the encoding form) and the bytes
    /// it pushes.
    Push {
        /// The push opcode byte, e.g. OP_PUSHBYTES_20 or OP_PUSHDATA1.
        opcode: Opcode,
        /// The bytes the instruction pushes onto the stack.
        data: &'a [u8],
    },
    /// A push whose data runs past the end of the script; inspection of
    /// untrusted scripts must surface truncation, never skip it
    /// (spec section 20).
    Truncated {
        /// The push opcode whose data was cut short.
        opcode: Opcode,
    },
}

impl ScriptItem<'_> {
    /// The instruction's opcode byte; for pushes this is the push form.
    pub fn opcode(&self) -> Opcode {
        match self.payload {
            ItemPayload::Opcode(opcode) => opcode,
            ItemPayload::Push { opcode, data: _ } | ItemPayload::Truncated { opcode } => opcode,
        }
    }

    /// The pushed bytes, if this instruction is a data push.
    pub fn data(&self) -> Option<&[u8]> {
        match self.payload {
            ItemPayload::Push { opcode: _, data } => Some(data),
            ItemPayload::Opcode(_) | ItemPayload::Truncated { opcode: _ } => None,
        }
    }

    /// Whether the push encoding is minimal per Core's `CheckMinimalPush`.
    ///
    /// None for non-push opcodes and truncated pushes, which are not data
    /// pushes and so have no push encoding to judge.
    pub fn is_minimal(&self) -> Option<bool> {
        match self.payload {
            ItemPayload::Push { opcode, data } => Some(is_minimal_push(opcode.to_u8(), data)),
            ItemPayload::Opcode(_) | ItemPayload::Truncated { opcode: _ } => None,
        }
    }
}

/// Reassembly failures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DisasmError {
    /// The item cannot come from `disassemble` (form/length inconsistent),
    /// so reemitting it byte-exactly is impossible.
    #[error("script item is inconsistent with its push form")]
    InvalidItem,
    /// The item marks a truncated push; its missing data cannot be restored.
    #[error("cannot reassemble a script with a truncated push")]
    Truncated,
}

/// Walks a script into structured items.
///
/// - Offsets are tracked by the byte length each instruction consumes, so
///   `item.offset` indexes `script.as_bytes()` exactly.
pub fn disassemble(script: &Script) -> Vec<ScriptItem<'_>> {
    let bytes = script.as_bytes();
    let mut items = Vec::new();
    let mut offset = 0usize;
    for step in script.instructions() {
        match step {
            Ok(Instruction::Op(opcode)) => {
                items.push(ScriptItem {
                    offset,
                    payload: ItemPayload::Opcode(opcode),
                });
                offset += 1;
            }
            Ok(Instruction::PushBytes(data)) => {
                // The push form is the byte at the instruction's own offset.
                let form = bytes[offset];
                items.push(ScriptItem {
                    offset,
                    payload: ItemPayload::Push {
                        opcode: Opcode::from(form),
                        data: data.as_bytes(),
                    },
                });
                offset += push_total_len(form, data.as_bytes().len());
            }
            Err(_) => {
                // On the non-minimal iterator the only failure is a push
                // whose data runs past the end; new upstream variants would
                // equally mark truncation at this offset.
                items.push(ScriptItem {
                    offset,
                    payload: ItemPayload::Truncated {
                        opcode: Opcode::from(bytes[offset]),
                    },
                });
                break;
            }
        }
    }
    items
}

/// Total script bytes a push instruction with this form and data consumes.
fn push_total_len(form: u8, data_len: usize) -> usize {
    match form {
        0x4c => 2 + data_len,
        0x4d => 3 + data_len,
        0x4e => 5 + data_len,
        // Direct push (or OP_PUSHBYTES_0): one opcode byte plus data.
        _ => 1 + data_len,
    }
}

/// Core's `CheckMinimalPush`: would `push_slice`/`push_int` have emitted
/// this exact encoding?
///
/// Shared with the execution trace (the other consumer of the assembler's
/// model), hence parent-scoped visibility.
#[cfg_attr(
    samlinter,
    expect(
        matches_macro,
        reason = "&[u8] is open-ended raw input; the slice wildcard absorbs every non-single-byte shape"
    )
)]
pub fn is_minimal_push(form: u8, data: &[u8]) -> bool {
    match form {
        0x00 => data.is_empty(),
        // Direct push: minimal unless a small-number opcode would express
        // the same value.
        0x01..=0x4b => data.len() == usize::from(form) && !matches!(data, [1..=16 | 0x81]),
        0x4c => data.len() > DIRECT_PUSH_MAX,
        0x4d => data.len() > PUSHDATA1_MAX,
        0x4e => data.len() > PUSHDATA2_MAX,
        // Non-push bytes never reach this check: the parser reports them as
        // Opcode items, not pushes.
        _ => false,
    }
}

/// Rebuilds a script from structured items, byte-identical to the original.
///
/// - Nonminimal push encodings survive because the item carries the push
///   form the original used.
pub fn reassemble(items: &[ScriptItem<'_>]) -> Result<ScriptBuf, DisasmError> {
    let mut parts: Vec<u8> = Vec::new();
    for item in items {
        match item.payload {
            ItemPayload::Opcode(opcode) => parts.push(opcode.to_u8()),
            ItemPayload::Push { opcode, data } => emit_push(&mut parts, opcode.to_u8(), data)?,
            ItemPayload::Truncated { opcode: _ } => return Err(DisasmError::Truncated),
        }
    }
    Ok(ScriptBuf::from_bytes(parts))
}

/// Emits one push instruction in its original encoding, validating that the
/// data length is consistent with the form.
fn emit_push(parts: &mut Vec<u8>, form: u8, data: &[u8]) -> Result<(), DisasmError> {
    match form {
        0x00 => {
            if !data.is_empty() {
                return Err(DisasmError::InvalidItem);
            }
            parts.push(0x00);
        }
        0x01..=0x4b => {
            if data.len() != usize::from(form) {
                return Err(DisasmError::InvalidItem);
            }
            parts.push(form);
            parts.extend_from_slice(data);
        }
        0x4c..=0x4e => {
            push_pushdata(parts, data, form).map_err(|_| DisasmError::InvalidItem)?;
        }
        // Push items always originate from disassemble, whose push forms are
        // 0x00..=0x4e; this arm only absorbs fabricated items.
        _ => return Err(DisasmError::InvalidItem),
    }
    Ok(())
}

/// Bitcoin Core's asm display (`ScriptToAsmStr`, sighash decoding aside).
///
/// - Pushes of at most 4 bytes show as script numbers (nonminimal decode
///   allowed, like Core's `CScriptNum(vch, false)`), longer pushes as hex.
/// - A truncated push appends "[error]" and ends the output, like Core's
///   failed `GetOp`; undefined opcode bytes show "[error]" inline.
pub fn to_asm_string(script: &Script) -> String {
    let mut out = String::new();
    for item in disassemble(script) {
        if !out.is_empty() {
            out.push(' ');
        }
        match item.payload {
            ItemPayload::Opcode(opcode) => match display_name(opcode.to_u8()) {
                Some(name) => out.push_str(&name),
                None => out.push_str("[error]"),
            },
            ItemPayload::Push { opcode: _, data } => {
                if data.len() <= DEFAULT_MAX_WIDTH {
                    // Core formats pushes up to 4 bytes as script numbers;
                    // such a decode cannot fail (width is within the cap).
                    let value = scriptnum::decode(data, DEFAULT_MAX_WIDTH, false)
                        .expect("asm displays at most 4-byte pushes, which decode always accepts");
                    out.push_str(&value.to_string());
                } else {
                    out.push_str(&data.as_hex().to_string());
                }
            }
            ItemPayload::Truncated { opcode: _ } => {
                out.push_str("[error]");
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
