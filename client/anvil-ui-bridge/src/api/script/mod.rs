//! Script laboratory tools over `anvil-script`: Core-compatible
//! assembly, structured disassembly, and the canonical asm display.
//!
//! - The lab surfaces arbitrary scripts, including intentionally
//!   nonminimal pushes and truncated ones; truncation is reported data,
//!   never skipped (spec section 20).
//! - Item mirrors carry byte offsets and the raw opcode byte; the
//!   whole-script Core asm string comes from the engine's display path.

use crate::api::{BridgeError, widen};
use anvil_script::{AsmError, AsmMode, ScriptItem, assemble, disassemble, to_asm_string};
use bitcoin::ScriptBuf;
use bitcoin::hex::{DisplayHex, FromHex};
use strum::Display as StrumDisplay;

/// Mirror of the engine's `AsmMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, StrumDisplay)]
pub enum AsmModeFrb {
    /// Minimal encodings (default).
    Minimal,
    /// Intentionally nonminimal encodings.
    NonMinimal,
}

impl From<AsmModeFrb> for AsmMode {
    fn from(mode: AsmModeFrb) -> Self {
        match mode {
            AsmModeFrb::Minimal => Self::Minimal,
            AsmModeFrb::NonMinimal => Self::NonMinimal,
        }
    }
}

/// One parsed instruction, with its byte span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptItemFrb {
    /// Byte offset of the instruction's first byte within the script.
    pub offset: u64,
    /// Total bytes the instruction consumes.
    pub byte_len: u64,
    /// What the instruction is.
    pub payload: ItemPayloadFrb,
}

/// The content of one parsed instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemPayloadFrb {
    /// A non-push opcode.
    Opcode {
        /// The opcode byte.
        byte: u32,
        /// The Core asm name; absent for undefined opcode bytes (Core
        /// renders those as `[error]`).
        name: Option<String>,
    },
    /// A data push: the push encoding form and the bytes it pushes.
    Push {
        /// The push opcode byte (0x00..=0x4b direct or `OP_PUSHDATA` form).
        form_byte: u32,
        /// The bytes the instruction pushes, hex.
        data_hex: String,
    },
    /// A push whose data runs past the end of the script.
    Truncated {
        /// The push opcode whose data was cut short.
        form_byte: u32,
    },
}

/// Mirrors one item; `byte_len` fills separately (it needs the next
/// item's offset or the script end).
fn mirror_item(item: &ScriptItem<'_>) -> ScriptItemFrb {
    let payload = match &item.payload {
        anvil_script::ItemPayload::Opcode(opcode) => {
            let byte = opcode.to_u8();
            ItemPayloadFrb::Opcode {
                byte: u32::from(byte),
                name: anvil_script::display_name(byte).map(std::borrow::Cow::into_owned),
            }
        }
        anvil_script::ItemPayload::Push { opcode, data } => ItemPayloadFrb::Push {
            form_byte: u32::from(opcode.to_u8()),
            data_hex: data.as_hex().to_string(),
        },
        anvil_script::ItemPayload::Truncated { opcode } => ItemPayloadFrb::Truncated {
            form_byte: u32::from(opcode.to_u8()),
        },
    };
    ScriptItemFrb {
        offset: widen(item.offset),
        byte_len: 0,
        payload,
    }
}

/// A script's structured disassembly: the Core asm display beside the
/// byte-level item walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptDisassemblyFrb {
    /// Bitcoin Core-compatible asm display of the whole script.
    pub asm: String,
    /// Instructions in script order.
    pub items: Vec<ScriptItemFrb>,
}

/// Assembles a script from Core asm tokens (opcode names, hex data
/// tokens, decimal numbers).
pub fn script_assemble(asm: String, mode: AsmModeFrb) -> Result<String, BridgeError> {
    let script = assemble(&asm, mode.into()).map_err(BridgeError::rejected)?;
    Ok(script.as_bytes().as_hex().to_string())
}

/// Disassembles a script from hex into the asm display and the
/// structured item walk.
pub fn script_disassemble(script_hex: String) -> Result<ScriptDisassemblyFrb, BridgeError> {
    let raw = Vec::from_hex(&script_hex).map_err(BridgeError::rejected)?;
    let raw_len = widen(raw.len());
    let script = ScriptBuf::from_bytes(raw);
    let items = disassemble(&script);
    // The byte span of each item runs to the next item's offset (the
    // walk visits them in order); the last one runs to the script end.
    let mut mirrored: Vec<ScriptItemFrb> = items.iter().map(mirror_item).collect();
    for index in 0..mirrored.len().saturating_sub(1) {
        mirrored[index].byte_len = mirrored[index + 1].offset - mirrored[index].offset;
    }
    if let Some(last) = mirrored.last_mut() {
        last.byte_len = raw_len - last.offset;
    }
    Ok(ScriptDisassemblyFrb {
        asm: to_asm_string(&script),
        items: mirrored,
    })
}

/// Assembly failures surface as bridge errors verbatim.
impl From<AsmError> for BridgeError {
    fn from(error: AsmError) -> Self {
        Self::Rejected {
            detail: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests;
