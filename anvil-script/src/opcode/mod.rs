//! Opcode-name table shared by the assembler and the disassembler.
//!
//! - `bitcoin::opcodes::all` constants exist but carry rust-bitcoin names
//!   (`OP_PUSHNUM_1`, `OP_CLTV`, `OP_RETURN_187`), not the names Bitcoin
//!   Core's asm display and GetOpName use.
//! - `Opcode` is a struct, not an enum, so strum's `EnumIter` cannot apply;
//!   a const table is the sanctioned alternative.

use std::borrow::Cow;

use bitcoin::opcodes::all::{OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};
use thiserror::Error;

/// Canonical Bitcoin Core names, ordered by opcode byte so the first match
/// in a byte lookup is the canonical name (alias rows come after).
const NAMES: &[(u8, &str)] = &[
    (0x00, "OP_0"),
    (0x4c, "OP_PUSHDATA1"),
    (0x4d, "OP_PUSHDATA2"),
    (0x4e, "OP_PUSHDATA4"),
    (0x4f, "OP_1NEGATE"),
    (0x50, "OP_RESERVED"),
    (0x51, "OP_1"),
    (0x52, "OP_2"),
    (0x53, "OP_3"),
    (0x54, "OP_4"),
    (0x55, "OP_5"),
    (0x56, "OP_6"),
    (0x57, "OP_7"),
    (0x58, "OP_8"),
    (0x59, "OP_9"),
    (0x5a, "OP_10"),
    (0x5b, "OP_11"),
    (0x5c, "OP_12"),
    (0x5d, "OP_13"),
    (0x5e, "OP_14"),
    (0x5f, "OP_15"),
    (0x60, "OP_16"),
    (0x61, "OP_NOP"),
    (0x62, "OP_VER"),
    (0x63, "OP_IF"),
    (0x64, "OP_NOTIF"),
    (0x65, "OP_VERIF"),
    (0x66, "OP_VERNOTIF"),
    (0x67, "OP_ELSE"),
    (0x68, "OP_ENDIF"),
    (0x69, "OP_VERIFY"),
    (0x6a, "OP_RETURN"),
    (0x6b, "OP_TOALTSTACK"),
    (0x6c, "OP_FROMALTSTACK"),
    (0x6d, "OP_2DROP"),
    (0x6e, "OP_2DUP"),
    (0x6f, "OP_3DUP"),
    (0x70, "OP_2OVER"),
    (0x71, "OP_2ROT"),
    (0x72, "OP_2SWAP"),
    (0x73, "OP_IFDUP"),
    (0x74, "OP_DEPTH"),
    (0x75, "OP_DROP"),
    (0x76, "OP_DUP"),
    (0x77, "OP_NIP"),
    (0x78, "OP_OVER"),
    (0x79, "OP_PICK"),
    (0x7a, "OP_ROLL"),
    (0x7b, "OP_ROT"),
    (0x7c, "OP_SWAP"),
    (0x7d, "OP_TUCK"),
    (0x7e, "OP_CAT"),
    (0x7f, "OP_SUBSTR"),
    (0x80, "OP_LEFT"),
    (0x81, "OP_RIGHT"),
    (0x82, "OP_SIZE"),
    (0x83, "OP_INVERT"),
    (0x84, "OP_AND"),
    (0x85, "OP_OR"),
    (0x86, "OP_XOR"),
    (0x87, "OP_EQUAL"),
    (0x88, "OP_EQUALVERIFY"),
    (0x89, "OP_RESERVED1"),
    (0x8a, "OP_RESERVED2"),
    (0x8b, "OP_1ADD"),
    (0x8c, "OP_1SUB"),
    (0x8d, "OP_2MUL"),
    (0x8e, "OP_2DIV"),
    (0x8f, "OP_NEGATE"),
    (0x90, "OP_ABS"),
    (0x91, "OP_NOT"),
    (0x92, "OP_0NOTEQUAL"),
    (0x93, "OP_ADD"),
    (0x94, "OP_SUB"),
    (0x95, "OP_MUL"),
    (0x96, "OP_DIV"),
    (0x97, "OP_MOD"),
    (0x98, "OP_LSHIFT"),
    (0x99, "OP_RSHIFT"),
    (0x9a, "OP_BOOLAND"),
    (0x9b, "OP_BOOLOR"),
    (0x9c, "OP_NUMEQUAL"),
    (0x9d, "OP_NUMEQUALVERIFY"),
    (0x9e, "OP_NUMNOTEQUAL"),
    (0x9f, "OP_LESSTHAN"),
    (0xa0, "OP_GREATERTHAN"),
    (0xa1, "OP_LESSTHANOREQUAL"),
    (0xa2, "OP_GREATERTHANOREQUAL"),
    (0xa3, "OP_MIN"),
    (0xa4, "OP_MAX"),
    (0xa5, "OP_WITHIN"),
    (0xa6, "OP_RIPEMD160"),
    (0xa7, "OP_SHA1"),
    (0xa8, "OP_SHA256"),
    (0xa9, "OP_HASH160"),
    (0xaa, "OP_HASH256"),
    (0xab, "OP_CODESEPARATOR"),
    (0xac, "OP_CHECKSIG"),
    (0xad, "OP_CHECKSIGVERIFY"),
    (0xae, "OP_CHECKMULTISIG"),
    (0xaf, "OP_CHECKMULTISIGVERIFY"),
    (0xb0, "OP_NOP1"),
    (0xb1, "OP_CHECKLOCKTIMEVERIFY"),
    (0xb2, "OP_CHECKSEQUENCEVERIFY"),
    (0xb3, "OP_NOP4"),
    (0xb4, "OP_NOP5"),
    (0xb5, "OP_NOP6"),
    (0xb6, "OP_NOP7"),
    (0xb7, "OP_NOP8"),
    (0xb8, "OP_NOP9"),
    (0xb9, "OP_NOP10"),
    (0xba, "OP_CHECKSIGADD"),
    (0xff, "OP_INVALIDOPCODE"),
    // Alias rows: accepted at assembly, never shown in asm display
    // because the canonical row above wins the byte lookup.
    (0x00, "OP_FALSE"),
    (0x51, "OP_TRUE"),
    (0x4f, "OP_PUSHNUM_NEG1"),
    (0x51, "OP_PUSHNUM_1"),
    (0x52, "OP_PUSHNUM_2"),
    (0x53, "OP_PUSHNUM_3"),
    (0x54, "OP_PUSHNUM_4"),
    (0x55, "OP_PUSHNUM_5"),
    (0x56, "OP_PUSHNUM_6"),
    (0x57, "OP_PUSHNUM_7"),
    (0x58, "OP_PUSHNUM_8"),
    (0x59, "OP_PUSHNUM_9"),
    (0x5a, "OP_PUSHNUM_10"),
    (0x5b, "OP_PUSHNUM_11"),
    (0x5c, "OP_PUSHNUM_12"),
    (0x5d, "OP_PUSHNUM_13"),
    (0x5e, "OP_PUSHNUM_14"),
    (0x5f, "OP_PUSHNUM_15"),
    (0x60, "OP_PUSHNUM_16"),
    (0xb1, "OP_CLTV"),
    (0xb1, "OP_NOP2"),
    (0xb2, "OP_CSV"),
    (0xb2, "OP_NOP3"),
    // Bitcoin Core's asm spelling of OP_1NEGATE (GetOpName).
    (0x4f, "1negate"),
];

/// Largest data size encodable as a direct push opcode (OP_PUSHBYTES_75).
pub const DIRECT_PUSH_MAX: usize = 75;
/// Largest data size encodable as OP_PUSHDATA1.
pub const PUSHDATA1_MAX: usize = 255;
/// Largest data size encodable as OP_PUSHDATA2.
pub const PUSHDATA2_MAX: usize = 65_535;

/// Push-form selection failures for reassembly and assembly.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PushFormError {
    /// The data does not fit the requested push form's length prefix.
    #[error("{form} cannot carry {len} bytes, maximum is {max}")]
    DataTooLong {
        /// The push form, as its opcode name.
        form: &'static str,
        /// Requested data length in bytes.
        len: usize,
        /// Data length capacity of the form in bytes.
        max: usize,
    },
    /// The byte is not a push opcode (0x00..=0x4e).
    #[error("byte {byte:#04x} is not a push opcode")]
    NotAPush {
        /// The offending byte.
        byte: u8,
    },
}

/// Smallest OP_PUSHDATA form that carries `len` bytes, even when a direct
/// push would fit (that is what makes the encoding nonminimal).
pub fn pushdata_form(len: usize) -> u8 {
    if len <= PUSHDATA1_MAX {
        OP_PUSHDATA1.to_u8()
    } else if len <= PUSHDATA2_MAX {
        OP_PUSHDATA2.to_u8()
    } else {
        OP_PUSHDATA4.to_u8()
    }
}

/// Emits one push instruction: the push opcode byte, its little-endian
/// length prefix (for OP_PUSHDATA forms), then the data.
///
/// - This is the single encoder for nonminimal and exact-form pushes; the
///   minimal encodings stay in bitcoin's `push_slice`/`push_int`.
pub fn push_pushdata(parts: &mut Vec<u8>, data: &[u8], form_byte: u8) -> Result<(), PushFormError> {
    match form_byte {
        0x4c => {
            let len = u8::try_from(data.len()).map_err(|_| PushFormError::DataTooLong {
                form: "OP_PUSHDATA1",
                len: data.len(),
                max: PUSHDATA1_MAX,
            })?;
            parts.push(OP_PUSHDATA1.to_u8());
            parts.push(len);
        }
        0x4d => {
            let len = u16::try_from(data.len()).map_err(|_| PushFormError::DataTooLong {
                form: "OP_PUSHDATA2",
                len: data.len(),
                max: PUSHDATA2_MAX,
            })?;
            parts.push(OP_PUSHDATA2.to_u8());
            parts.extend_from_slice(&len.to_le_bytes());
        }
        0x4e => {
            let len = u32::try_from(data.len()).map_err(|_| PushFormError::DataTooLong {
                form: "OP_PUSHDATA4",
                len: data.len(),
                max: 0xffff_ffff, // OP_PUSHDATA4's u32 length prefix
            })?;
            parts.push(OP_PUSHDATA4.to_u8());
            parts.extend_from_slice(&len.to_le_bytes());
        }
        // Callers pass only OP_PUSHDATA forms; a bare byte is a bug and
        // naming it beats emitting a wrong script.
        _ => return Err(PushFormError::NotAPush { byte: form_byte }),
    }
    parts.extend_from_slice(data);
    Ok(())
}

/// Resolves a Bitcoin Core opcode name (canonical or accepted alias) to its byte.
///
/// - Push-bytes opcode names (`OP_PUSHBYTES_1`..`OP_PUSHBYTES_75`) are not
///   accepted: data pushes are assembled from hex tokens, where the push
///   encoding is chosen by mode, not by name.
pub fn parse_name(name: &str) -> Option<u8> {
    NAMES
        .iter()
        .find(|entry| entry.1 == name)
        .map(|entry| entry.0)
}

/// Bitcoin Core asm-display name for a non-push opcode byte.
///
/// - Returns None for push opcode bytes (0x00..=0x4e): the disassembler
///   displays those through the data-push path, never by name.
/// - Returns None for 0xbb..=0xfe: Core has no names for them and Core's
///   asm display shows "[error]" for undefined opcodes.
pub fn display_name(byte: u8) -> Option<Cow<'static, str>> {
    match byte {
        0x00..=0x4e | 0xbb..=0xfe => None,
        // OP_1NEGATE: Core's GetOpName shows "1negate".
        0x4f => Some(Cow::Borrowed("1negate")),
        // OP_1..OP_16: Core shows the bare decimal number.
        0x51..=0x60 => Some(Cow::Owned((byte - 0x50).to_string())),
        _ => NAMES
            .iter()
            .find(|(b, _)| *b == byte)
            .map(|(_, n)| Cow::Borrowed(*n)),
    }
}

#[cfg(test)]
mod tests;
