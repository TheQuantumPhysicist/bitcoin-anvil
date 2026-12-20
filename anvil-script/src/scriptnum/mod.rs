//! Bitcoin script numbers (CScriptNum semantics).
//!
//! - Encoding is little-endian, sign-magnitude style: the top bit of the top
//!   byte is a sign flag, and a value whose magnitude byte would have that
//!   bit set gets an extra zero (or 0x80) byte appended.
//! - Zero encodes to the empty slice; there is no dedicated zero byte.
//! - Width is configurable because consensus sites differ: script arguments
//!   use 4 bytes (the default), OP_CLTV/OP_CSV checks accept 5.
//! - Values span i64 except i64::MIN, which the sign-bit format cannot
//!   express within 8 bytes; encoding it reports `TooWide`.
//! - Mirrors Bitcoin Core `CScriptNum::serialize` / `set_vch`
//!   (src/script/script.h); strict decode mirrors `fRequireMinimal`.

use thiserror::Error;

/// Default maximum encoded width, matching consensus script-number use.
pub const DEFAULT_MAX_WIDTH: usize = 4;

/// Largest width whose full encoded form can be decoded into i64.
pub const MAX_SUPPORTED_WIDTH: usize = 8;

/// Script-number encode/decode failures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScriptNumError {
    /// The minimal encoding is wider than the configured maximum.
    #[error("script number needs {width} bytes, maximum is {max_width}")]
    TooWide {
        /// Actual minimal encoded width in bytes.
        width: usize,
        /// Configured maximum width in bytes.
        max_width: usize,
    },
    /// The encoding skips the minimal form and strict decoding was required.
    #[error("non-minimally encoded script number")]
    NonMinimal,
    /// The configured width cap exceeds what can be decoded into i64.
    #[error("script number width cap {requested} exceeds the supported maximum {max}")]
    WidthCapTooLarge {
        /// Requested width cap in bytes.
        requested: usize,
        /// Largest supported width cap in bytes.
        max: usize,
    },
}

/// Decodes a script number from its byte encoding.
///
/// - `bytes`: the encoded number (little-endian, sign bit in the top byte).
/// - `max_width`: largest accepted width in bytes.
/// - `require_minimal`: when true, rejects encodings Core's MINIMALDATA rule
///   rejects (trailing zero bytes that a shorter encoding would express).
pub fn decode(
    bytes: &[u8],
    max_width: usize,
    require_minimal: bool,
) -> Result<i64, ScriptNumError> {
    if max_width > MAX_SUPPORTED_WIDTH {
        return Err(ScriptNumError::WidthCapTooLarge {
            requested: max_width,
            max: MAX_SUPPORTED_WIDTH,
        });
    }
    if bytes.len() > max_width {
        return Err(ScriptNumError::TooWide {
            width: bytes.len(),
            max_width,
        });
    }
    if require_minimal && is_nonminimal(bytes) {
        return Err(ScriptNumError::NonMinimal);
    }
    let Some(last) = bytes.last() else {
        return Ok(0);
    };
    let negative = last & 0x80 != 0;
    // Accumulate in u64: at most 8 bytes, so shifts stay below 64.
    let mut accumulated = 0u64;
    for (i, byte) in bytes.iter().enumerate() {
        accumulated |= u64::from(*byte) << (8 * i);
    }
    if negative {
        // The top byte's high bit is the sign flag, not magnitude; clear it.
        // The remainder is at most 63 bits, so it fits i64 and negation
        // cannot overflow.
        let magnitude = accumulated & !(1u64 << (8 * bytes.len() - 1));
        Ok(-i64::from_le_bytes(magnitude.to_le_bytes()))
    } else {
        // No sign bit, so bit 63 is clear and the pattern is a valid i64.
        Ok(i64::from_le_bytes(accumulated.to_le_bytes()))
    }
}

/// Core's non-minimal test: a trailing zero byte is only needed when the
/// preceding byte's sign bit is not already set. The empty encoding is
/// always minimal.
fn is_nonminimal(bytes: &[u8]) -> bool {
    let Some(last) = bytes.last() else {
        return false;
    };
    let prev_has_sign = bytes.len() > 1 && bytes[bytes.len() - 2] & 0x80 != 0;
    last & 0x7f == 0 && !prev_has_sign
}

/// Encodes a script number in minimal form.
///
/// - Zero encodes to the empty vector.
/// - The output is always the minimal encoding; nonminimal forms arise only
///   from upstream byte choices, never from this function.
pub fn encode(value: i64, max_width: usize) -> Result<Vec<u8>, ScriptNumError> {
    if max_width > MAX_SUPPORTED_WIDTH {
        return Err(ScriptNumError::WidthCapTooLarge {
            requested: max_width,
            max: MAX_SUPPORTED_WIDTH,
        });
    }
    let negative = value < 0;
    let magnitude = value.unsigned_abs();
    let magnitude_le = magnitude.to_le_bytes();
    // Shortest nonzero prefix of the little-endian bytes.
    let significant = magnitude_le
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    let mut out = Vec::with_capacity(significant + 1);
    out.extend_from_slice(&magnitude_le[..significant]);
    if significant == 0 {
        return Ok(out);
    }
    let top = out.len() - 1;
    if out[top] & 0x80 != 0 {
        // Magnitude reaches into the sign bit: extend by one byte so the
        // sign flag has room.
        out.push(if negative { 0x80 } else { 0x00 });
    } else if negative {
        out[top] |= 0x80;
    }
    if out.len() > max_width {
        return Err(ScriptNumError::TooWide {
            width: out.len(),
            max_width,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
