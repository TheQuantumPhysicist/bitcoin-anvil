//! Script assembly: a token string in, a `ScriptBuf` out.
//!
//! - Token grammar, whitespace separated:
//!   - Opcode names as Bitcoin Core's GetOpName spells them, plus accepted
//!     aliases (`OP_DUP`, `OP_CLTV`, `OP_PUSHNUM_1`, `1negate`, ...).
//!   - Hex data pushes: `0x` followed by an even number of hex digits.
//!   - Decimal integers: optional `-`, then digits; encoded as script
//!     numbers (small values become `OP_0`/`OP_1NEGATE`/`OP_1`..`OP_16`
//!     in minimal mode).
//!   - Explicit push instructions: `OP_PUSHDATA1|2|4` followed by a hex
//!     token; the named form is used verbatim regardless of mode.
//! - Nonminimal mode (spec section 9: intentionally nonminimal pushes):
//!   integers become minimal script-number bytes under a direct push
//!   opcode (Core's `push_int_non_minimal` behavior), and hex data always
//!   uses the smallest OP_PUSHDATA form even when a direct push would fit.
//! - Minimal mode (default) uses bitcoin's own minimal encoders
//!   (`push_int`, `push_slice`) so no encoding logic is duplicated here.
//! - Bare hex (Core asm's spelling, no `0x`) is accepted for the 5-byte
//!   and larger pushes Core prints as hex. Core's decimals cap at 10
//!   digits (4 bytes), so longer pure-digit tokens parse as hex; the one
//!   remaining ambiguity is a 10-digit pure-digit token (a decimal push
//!   or 5 bytes of hex data), which this crate parses as a decimal.

use crate::opcode::{PushFormError, parse_name, push_pushdata, pushdata_form};
use crate::scriptnum::{self, MAX_SUPPORTED_WIDTH, ScriptNumError};
use bitcoin::ScriptBuf;
use bitcoin::hex::FromHex;
use bitcoin::script::PushBytes;
use thiserror::Error;

/// Assembled scripts above this byte length are rejected.
///
/// - Resource bound for untrusted token input; far above consensus script
///   limits, so it never blocks legitimate laboratory use (spec section 9:
///   documented resource limits).
pub const MAX_SCRIPT_BYTES: usize = 100_000;

/// Assembly output mode.
///
/// - `Minimal`: small-integer opcodes and direct pushes; the encoding
///   Bitcoin Core's `CheckMinimalPush` accepts.
/// - `NonMinimal`: integers as script-number data pushes, data always via
///   OP_PUSHDATA; deliberately produces encodings the minimal rules reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsmMode {
    /// Minimal encodings (default).
    Minimal,
    /// Intentionally nonminimal encodings.
    NonMinimal,
}

/// Assembly failures, one variant per token-shape problem.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AsmError {
    /// Token is not a known opcode name.
    #[error("unknown opcode name: {name}")]
    UnknownOpcode {
        /// The offending token.
        name: String,
    },
    /// Token is neither hex, a number, nor an opcode name.
    #[error("unknown token: {token}")]
    UnknownToken {
        /// The offending token.
        token: String,
    },
    /// Hex token is malformed (bad character or odd length). An empty token is
    /// valid: it assembles to `OP_0` (pinned by the asm test).
    #[error("invalid hex data token: {token}")]
    BadHex {
        /// The offending token.
        token: String,
    },
    /// Token looks like a number but does not parse as i64.
    #[error("invalid numeric token: {token}")]
    BadNumber {
        /// The offending token.
        token: String,
    },
    /// Explicit OP_PUSHDATA appears without a hex data token after it.
    #[error("{opcode} requires a hex data token after it")]
    PushDataMissing {
        /// The push opcode that lacked its operand.
        opcode: String,
    },
    /// Explicit push form cannot carry that much data.
    #[error(transparent)]
    PushForm(#[from] PushFormError),
    /// Assembled script would exceed the crate's resource bound.
    #[error("assembled script is {len} bytes, maximum is {max}")]
    ScriptTooLong {
        /// Script length that triggered the bound.
        len: usize,
        /// Configured script bound in bytes.
        max: usize,
    },
    /// Script-number encoding failed (i64::MIN is unrepresentable).
    #[error(transparent)]
    ScriptNum(#[from] ScriptNumError),
}

/// Assembles a whitespace-separated token string into a script.
///
/// - Empty input assembles to the empty script.
/// - Hex data tokens assemble as exact bytes: minimal mode wraps them in
///   the minimal push encoding, nonminimal mode always uses OP_PUSHDATA.
pub fn assemble(tokens: &str, mode: AsmMode) -> Result<ScriptBuf, AsmError> {
    let mut parts: Vec<u8> = Vec::new();
    let mut tokens = tokens.split_whitespace();
    while let Some(token) = tokens.next() {
        match token_kind(token) {
            TokenKind::Hex(body) => {
                let data = decode_hex(body, token)?;
                push_data(&mut parts, &data, None, mode)?;
            }
            TokenKind::Number(text) => {
                let value = parse_i64(text, token)?;
                push_number(&mut parts, value, mode)?;
            }
            TokenKind::OpcodeName => push_named(&mut parts, token, &mut tokens)?,
        }
        bound_script(&parts)?;
    }
    Ok(ScriptBuf::from_bytes(parts))
}

/// Classification of one token by shape, decided without regex.
enum TokenKind<'a> {
    /// Hex body (after the `0x` prefix).
    Hex(&'a str),
    /// Decimal number text.
    Number(&'a str),
    /// Anything else is tried as an opcode name.
    OpcodeName,
}

fn token_kind(token: &str) -> TokenKind<'_> {
    if let Some(body) = token.strip_prefix("0x") {
        return TokenKind::Hex(body);
    }
    // Signed digit tokens are always decimals; bare hex never carries a
    // sign.
    if token.starts_with('-') {
        return TokenKind::Number(token);
    }
    if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
        // Core's asm prints a push as a decimal only when the data is at
        // most 4 bytes, so its decimals never exceed 10 digits. Longer
        // pure-digit runs can only be bare hex data.
        return if token.len() > MAX_DECIMAL_DIGITS {
            TokenKind::Hex(token)
        } else {
            TokenKind::Number(token)
        };
    }
    // Bare hex in Core asm's spelling (5+ bytes, even length).
    if is_bare_hex(token) {
        return TokenKind::Hex(token);
    }
    TokenKind::OpcodeName
}

/// Core's asm prints pushes of at most 4 bytes as decimals; the widest
/// decimal is 4294967295 (10 digits). Longer pure-digit tokens are hex.
const MAX_DECIMAL_DIGITS: usize = 10;

/// Shortest bare-hex data token accepted: 5 bytes, the point past which
/// Core's asm prints hex instead of decimal.
const MIN_BARE_HEX_BYTES: usize = 5;

/// Bare-hex shape: even length of at least 5 bytes, all hex digits.
fn is_bare_hex(token: &str) -> bool {
    token.len() >= 2 * MIN_BARE_HEX_BYTES
        && token.len().is_multiple_of(2)
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses a decimal i64, rejecting anything the shape predicate let through.
fn parse_i64(text: &str, token: &str) -> Result<i64, AsmError> {
    text.parse::<i64>().map_err(|_| AsmError::BadNumber {
        token: token.to_string(),
    })
}

/// Decodes a hex body into bytes; rejects odd length and non-hex digits.
fn decode_hex(body: &str, token: &str) -> Result<Vec<u8>, AsmError> {
    let bad = || AsmError::BadHex {
        token: token.to_string(),
    };
    // Bound the token before decoding so a huge token cannot allocate.
    if body.len() > 2 * MAX_SCRIPT_BYTES {
        return Err(AsmError::ScriptTooLong {
            len: body.len() / 2,
            max: MAX_SCRIPT_BYTES,
        });
    }
    if !body.len().is_multiple_of(2) || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    Vec::from_hex(body).map_err(|_| bad())
}

/// Appends one named-opcode instruction; OP_PUSHDATA forms consume the next
/// hex token as their payload.
fn push_named(
    parts: &mut Vec<u8>,
    token: &str,
    tokens: &mut dyn Iterator<Item = &str>,
) -> Result<(), AsmError> {
    let Some(byte) = parse_name(token) else {
        return Err(match token.starts_with("OP_") {
            true => AsmError::UnknownOpcode {
                name: token.to_string(),
            },
            false => AsmError::UnknownToken {
                token: token.to_string(),
            },
        });
    };
    if (0x4c..=0x4e).contains(&byte) {
        let missing = || AsmError::PushDataMissing {
            opcode: token.to_string(),
        };
        let operand = tokens.next().ok_or_else(missing)?;
        let data = match token_kind(operand) {
            TokenKind::Hex(body) => decode_hex(body, operand)?,
            TokenKind::Number(_) | TokenKind::OpcodeName => return Err(missing()),
        };
        push_pushdata(parts, &data, byte)?;
    } else {
        parts.push(byte);
    }
    Ok(())
}

/// Appends a decimal number in the requested mode.
///
/// - Minimal mode delegates to bitcoin's `push_int`, which picks
///   OP_0/OP_1NEGATE/OP_1..OP_16 or a minimal script-number push.
/// - Nonminimal mode always emits script-number bytes under a direct push
///   opcode, mirroring Core's `push_int_non_minimal`.
fn push_number(parts: &mut Vec<u8>, value: i64, mode: AsmMode) -> Result<(), AsmError> {
    match mode {
        AsmMode::Minimal => {
            if value == i64::MIN {
                // bitcoin's push_int cannot encode i64::MIN (its 9-byte form
                // does not round-trip), so reject it the same way `encode`
                // does rather than panicking downstream.
                return Err(ScriptNumError::TooWide {
                    width: 9,
                    max_width: MAX_SUPPORTED_WIDTH,
                }
                .into());
            }
            let script = ScriptBuf::builder().push_int(value).into_script();
            parts.extend_from_slice(script.as_bytes());
        }
        AsmMode::NonMinimal => {
            let encoded = scriptnum::encode(value, MAX_SUPPORTED_WIDTH)?;
            parts.push(direct_push_opcode(encoded.len()));
            parts.extend_from_slice(&encoded);
        }
    }
    Ok(())
}

/// Appends a data push.
///
/// - `force_form` pins the push opcode (explicit OP_PUSHDATA assembly);
///   without it, the mode chooses the encoding.
fn push_data(
    parts: &mut Vec<u8>,
    data: &[u8],
    force_form: Option<u8>,
    mode: AsmMode,
) -> Result<(), AsmError> {
    match force_form {
        Some(form) => push_pushdata(parts, data, form)?,
        None => match mode {
            AsmMode::Minimal => {
                let bytes: &PushBytes = data
                    .try_into()
                    .expect("hex tokens are bounded by MAX_SCRIPT_BYTES, far below the push limit");
                let mut script = ScriptBuf::new();
                script.push_slice(bytes);
                parts.extend_from_slice(script.as_bytes());
            }
            AsmMode::NonMinimal => push_pushdata(parts, data, pushdata_form(data.len()))?,
        },
    }
    Ok(())
}

/// The direct-push opcode byte carrying `len` bytes (0x01..=0x4b).
///
/// - Script numbers encode to at most 8 bytes, always inside direct-push
///   range; this is an invariant, not a fallible path.
fn direct_push_opcode(len: usize) -> u8 {
    u8::try_from(len).expect("script numbers encode to at most 8 bytes, inside 0x01..=0x4b")
}

/// Resource bound: keeps a malformed token stream from allocating an
/// unbounded script.
fn bound_script(parts: &[u8]) -> Result<(), AsmError> {
    if parts.len() > MAX_SCRIPT_BYTES {
        return Err(AsmError::ScriptTooLong {
            len: parts.len(),
            max: MAX_SCRIPT_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
