//! Internal base64 codec (standard alphabet, strict padding).
//!
//! - Exists because the workspace pins `bitcoin` without the `base64`
//!   feature and adding a dependency needs review; the algorithm is not
//!   cryptographic, but it is still fully table-driven and tested against
//!   the BIP 174 vectors, which cross-check decode against the engine's own
//!   hex bytes.
//! - Decode tolerates ASCII whitespace anywhere (newlines are common in
//!   exported PSBTs); every other non-alphabet byte is an error.

use std::fmt;

/// Standard base64 alphabet, index order.
const ALPHABET: [char; 64] = [
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S',
    'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l',
    'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4',
    '5', '6', '7', '8', '9', '+', '/',
];

/// The 6-bit value of a base64 byte, or 255 outside the alphabet. Pure
/// byte-class arithmetic, so it is const and needs no 256-entry table.
const fn digit_value(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 255,
    }
}

/// Base64 decode failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base64Error {
    /// A byte outside the standard alphabet (after whitespace stripping).
    InvalidChar {
        /// Byte offset into the original input.
        offset: usize,
        /// The offending byte.
        byte: u8,
    },
    /// After stripping whitespace the length is not a multiple of 4.
    InvalidLength {
        /// Length of the stripped input.
        len: usize,
    },
    /// A pad byte appeared somewhere other than the trailing one or two
    /// positions of the final group.
    MisplacedPadding {
        /// Byte offset into the original input.
        offset: usize,
    },
    /// The final padded group carries set bits in the positions the
    /// padding discards (a `Zh==`-style encoding of a byte whose
    /// canonical form is `Zg==`); the decoded length cannot represent
    /// them, so the encoding is not canonical.
    NonCanonicalTrailingBits {
        /// Byte offset of the final group's first character into the
        /// original input.
        offset: usize,
    },
}

impl fmt::Display for Base64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Base64Error::InvalidChar { offset, byte } => {
                write!(f, "invalid base64 byte {:#04x} at offset {}", byte, offset)
            }
            Base64Error::InvalidLength { len } => {
                write!(f, "base64 length {} is not a multiple of 4", len)
            }
            Base64Error::MisplacedPadding { offset } => {
                write!(f, "base64 padding byte at non-final offset {}", offset)
            }
            Base64Error::NonCanonicalTrailingBits { offset } => {
                write!(
                    f,
                    "non-canonical padding bits in the final base64 group at offset {}",
                    offset
                )
            }
        }
    }
}

impl std::error::Error for Base64Error {}

#[cfg_attr(
    samlinter,
    expect(
        matches_macro,
        reason = "u8 is open-ended raw input; the wildcard absorbs the 250 non-whitespace byte values"
    )
)]
fn is_ws(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c')
}

/// Decode standard-alphabet base64, ignoring ASCII whitespace.
pub fn decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    let bytes = input.as_bytes();
    // Significant (non-whitespace) bytes with their original offsets, so
    // errors point into the caller's string.
    let mut significant: Vec<(usize, u8)> = Vec::with_capacity(bytes.len());
    for (offset, &byte) in bytes.iter().enumerate() {
        if !is_ws(byte) {
            significant.push((offset, byte));
        }
    }
    let len = significant.len();
    if !len.is_multiple_of(4) {
        return Err(Base64Error::InvalidLength { len });
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    // Padding is legal only in the trailing one or two positions of the
    // final group; that also pins the decoded length of the final group.
    let pad_count = match (significant[len - 2].1, significant[len - 1].1) {
        (b'=', b'=') => 2,
        (_, b'=') => 1,
        _ => 0,
    };
    for (i, &(offset, byte)) in significant.iter().enumerate() {
        let legal_pad = i + 1 == len || (i + 2 == len && pad_count == 2);
        if byte == b'=' && !legal_pad {
            return Err(Base64Error::MisplacedPadding { offset });
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(len / 4 * 3);
    for (gi, group) in significant.chunks(4).enumerate() {
        // Every slot shifts six bits; padding slots shift zeros (validated
        // to be trailing only), so the data bits always sit in the high
        // positions of the 24-bit group value.
        let mut acc: u32 = 0;
        for (ci, &(_, byte)) in group.iter().enumerate() {
            let digit = if byte == b'=' {
                0
            } else {
                let value = digit_value(byte);
                if value == 255 {
                    return Err(Base64Error::InvalidChar {
                        offset: significant[gi * 4 + ci].0,
                        byte,
                    });
                }
                value
            };
            acc = (acc << 6) | u32::from(digit);
        }
        let is_last_group = (gi + 1) * 4 == len;
        // Canonical form: the last data character's low `pad_count * 2`
        // bits are discarded when the 24-bit group truncates to whole
        // bytes, so they must be zero (`Zh==` would otherwise decode to
        // the same byte as `Zg==` while re-encoding differently).
        if is_last_group && pad_count > 0 {
            let discarded = acc >> (6 * pad_count);
            if discarded & ((1u32 << (2 * pad_count)) - 1) != 0 {
                return Err(Base64Error::NonCanonicalTrailingBits {
                    offset: significant[gi * 4].0,
                });
            }
        }
        let emit = if is_last_group { 3 - pad_count } else { 3 };
        // The high byte of the 32-bit accumulator is always empty: at most
        // 24 bits are ever shifted in, and the output bytes are the top
        // `emit` bytes of the low 24 bits.
        out.extend_from_slice(&acc.to_be_bytes()[1..1 + emit]);
    }
    Ok(out)
}

/// Encode to standard-alphabet base64 with padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |&b| usize::from(b));
        let b2 = chunk.get(2).map_or(0, |&b| usize::from(b));
        let acc = (b0 << 16) | (b1 << 8) | b2;
        // Masked to 6 bits each, so every index is within the alphabet.
        let indices = [
            (acc >> 18) & 63,
            (acc >> 12) & 63,
            (acc >> 6) & 63,
            acc & 63,
        ];
        out.push(ALPHABET[indices[0]]);
        out.push(ALPHABET[indices[1]]);
        if chunk.len() > 1 {
            out.push(ALPHABET[indices[2]]);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[indices[3]]);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests;
