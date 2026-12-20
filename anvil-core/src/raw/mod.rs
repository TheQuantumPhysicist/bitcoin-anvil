//! Varint reader and writer over raw transaction bytes.
//!
//! - `Cursor` walks a byte slice recording offsets, the shape `structure`
//!   needs; it never panics on malformed input, it errors.
//! - Varint reads are lenient: a noncanonical encoding is reported as data
//!   (`VarInt::canonical` is `false`), not an error, so the structural view
//!   can note it.
//! - `write_varint` emits the canonical encoding; `write_varint_form` emits an
//!   explicit form so tests can build the noncanonical corpora that
//!   spec section 20 requires.

use serde::Serialize;
use thiserror::Error;

/// Error raised while walking raw transaction bytes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RawError {
    /// The walk ran past the end of the data.
    #[error("needed {needed} byte(s) at offset {offset}, data ends there")]
    TooShort {
        /// Offset where the missing field starts.
        offset: usize,
        /// Number of bytes the field needs.
        needed: usize,
    },
    /// The requested varint form cannot hold the value.
    #[error("varint form {form:?} cannot hold value {value}")]
    FormTooSmall {
        /// The value that was to be encoded.
        value: u64,
        /// The form that was requested.
        form: VarIntForm,
    },
    /// A varint value does not fit `usize` on this platform.
    #[error("varint value {value} at offset {offset} exceeds usize range")]
    VarIntTooLarge {
        /// Offset of the varint's first byte.
        offset: usize,
        /// The encoded value.
        value: u64,
    },
}

/// One varint as read: its value, byte position, encoded length, and whether
/// the encoding was the canonical minimal one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VarInt {
    /// The decoded value.
    pub value: u64,
    /// Offset of the first encoded byte.
    pub offset: usize,
    /// Number of encoded bytes (1, 3, 5, or 9).
    pub byte_len: usize,
    /// Whether the encoding is the minimal one for `value`.
    pub canonical: bool,
}

/// The four varint wire forms of Bitcoin's compact size encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::EnumIter, strum::Display)]
pub enum VarIntForm {
    /// One value byte, no marker; holds values below 0xfd.
    SingleByte,
    /// 0xfd marker plus u16 little-endian.
    TwoByte,
    /// 0xfe marker plus u32 little-endian.
    FourByte,
    /// 0xff marker plus u64 little-endian.
    EightByte,
}

impl VarIntForm {
    /// The minimal form that can hold `value` (the canonical choice).
    pub const fn minimal(value: u64) -> Self {
        if value < 0xfd {
            Self::SingleByte
        } else if value <= 0xffff {
            Self::TwoByte
        } else if value <= 0xffff_ffff {
            Self::FourByte
        } else {
            Self::EightByte
        }
    }

    /// Whether this form can hold `value` at all.
    pub const fn holds(self, value: u64) -> bool {
        match self {
            Self::SingleByte => value < 0xfd,
            Self::TwoByte => value <= 0xffff,
            Self::FourByte => value <= 0xffff_ffff,
            Self::EightByte => true,
        }
    }

    /// The marker byte preceding the value bytes, if the form has one.
    pub const fn marker(self) -> Option<u8> {
        match self {
            Self::SingleByte => None,
            Self::TwoByte => Some(0xfd),
            Self::FourByte => Some(0xfe),
            Self::EightByte => Some(0xff),
        }
    }

    /// Total encoded length including the marker byte: 1, 3, 5, or 9.
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::SingleByte => 1,
            Self::TwoByte => 3,
            Self::FourByte => 5,
            Self::EightByte => 9,
        }
    }
}

/// Minimal encoded length of `value` in bytes: 1, 3, 5, or 9.
pub const fn minimal_len(value: u64) -> usize {
    VarIntForm::minimal(value).encoded_len()
}

/// Append the canonical (minimal) varint encoding of `value`.
pub fn write_varint(out: &mut Vec<u8>, value: u64) {
    write_varint_form(out, value, VarIntForm::minimal(value))
        .expect("minimal form always holds its own value");
}

/// Append the encoding of `value` in the explicitly requested `form`.
///
/// Requesting a form smaller than the value needs is an error; requesting a
/// larger one is allowed and produces a noncanonical encoding.
pub fn write_varint_form(out: &mut Vec<u8>, value: u64, form: VarIntForm) -> Result<(), RawError> {
    if !form.holds(value) {
        return Err(RawError::FormTooSmall { value, form });
    }
    if let Some(marker) = form.marker() {
        out.push(marker);
    }
    match form {
        VarIntForm::SingleByte => {
            out.push(
                u8::try_from(value).expect("single-byte form holds values below 0xfd, within u8"),
            );
        }
        VarIntForm::TwoByte => {
            out.extend_from_slice(
                &u16::try_from(value)
                    .expect("two-byte form holds values up to 0xffff")
                    .to_le_bytes(),
            );
        }
        VarIntForm::FourByte => {
            out.extend_from_slice(
                &u32::try_from(value)
                    .expect("four-byte form holds values up to 0xffffffff")
                    .to_le_bytes(),
            );
        }
        VarIntForm::EightByte => out.extend_from_slice(&value.to_le_bytes()),
    }
    Ok(())
}

/// A positioned cursor over raw bytes: sequential reads that record where each
/// field starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor positioned at the first byte.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Current read offset.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Number of unread bytes.
    pub const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Read the next byte.
    pub fn read_u8(&mut self) -> Result<u8, RawError> {
        let offset = self.pos;
        match self.data.get(offset) {
            Some(byte) => {
                self.pos += 1;
                Ok(*byte)
            }
            None => Err(RawError::TooShort { offset, needed: 1 }),
        }
    }

    /// Read the next `N` bytes as a fixed array.
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], RawError> {
        let offset = self.pos;
        let end = self
            .pos
            .checked_add(N)
            .ok_or(RawError::TooShort { offset, needed: N })?;
        let slice = self
            .data
            .get(offset..end)
            .ok_or(RawError::TooShort { offset, needed: N })?;
        self.pos = end;
        // The range check above bounds the slice to exactly N bytes.
        Ok(slice
            .try_into()
            .expect("range of exactly N elements converts to [u8; N]"))
    }

    /// Borrow the next `len` bytes without copying.
    pub fn take(&mut self, len: usize) -> Result<&'a [u8], RawError> {
        let offset = self.pos;
        let end = self.pos.checked_add(len).ok_or(RawError::TooShort {
            offset,
            needed: len,
        })?;
        let slice = self.data.get(offset..end).ok_or(RawError::TooShort {
            offset,
            needed: len,
        })?;
        self.pos = end;
        Ok(slice)
    }

    /// Read one varint, recording its offset, length, and canonicality.
    pub fn read_varint(&mut self) -> Result<VarInt, RawError> {
        let offset = self.pos;
        let first = self.read_u8()?;
        let value = match first {
            0xfd => u64::from(u16::from_le_bytes(self.read_array()?)),
            0xfe => u64::from(u32::from_le_bytes(self.read_array()?)),
            0xff => u64::from_le_bytes(self.read_array()?),
            single => u64::from(single),
        };
        let byte_len = self.pos - offset;
        Ok(VarInt {
            value,
            offset,
            byte_len,
            canonical: byte_len == minimal_len(value),
        })
    }

    /// Look at the next byte without consuming it.
    pub fn peek_u8(&self) -> Result<u8, RawError> {
        match self.data.get(self.pos) {
            Some(byte) => Ok(*byte),
            None => Err(RawError::TooShort {
                offset: self.pos,
                needed: 1,
            }),
        }
    }
}

#[cfg(test)]
mod tests;
