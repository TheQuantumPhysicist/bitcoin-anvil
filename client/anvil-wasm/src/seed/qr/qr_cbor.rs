//! The `ur:seed` CBOR map: a definite or indefinite map whose key 1
//! carries the entropy as a byte string, key 2 an optional creation
//! date (a tag), keys 3 and 4 optional name and note strings, and
//! further keys protocol extensions. Only the entropy is consumed;
//! the other fields are read for stream sync and dropped, unknown
//! keys skipped whole (the reference signer's exact walk).

use super::SeedQrRefusal;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// The entropy the seed map carries (key 1), wiped with the buffer.
pub fn seed_entropy(cbor: &[u8]) -> Result<Zeroizing<Vec<u8>>, SeedQrRefusal> {
    let mut reader = Reader {
        data: cbor,
        position: 0,
        remaining_depth: 8,
        keys: BTreeSet::new(),
    };
    let entry_count = reader.map_len()?;
    let mut entropy = None;
    match entry_count {
        Some(count) => {
            for _ in 0..count {
                decode_entry(&mut reader, &mut entropy)?;
            }
        }
        None => loop {
            match reader.peek() {
                None => {
                    return Err(SeedQrRefusal::UrCbor {
                        detail: "the indefinite seed map is missing its break byte".to_owned(),
                    });
                }
                Some(0xff) => {
                    reader.next()?;
                    break;
                }
                Some(_) => decode_entry(&mut reader, &mut entropy)?,
            }
        },
    }
    if reader.peek().is_some() {
        return Err(SeedQrRefusal::UrCbor {
            detail: "trailing material after the seed map".to_owned(),
        });
    }
    entropy.ok_or(SeedQrRefusal::UrCbor {
        detail: "the seed map carries no entropy payload (key 1)".to_owned(),
    })
}

/// One map entry: the key and its typed value. Only the entropy
/// payload is consumed by the wallet; the other protocol fields are
/// read to stay in stream sync and then dropped.
fn decode_entry(
    reader: &mut Reader<'_>,
    entropy: &mut Option<Zeroizing<Vec<u8>>>,
) -> Result<(), SeedQrRefusal> {
    let key = reader.u32()?;
    if !reader.keys.insert(key) {
        return Err(SeedQrRefusal::UrCbor {
            detail: "a repeated key makes the seed map ambiguous".into(),
        });
    }
    match key {
        1 => *entropy = Some(reader.bytes()?),
        // The creation date rides a tag; read both, persist neither.
        2 => {
            reader.tag()?;
            reader.u32()?;
        }
        3 => {
            reader.str_text()?;
        }
        4 => {
            reader.str_text()?;
        }
        // The map keys are open-ended wire input, so a catch-all is
        // the only option: it absorbs every key outside the
        // protocol's 1..=4. The value is skipped whole (its shape is
        // unknown, its length is not guessable), which keeps the
        // walk in stream sync for the entries that follow.
        _ => reader.skip()?,
    }
    Ok(())
}

/// A minimal CBOR reader over one definite-or-indefinite seed map:
/// just enough of RFC 8949 to walk the map, with every failure a
/// typed [`SeedQrRefusal::UrCbor`].
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
    remaining_depth: u8,
    keys: BTreeSet<u32>,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.position).copied()
    }

    /// Reads one length: the 5-bit additional info when below 24,
    /// else the 1/2/4/8-byte big-endian form it selects.
    fn read_len(&mut self, additional: u8) -> Result<u64, SeedQrRefusal> {
        let extra = match additional {
            0..=23 => return Ok(u64::from(additional)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            other => {
                return Err(SeedQrRefusal::UrCbor {
                    detail: format!("the CBOR length code {other} is reserved"),
                });
            }
        };
        let mut value: u64 = 0;
        for _ in 0..extra {
            let byte = self.next()?;
            value = (value << 8) | u64::from(byte);
        }
        Ok(value)
    }

    fn next(&mut self) -> Result<u8, SeedQrRefusal> {
        let byte = self.peek().ok_or(SeedQrRefusal::UrCbor {
            detail: "the CBOR ends mid-item".to_owned(),
        })?;
        self.position += 1;
        Ok(byte)
    }

    /// The next item's major type and its argument (the length or
    /// value the additional info encodes). Both are u8: the major
    /// type is the byte's top 3 bits, the argument its low 5.
    fn major(&mut self) -> Result<(u8, u8), SeedQrRefusal> {
        let byte = self.next()?;
        Ok((byte >> 5, byte & 0x1f))
    }

    /// A non-negative integer that fits u32 (the map keys' shape):
    /// the additional info IS the value only below 24; larger values
    /// read their 1/2/4/8-byte extension.
    fn u32(&mut self) -> Result<u32, SeedQrRefusal> {
        let (major, additional) = self.major()?;
        if major != 0 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the map key is not a non-negative integer".to_owned(),
            });
        }
        let value = self.read_len(additional)?;
        u32::try_from(value).map_err(|_| SeedQrRefusal::UrCbor {
            detail: "the map key exceeds 32 bits".to_owned(),
        })
    }

    /// The map's entry count, `None` for an indefinite map.
    fn map_len(&mut self) -> Result<Option<u64>, SeedQrRefusal> {
        let (major, additional) = self.major()?;
        if major != 5 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the payload is not a CBOR map".to_owned(),
            });
        }
        if additional == 31 {
            return Ok(None);
        }
        self.read_len(additional).map(Some)
    }

    /// A byte string's contents (definite lengths only; the UR
    /// protocol's seed payload is a definite string).
    fn bytes(&mut self) -> Result<Zeroizing<Vec<u8>>, SeedQrRefusal> {
        let (major, additional) = self.major()?;
        if major != 2 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the entropy payload (key 1) is not a byte string".to_owned(),
            });
        }
        if additional == 31 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the entropy payload is an indefinite byte string".to_owned(),
            });
        }
        Ok(Zeroizing::new(
            self.take_string(major, additional)?.to_vec(),
        ))
    }

    fn take_string(&mut self, major: u8, additional: u8) -> Result<&'a [u8], SeedQrRefusal> {
        let past_end = || SeedQrRefusal::UrCbor {
            detail: if major == 2 {
                "the byte string runs past the payload's end"
            } else {
                "the text string runs past the payload's end"
            }
            .into(),
        };
        let len = usize::try_from(self.read_len(additional)?).map_err(|_| past_end())?;
        let end = self.position.checked_add(len).ok_or_else(past_end)?;
        let bytes = self.data.get(self.position..end).ok_or_else(past_end)?;
        if major == 2 && len > 128 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "a byte string exceeds 128 bytes".into(),
            });
        }
        if major == 3 && std::str::from_utf8(bytes).is_err() {
            return Err(SeedQrRefusal::UrCbor {
                detail: "a text string contains invalid UTF-8".into(),
            });
        }
        self.position = end;
        Ok(bytes)
    }

    /// A text string's contents (definite lengths only), dropped by
    /// the caller.
    fn str_text(&mut self) -> Result<(), SeedQrRefusal> {
        let (major, additional) = self.major()?;
        if major != 3 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the map's text field is not a text string".to_owned(),
            });
        }
        if additional == 31 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the text field is an indefinite string".to_owned(),
            });
        }
        self.take_string(major, additional)?;
        Ok(())
    }

    /// A tag: read and discarded (the creation date's wrapper).
    fn tag(&mut self) -> Result<(), SeedQrRefusal> {
        let (major, additional) = self.major()?;
        if major != 6 {
            return Err(SeedQrRefusal::UrCbor {
                detail: "the date field is not tagged".to_owned(),
            });
        }
        self.read_len(additional)?;
        Ok(())
    }

    /// Compare integer and string keys by value, not their length encoding.
    /// Refuse other key shapes rather than guessing semantic equality.
    fn extension_key(&mut self) -> Result<(u8, u64, &'a [u8]), SeedQrRefusal> {
        let (major, additional) = self.major()?;
        match major {
            0 | 1 => Ok((major, self.read_len(additional)?, &[])),
            2 | 3 => Ok((major, 0, self.take_string(major, additional)?)),
            // Other wire types include containers, tags and floating-point keys.
            _ => Err(SeedQrRefusal::UrCbor {
                detail: "an extension map key is not an integer or string".into(),
            }),
        }
    }

    /// Bound recursion through extension containers and tags, not sibling count.
    fn skip(&mut self) -> Result<(), SeedQrRefusal> {
        let (major, additional) = self.major()?;
        if (4..=6).contains(&major) {
            self.remaining_depth =
                self.remaining_depth
                    .checked_sub(1)
                    .ok_or_else(|| SeedQrRefusal::UrCbor {
                        detail: "CBOR nesting exceeds 8 levels".into(),
                    })?;
        }
        match major {
            0 | 1 => {
                self.read_len(additional)?;
            }
            2 | 3 => {
                if additional == 31 {
                    return Err(SeedQrRefusal::UrCbor {
                        detail: "an indefinite string cannot be skipped".to_owned(),
                    });
                }
                self.take_string(major, additional)?;
            }
            4 => {
                if additional == 31 {
                    return Err(SeedQrRefusal::UrCbor {
                        detail: "an indefinite array cannot be skipped".to_owned(),
                    });
                }
                let count = self.read_len(additional)?;
                for _ in 0..count {
                    self.skip()?;
                }
            }
            5 => {
                if additional == 31 {
                    return Err(SeedQrRefusal::UrCbor {
                        detail: "an indefinite map cannot be skipped".to_owned(),
                    });
                }
                let count = self.read_len(additional)?;
                let mut keys = BTreeSet::new();
                for _ in 0..count {
                    let key = self.extension_key()?;
                    if !keys.insert(key) {
                        return Err(SeedQrRefusal::UrCbor {
                            detail: "a repeated key makes the seed map ambiguous".into(),
                        });
                    }
                    self.skip()?;
                }
            }
            6 => {
                self.read_len(additional)?;
                self.skip()?;
            }
            7 => match additional {
                // Simple values without payload (false/true/null and
                // the two-value no-op form) end with the header byte.
                20..=23 => {}
                24 => {
                    if self.next()? < 32 {
                        return Err(SeedQrRefusal::UrCbor {
                            detail: "a two-byte simple value must be at least 32".into(),
                        });
                    }
                }
                25 => {
                    for _ in 0..2 {
                        self.next()?;
                    }
                }
                26 => {
                    for _ in 0..4 {
                        self.next()?;
                    }
                }
                27 => {
                    for _ in 0..8 {
                        self.next()?;
                    }
                }
                other => {
                    return Err(SeedQrRefusal::UrCbor {
                        detail: format!("the simple value's code {other} is reserved"),
                    });
                }
            },
            other => {
                return Err(SeedQrRefusal::UrCbor {
                    detail: format!("the CBOR major type {other} is not defined"),
                });
            }
        }
        if (4..=6).contains(&major) {
            self.remaining_depth += 1;
        }
        Ok(())
    }
}
