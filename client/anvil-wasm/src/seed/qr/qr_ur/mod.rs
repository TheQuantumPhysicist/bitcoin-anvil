//! The UR single-part body: Blockchain Commons bytewords in the
//! minimal style (two letters per byte: the word's first and last
//! letter), carrying a trailing CRC-32 (ISO-HDLC) checksum over the
//! data bytes. This is the encoding the reference signer's UR decoder
//! accepts for `ur:seed/<body>`.

use super::SeedQrRefusal;
use zeroize::Zeroizing;

/// The bytewords word list: 256 four-letter English words, one per
/// byte value, from the Blockchain Commons BY-2020-012 spec. Table
/// copied from the MIT/Apache-licensed `ur` crate 0.5.2's constants
/// (the reference implementation the reference signer links).
const WORDS: [&str; 256] = [
    "able", "acid", "also", "apex", "aqua", "arch", "atom", "aunt", "away", "axis", "back", "bald",
    "barn", "belt", "beta", "bias", "blue", "body", "brag", "brew", "bulb", "buzz", "calm", "cash",
    "cats", "chef", "city", "claw", "code", "cola", "cook", "cost", "crux", "curl", "cusp", "cyan",
    "dark", "data", "days", "deli", "dice", "diet", "door", "down", "draw", "drop", "drum", "dull",
    "duty", "each", "easy", "echo", "edge", "epic", "even", "exam", "exit", "eyes", "fact", "fair",
    "fern", "figs", "film", "fish", "fizz", "flap", "flew", "flux", "foxy", "free", "frog", "fuel",
    "fund", "gala", "game", "gear", "gems", "gift", "girl", "glow", "good", "gray", "grim", "guru",
    "gush", "gyro", "half", "hang", "hard", "hawk", "heat", "help", "high", "hill", "holy", "hope",
    "horn", "huts", "iced", "idea", "idle", "inch", "inky", "into", "iris", "iron", "item", "jade",
    "jazz", "join", "jolt", "jowl", "judo", "jugs", "jump", "junk", "jury", "keep", "keno", "kept",
    "keys", "kick", "kiln", "king", "kite", "kiwi", "knob", "lamb", "lava", "lazy", "leaf", "legs",
    "liar", "limp", "lion", "list", "logo", "loud", "love", "luau", "luck", "lung", "main", "many",
    "math", "maze", "memo", "menu", "meow", "mild", "mint", "miss", "monk", "nail", "navy", "need",
    "news", "next", "noon", "note", "numb", "obey", "oboe", "omit", "onyx", "open", "oval", "owls",
    "paid", "part", "peck", "play", "plus", "poem", "pool", "pose", "puff", "puma", "purr", "quad",
    "quiz", "race", "ramp", "real", "redo", "rich", "road", "rock", "roof", "ruby", "ruin", "runs",
    "rust", "safe", "saga", "scar", "sets", "silk", "skew", "slot", "soap", "solo", "song", "stub",
    "surf", "swan", "taco", "task", "taxi", "tent", "tied", "time", "tiny", "toil", "tomb", "toys",
    "trip", "tuna", "twin", "ugly", "undo", "unit", "urge", "user", "vast", "very", "veto", "vial",
    "vibe", "view", "visa", "void", "vows", "wall", "wand", "warm", "wasp", "wave", "waxy", "webs",
    "what", "when", "whiz", "wolf", "work", "yank", "yawn", "yell", "yoga", "yurt", "zaps", "zero",
    "zest", "zinc", "zone", "zoom",
];

/// The byte a minimal pair encodes: the pair must be exactly the
/// word's first and last letter. A linear scan over the 256-entry
/// table (the reference implementation builds a hash-indexed table;
/// the scan is trivial at these payload sizes and keeps no state).
fn byte_from_minimal(pair: &[u8]) -> Option<u8> {
    (0..=u8::MAX).find(|&byte| {
        let word = WORDS[usize::from(byte)].as_bytes();
        word.first() == pair.first() && word.last() == pair.last()
    })
}

/// CRC-32 (ISO-HDLC, the zip polynomial): the reflected bitwise form,
/// no table. The bytewords checksum's exact algorithm.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Decodes the UR body: 2-char minimal words, one byte each, the last
/// four bytes the CRC-32 of the data before them. The payload is
/// secret material; the buffer wipes on drop.
pub fn bytewords_minimal_decode(body: &str) -> Result<Zeroizing<Vec<u8>>, SeedQrRefusal> {
    if !body.is_ascii() {
        return Err(SeedQrRefusal::UrBody {
            detail: "the payload carries non-ASCII characters".to_owned(),
        });
    }
    if !body.len().is_multiple_of(2) {
        return Err(SeedQrRefusal::UrBody {
            detail: "the payload's length is odd (it must be 2-char words)".to_owned(),
        });
    }
    if body.len() < 10 {
        // One data byte plus the 4-byte checksum, two chars each.
        return Err(SeedQrRefusal::UrBody {
            detail: "the payload is too short to carry data and its checksum".to_owned(),
        });
    }
    let mut bytes = Vec::with_capacity(body.len() / 2);
    for pair in body.as_bytes().as_chunks::<2>().0 {
        let Some(byte) = byte_from_minimal(pair) else {
            return Err(SeedQrRefusal::UrBody {
                detail: format!(
                    "the pair {:?} is not a valid bytewords minimal word",
                    core::str::from_utf8(pair).unwrap_or_default()
                ),
            });
        };
        bytes.push(byte);
    }
    let (data, checksum) = bytes.split_at(bytes.len() - 4);
    if crc32(data).to_be_bytes() != checksum {
        return Err(SeedQrRefusal::UrBody {
            detail: "the payload's checksum does not validate".to_owned(),
        });
    }
    Ok(Zeroizing::new(data.to_vec()))
}

#[cfg(test)]
mod tests;
