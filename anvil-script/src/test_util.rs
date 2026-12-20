//! Shared test scaffolding: fresh-entropy seed fixture and random script
//! generators for the randomized test variants.

use bitcoin::ScriptBuf;
use bitcoin::opcodes::Opcode;
use bitcoin::opcodes::all::{OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};
use bitcoin::script::PushBytes;
use rstest::fixture;

use crate::scriptnum::{self, MAX_SUPPORTED_WIDTH};
use randomness::distributions::uniform::SampleRange;
use randomness::distributions::{Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream.
#[fixture]
pub fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Builds a deterministic RNG from the injected seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from an inclusive range.
pub fn random_range<T>(rng: &mut impl Rng, range: impl SampleRange<T>) -> T {
    range.sample_single(rng).unwrap()
}

/// Uniform random byte.
pub fn random_u8(rng: &mut impl Rng) -> u8 {
    StandardUniform.sample(rng)
}

/// Random data payload of `len` bytes.
pub fn random_bytes(rng: &mut impl Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| random_u8(rng)).collect()
}

/// Random non-push opcode byte (0x4f..=0xff; everything else is a push).
pub fn random_opcode_byte(rng: &mut impl Rng) -> u8 {
    random_range(rng, 0x4f..=0xff)
}

/// Random push opcode byte: OP_PUSHBYTES_0..75 direct forms and the three
/// OP_PUSHDATA forms.
pub fn random_push_form(rng: &mut impl Rng) -> u8 {
    match random_range(rng, 0..4) {
        0 => random_range(rng, 0x00u8..=75),
        1 => OP_PUSHDATA1.to_u8(),
        2 => OP_PUSHDATA2.to_u8(),
        _ => OP_PUSHDATA4.to_u8(),
    }
}

/// Appends a random well-formed push instruction to `out`, choosing the
/// form and data length independently so nonminimal encodings occur.
pub fn append_random_push(rng: &mut impl Rng, out: &mut Vec<u8>) {
    let form = random_push_form(rng);
    let len = match form {
        0x4c => random_range(rng, 0..=255usize),
        0x4d | 0x4e => random_range(rng, 0..=1000usize),
        direct => usize::from(direct),
    };
    let data = random_bytes(rng, len);
    match form {
        0x4c..=0x4e => {
            out.push(form);
            if form == 0x4c {
                out.push(u8::try_from(len).unwrap());
            } else if form == 0x4d {
                out.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
            } else {
                out.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
            }
            out.extend_from_slice(&data);
        }
        // Direct push; OP_PUSHBYTES_0 (form 0x00) pushes the empty payload.
        _ => {
            out.push(form);
            out.extend_from_slice(&data);
        }
    }
}

/// Random script over every instruction shape: named and unnamed opcodes,
/// minimal and nonminimal pushes, and script numbers.
///
/// - Used for the byte-exact disassemble/reassemble property, which holds
///   for arbitrary scripts.
pub fn random_script(rng: &mut impl Rng) -> ScriptBuf {
    let mut out: Vec<u8> = Vec::new();
    for _ in 0..random_range(rng, 0..=40usize) {
        match random_range(rng, 0..3) {
            0 => out.push(random_opcode_byte(rng)),
            1 => {
                // Script-number push under a direct opcode; i64::MIN is
                // unrepresentable in the script-number format.
                let value = random_range(rng, i64::MIN + 1..=i64::MAX);
                let encoded = scriptnum::encode(value, MAX_SUPPORTED_WIDTH).unwrap();
                out.push(u8::try_from(encoded.len()).unwrap());
                out.extend_from_slice(&encoded);
            }
            _ => append_random_push(rng, &mut out),
        }
    }
    ScriptBuf::from_bytes(out)
}

/// Random script over the ASM-REPRESENTABLE subset with minimal encodings:
/// nameable opcodes (no 0xbb..=0xfe, which Core leaves unnamed), script
/// numbers via `push_int`, and data pushes of length 0 or at least 5
/// (lengths 1..=4 would display as integers and reassemble differently).
///
/// - Used for the text round-trip property: assemble(to_asm_string(s))
///   must equal s for exactly this class of scripts.
pub fn random_asm_script(rng: &mut impl Rng) -> ScriptBuf {
    let mut builder = ScriptBuf::builder();
    for _ in 0..random_range(rng, 0..=20usize) {
        builder = match random_range(rng, 0..3) {
            0 => {
                let byte = match random_range(rng, 0..2) {
                    0 => random_range(rng, 0x4fu8..=0xba),
                    _ => 0xff,
                };
                builder.push_opcode(Opcode::from(byte))
            }
            1 => loop {
                // i64::MIN is unrepresentable as a script number.
                let value = random_range(rng, i64::MIN + 1..=i64::MAX);
                let encoded = scriptnum::encode(value, MAX_SUPPORTED_WIDTH).unwrap();
                let all_digits = encoded
                    .iter()
                    .all(|b| (b & 0xf0) < 0xa0 && (b & 0x0f) < 0x0a);
                if encoded.len() != 5 || !all_digits {
                    break builder.push_int(value);
                }
            },
            _ => {
                let len = match random_range(rng, 0..3) {
                    0 => 0,
                    1 => random_range(rng, 5usize..=75),
                    _ => random_range(rng, 76usize..=300),
                };
                // Skip the one ambiguous display: a 5-byte push whose hex
                // spelling is all digits parses as a decimal number.
                let data = if len == 0 {
                    Vec::new()
                } else {
                    loop {
                        let candidate = random_bytes(rng, len);
                        let has_letter = candidate
                            .iter()
                            .any(|b| (b & 0xf0) >= 0xa0 || (b & 0x0f) >= 0x0a);
                        if len != 5 || has_letter {
                            break candidate;
                        }
                    }
                };
                let bytes: &PushBytes = data
                    .as_slice()
                    .try_into()
                    .expect("generated pushes are far below the push limit");
                builder.push_slice(bytes)
            }
        };
    }
    builder.into_script()
}
