//! The Seed QR lane: load a seed from a QR payload, emit the payload
//! forms for a loaded mnemonic, and render the QR matrix.
//!
//! - The image decoder follows the reference signer's dispatch,
//!   in precedence order, where a branch whose SHAPE matches owns the
//!   failure (no fallthrough past a shape match) and a shape that
//!   matches nothing hands the payload to the next branch:
//!   1. numeric: ASCII digits only, 4 digits per word index
//!      (zero-padded, concatenated), a word count of 12/15/18/21/24;
//!      the indexes map through the BIP 39 English word list (each
//!      below 2048) and the spelled phrase's checksum validates;
//!   2. `ur:seed/`: a Blockchain Commons Uniform Resource, single-part
//!      minimum (the bytewords-minimal body decodes to a CBOR map
//!      whose key 1 carries the entropy; the protocol's other keys are
//!      read for stream sync and dropped; unknown keys are skipped
//!      whole). Multi-part URs are refused with the honest sentence --
//!      reassembling fountain parts is a protocol this lane does not
//!      implement;
//!   3. words: whitespace-split tokens, each completed to its BIP 39
//!      word by prefix (the QR surfaces emit the 4-letter abbreviated
//!      form; a phrase whose every token is at most 4 letters IS the
//!      abbreviated form by this dispatch, the same sentinel the
//!      reference signer pins); the completed phrase's checksum
//!      validates;
//!   4. image bytes only: entropy-only form (16/20/24/28/32 bytes, one per word
//!      count) OR the canonical Compact SeedQR (the words' 11-bit
//!      indexes packed big-endian, entropy + checksum bits: 17/21/25/
//!      29/33 bytes, zero padding). Entropy-only and UR seed imports
//!      generate the BIP 39 checksum rather than verifying one.
//! - The four ENCODERS produce the display-side payloads for a loaded
//!   mnemonic: the 4-letter space-joined form, the numeric form, the
//!   entropy-only compact bytes, and the canonical compact bytes.
//! - The RENDER door turns a payload into the QR matrix (side length
//!   plus row-major module flags) the UI draws as an inline SVG.
//! - SECRET HYGIENE: a Seed QR payload IS the seed. Payload buffers,
//!   completed phrases, and rendered matrices live in `Zeroizing`
//!   buffers wiped on drop, every secret-carrying type renders a
//!   redacted Debug, and nothing here logs, persists, or transmits.

mod qr_cbor;
mod qr_ur;

use bip39::{Language, Mnemonic};
use qrcodegen::{QrCode, QrCodeEcc};
use zeroize::Zeroizing;

/// The forms a decoded Seed QR can carry (the decode side's tagged
/// verdict). Distinct from [`SeedQrVariant`]: the decode surface has
/// six shapes (full words and the UR form only arrive, never emit);
/// the encode surface has four.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    strum::EnumIter,
    strum::EnumString,
    strum::IntoStaticStr,
)]
#[strum(serialize_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum SeedQrSource {
    /// Full BIP 39 words, space-joined.
    Words,
    /// Words completed from unambiguous prefixes.
    Abbreviated,
    /// Zero-padded 4-digit word indexes, concatenated.
    Numeric,
    /// A single-part `ur:seed/` QR.
    UrSeed,
    /// Entropy-only compact bytes (16/20/24/28/32).
    CompactEntropy,
    /// Canonical Compact SeedQR bytes (entropy + checksum bits).
    CompactCanonical,
}

/// The payload variants the encode/render surface emits (the display
/// side's four doors).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum::EnumIter, strum::EnumString, strum::IntoStaticStr,
)]
#[strum(serialize_all = "snake_case")]
pub enum SeedQrVariant {
    /// The full words, space-joined plain text (the form every
    /// standards-following wallet scans back in directly).
    FullWords,
    /// The 4-letter space-joined abbreviation form (the words QR the
    /// reference signer emits for small displays).
    StandardWords,
    /// Zero-padded 4-digit word indexes, concatenated.
    Numeric,
    /// Entropy-only compact bytes.
    CompactEntropy,
    /// Canonical Compact SeedQR: the words' 11-bit indexes packed
    /// big-endian (entropy + checksum bits, zero padding).
    CompactCanonical,
}

/// What a decoded Seed QR carried: the form and the mnemonic it
/// restored. `mnemonic_words` is SECRET (redacted Debug).
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct SeedQrDecode {
    /// The payload form that decoded.
    pub source: SeedQrSource,
    /// The restored mnemonic's words, in order. SECRET.
    pub mnemonic_words: Vec<String>,
}

impl std::fmt::Debug for SeedQrDecode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedQrDecode")
            .field("source", &self.source)
            .field("mnemonic_words", &"<redacted>")
            .finish()
    }
}

/// One encode door's output: the payload in its variant's medium.
/// Both halves are SECRET (redacted Debug).
#[derive(Clone, PartialEq, Eq)]
pub enum SeedQrPayload {
    /// A text payload (the words forms, the numeric form).
    Text(Zeroizing<String>),
    /// A byte payload (the two compact forms).
    Bytes(Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for SeedQrPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeedQrPayload::Text(_) => f.write_str("SeedQrPayload::Text(<redacted>)"),
            SeedQrPayload::Bytes(_) => f.write_str("SeedQrPayload::Bytes(<redacted>)"),
        }
    }
}

/// The rendered QR matrix: the side length and the row-major module
/// flags ('1' dark, '0' light). The matrix encodes the seed; SECRET
/// (redacted Debug).
#[derive(Clone, PartialEq, Eq)]
pub struct SeedQrMatrix {
    /// The matrix is `side` x `side` modules.
    pub side: u32,
    /// Row-major flags, `side * side` characters. SECRET.
    pub modules: Zeroizing<String>,
}

impl std::fmt::Debug for SeedQrMatrix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedQrMatrix")
            .field("side", &self.side)
            .field("modules", &"<redacted>")
            .finish()
    }
}

impl serde::Serialize for SeedQrMatrix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut state = serializer.serialize_struct("SeedQrMatrix", 2)?;
        state.serialize_field("side", &self.side)?;
        state.serialize_field("modules", self.modules.as_str())?;
        state.end()
    }
}

/// The seed QR lane's refusals. No thiserror in the client workspace
/// (the seed module's own `SeedRefusal` documents the same trade);
/// the Display is written out in exactly the shape the derive makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedQrRefusal {
    /// No branch's shape matched, so the payload is not any Seed QR
    /// form this tool understands. The detail names the counts.
    Unrecognized {
        /// What the payload holds (token or byte counts).
        detail: String,
    },
    /// A numeric word index sits outside the 2048-word BIP 39 list.
    NumericIndex {
        /// The zero-based word position.
        position: usize,
    },
    /// The phrase the numeric indexes spell fails the BIP 39 checksum.
    NumericChecksum {
        /// The engine's rejection.
        detail: String,
    },
    /// The UR's type is not `seed`.
    UrType,
    /// A multi-part UR: fountain reassembly is not this lane's
    /// protocol, refused with the honest sentence.
    UrMultiPart,
    /// The UR body is not valid bytewords or fails its checksum.
    UrBody {
        /// What the bytewords decode rejected.
        detail: String,
    },
    /// The UR's CBOR is not the seed map the spec defines.
    UrCbor {
        /// What the CBOR walk rejected.
        detail: String,
    },
    /// The words form's count, word list, or checksum failed.
    WordsUnreadable {
        /// The engine's rejection.
        detail: String,
    },
    /// The entropy bytes do not re-derive a mnemonic.
    EntropyUnreadable {
        /// The engine's rejection.
        detail: String,
    },
    /// The canonical form's trailing padding bits are not zero.
    CompactPadding,
    /// The canonical form's checksum bits do not match its entropy.
    CompactChecksum {
        /// The engine's rejection.
        detail: String,
    },
    /// The image's shape does not fit the decoder (a size mismatch or
    /// an oversized image the caller should have downscaled).
    ImageShape {
        /// What the image's shape must be.
        detail: String,
    },
    /// Refused before text normalization or bytewords lookup.
    PasteTooLong,
    /// No QR pattern was found in the image.
    NoQrFound,
    /// Grid order cannot identify the intended wallet.
    MultipleQrCodes,
    /// A QR-like pattern was found but did not decode.
    QrDecodeFailed {
        /// The decoder's rejection.
        detail: String,
    },
    /// Image import would interpret these bytes as text first.
    AmbiguousCompact,
    /// The rendered payload exceeds the QR version the generator
    /// supports. Unreachable for the payload sizes this lane emits
    /// (at most 96 characters or 33 bytes); carried so the failure
    /// stays typed.
    RenderTooLong {
        /// The generator's rejection.
        detail: String,
    },
}

impl std::fmt::Display for SeedQrRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeedQrRefusal::Unrecognized { detail } => write!(
                f,
                "this payload is not a Seed QR this tool understands: {detail}"
            ),
            SeedQrRefusal::NumericIndex { position } => write!(
                f,
                "the numeric form's word number at position {position} is out of range; the BIP 39 word list has 2048 words (0 to 2047)"
            ),
            SeedQrRefusal::NumericChecksum { detail } => write!(
                f,
                "the word numbers spell a phrase that fails the BIP 39 checksum, so the QR does not carry a valid seed: {detail}"
            ),
            SeedQrRefusal::UrType => write!(
                f,
                "this is a UR of an unexpected form, not a seed QR (expected ur:seed/...)"
            ),
            SeedQrRefusal::UrMultiPart => write!(
                f,
                "Multi-part QRs are not supported - use a single-part QR."
            ),
            SeedQrRefusal::UrBody { detail } => {
                write!(f, "the QR's UR payload does not decode: {detail}")
            }
            SeedQrRefusal::UrCbor { detail } => {
                write!(f, "the QR's seed data is malformed: {detail}")
            }
            SeedQrRefusal::WordsUnreadable { detail } => {
                write!(f, "the QR does not carry a valid BIP 39 phrase: {detail}")
            }
            SeedQrRefusal::EntropyUnreadable { detail } => write!(
                f,
                "the QR's entropy does not form a valid BIP 39 mnemonic: {detail}"
            ),
            SeedQrRefusal::CompactPadding => write!(
                f,
                "the canonical compact form's trailing bits are not zero, so the payload is corrupt"
            ),
            SeedQrRefusal::CompactChecksum { detail } => write!(
                f,
                "the canonical compact form's checksum bits do not match its entropy: {detail}"
            ),
            SeedQrRefusal::ImageShape { detail } => {
                write!(f, "this image does not fit the QR decoder: {detail}")
            }
            SeedQrRefusal::MultipleQrCodes => write!(
                f,
                "Multiple QR codes found. Crop the image to contain exactly one QR code."
            ),
            SeedQrRefusal::PasteTooLong => write!(
                f,
                "The pasted Seed QR exceeds {MAX_PASTE_BYTES} bytes. Paste one seed payload."
            ),
            SeedQrRefusal::NoQrFound => write!(f, "No QR code found in this image."),
            SeedQrRefusal::QrDecodeFailed { detail } => write!(
                f,
                "a QR-like pattern was found in this image but it did not decode: {detail}"
            ),
            SeedQrRefusal::AmbiguousCompact => f.write_str("The compact form would be ambiguous with a textual payload. Use the standard SeedQR form."),
            SeedQrRefusal::RenderTooLong { detail } => {
                write!(f, "the payload does not fit a QR code: {detail}")
            }
        }
    }
}

impl std::error::Error for SeedQrRefusal {}

impl From<SeedQrRefusal> for crate::error::WasmError {
    fn from(refusal: SeedQrRefusal) -> Self {
        // Every variant's Display already names its layer and specifics
        // (D-2-6); the boundary error is that sentence, verbatim.
        crate::error::WasmError::msg(refusal.to_string())
    }
}

/// The BIP 39 word counts (the closed set every branch checks). The
/// single table the decoders and encoders share: entropy sizes and
/// canonical sizes map through it, so a new word count would be a
/// one-line change here.
pub const WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];

/// The entropy size (bytes) of a word count, `None` outside the BIP 39
/// set: 12 words = 16 bytes ... 24 words = 32 bytes.
pub const fn entropy_bytes(word_count: usize) -> Option<usize> {
    match word_count {
        12 => Some(16),
        15 => Some(20),
        18 => Some(24),
        21 => Some(28),
        24 => Some(32),
        // Open-ended input (any usize): the catch-all absorbs every
        // count outside the BIP 39 set, the same shape the engine's
        // entropy-size adapters use.
        _ => None,
    }
}

/// The word count of an entropy size, `None` outside the BIP 39 set.
pub const fn word_count_for_entropy(entropy_bytes_count: usize) -> Option<usize> {
    match entropy_bytes_count {
        16 => Some(12),
        20 => Some(15),
        24 => Some(18),
        28 => Some(21),
        32 => Some(24),
        // Open-ended input (any usize): the catch-all absorbs every
        // size outside the BIP 39 set.
        _ => None,
    }
}

/// The canonical compact form's byte count for an entropy size (the
/// words' 11-bit indexes packed, zero-padded to a byte): entropy bits
/// plus checksum bits, so one byte more than the entropy-only form.
pub const fn canonical_bytes(entropy_bytes_count: usize) -> Option<usize> {
    match word_count_for_entropy(entropy_bytes_count) {
        Some(word_count) => Some((word_count * 11).div_ceil(8)),
        None => None,
    }
}

/// Parses the session's words into the mnemonic every encode/render
/// door needs. The UI's checksum gate runs first, but the engine's
/// doors stay honest on their own.
pub fn mnemonic_of_words(words: &[String]) -> Result<Mnemonic, SeedQrRefusal> {
    let phrase = Zeroizing::new(words.join(" "));
    Mnemonic::parse_in_normalized(Language::English, &phrase).map_err(|error| {
        SeedQrRefusal::WordsUnreadable {
            detail: error.to_string(),
        }
    })
}

// 24 four-digit indexes take 96 bytes, 24 English words at most 215.
// Allow 1 KiB for a single bytewords UR including optional CBOR metadata.
pub const MAX_PASTE_BYTES: usize = 1024;

/// Decode door 1 (paste): the QR's text payload through the chain.
pub fn decode_seed_qr_typed(payload: &str) -> Result<SeedQrDecode, SeedQrRefusal> {
    if payload.len() > MAX_PASTE_BYTES {
        return Err(SeedQrRefusal::PasteTooLong);
    }
    decode_text(payload).unwrap_or_else(|| Err(unrecognized_payload(payload.as_bytes())))
}

/// The canvas downscale cap (the larger side), in pixels: a phone
/// photo's 4000-pixel side downsamples to this before the luminance
/// plane crosses to the detector.
pub const MAX_IMAGE_SIDE: u32 = 1600;

/// The downscale to [`MAX_IMAGE_SIDE`] (the larger side), aspect
/// kept: the (width, height) the drawing surface renders at. A QR
/// survives a smooth downsample; it does not survive a megapixel
/// plane crossing to the detector. Sides at or below the cap pass
/// through unchanged (no resample of an already-fitting image).
pub fn downscaled_dimensions(width: u32, height: u32) -> (u32, u32) {
    let wide = width.max(height);
    if wide <= MAX_IMAGE_SIDE {
        return (width, height);
    }
    // side x cap / wide, rounded half up in exact integer math (no
    // floats in the pixel math; a scaled side stays at most the cap).
    // An extreme aspect ratio (a 6664x1 sliver) rounds the short side
    // to zero; one pixel is the honest minimum (the decode then reads
    // the sliver as a line and fails on it honestly).
    let scaled = |side: u32| {
        let scaled =
            (u64::from(side) * u64::from(MAX_IMAGE_SIDE) + u64::from(wide) / 2) / u64::from(wide);
        u32::try_from(scaled)
            .expect("a scaled side is at most the cap, far inside u32")
            .max(1)
    };
    (scaled(width), scaled(height))
}

/// The RGBA plane's luminance, alpha flattened over white (a
/// transparent-background QR stays light where it must): integer
/// BT.601 weights, no floats in the pixel math. A trailing partial
/// pixel (never a canvas plane's shape) is ignored.
pub fn luma_plane(rgba: &[u8]) -> Vec<u8> {
    rgba.as_chunks::<4>()
        .0
        .iter()
        .map(|pixel| {
            let red = u32::from(pixel[0]);
            let green = u32::from(pixel[1]);
            let blue = u32::from(pixel[2]);
            let alpha = u32::from(pixel[3]);
            let luma = (red * 299 + green * 587 + blue * 114) / 1000;
            let over_white = (luma * alpha + 255 * (255 - alpha)) / 255;
            u8::try_from(over_white).expect("a luma blend stays within u8")
        })
        .collect()
}

/// Decode door 2 (image): the image's luminance plane through the QR
/// detector, then the payload through the same chain. The image is
/// never persisted; the pixels live only for this call.
pub fn decode_seed_qr_image_typed(
    width: u32,
    height: u32,
    luma: &[u8],
) -> Result<SeedQrDecode, SeedQrRefusal> {
    // u32 -> usize never fails on this toolchain's targets; the
    // try_from keeps the conversion explicit per the cast rule.
    let width_usize = usize::try_from(width).expect("u32 fits usize");
    let height_usize = usize::try_from(height).expect("u32 fits usize");
    let plane = width_usize
        .checked_mul(height_usize)
        .filter(|size| *size > 0)
        .ok_or_else(|| SeedQrRefusal::ImageShape {
            detail: "the image dimensions are empty or exceed the address space".into(),
        })?;
    if luma.len() != plane {
        return Err(SeedQrRefusal::ImageShape {
            detail: format!(
                "the luminance plane holds {} bytes but {width} x {height} is {plane}",
                luma.len()
            ),
        });
    }
    if plane > MAX_IMAGE_PIXELS {
        return Err(SeedQrRefusal::ImageShape {
            detail: format!(
                "the image is {plane} pixels; downscale it below {MAX_IMAGE_PIXELS} first"
            ),
        });
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
        width_usize,
        height_usize,
        // The plane's length was checked above (exactly width * height),
        // so the index cannot go out of bounds.
        |x, y| luma[y * width_usize + x],
    );
    let grids = prepared.detect_grids();
    let grid = match grids.as_slice() {
        [] => return Err(SeedQrRefusal::NoQrFound),
        [grid] => grid,
        [_, _, ..] => return Err(SeedQrRefusal::MultipleQrCodes),
    };
    // The raw byte payload (decode() would demand UTF-8; the compact
    // forms are binary), wiped with the buffer.
    let mut payload = Zeroizing::new(Vec::new());
    // The raw byte payload (decode() would demand UTF-8; the compact
    // forms are binary), wiped with the buffer.
    let payload_bytes = &mut *payload;
    grid.decode_to(payload_bytes)
        .map_err(|error| SeedQrRefusal::QrDecodeFailed {
            detail: error.to_string(),
        })?;
    decode_chain(&payload)
}

/// The largest image the decode door accepts, in pixels (the UI
/// downscales larger uploads at the canvas before calling).
const MAX_IMAGE_PIXELS: usize = 4_000_000;

/// The dispatch chain, in the reference signer's precedence order.
/// A branch whose shape matches owns the outcome (success or refusal);
/// a shape that matches nothing hands the payload to the next branch.
fn decode_chain(payload: &[u8]) -> Result<SeedQrDecode, SeedQrRefusal> {
    core::str::from_utf8(payload)
        .ok()
        .and_then(decode_text)
        .or_else(|| decode_bytes(payload))
        .unwrap_or_else(|| Err(unrecognized_payload(payload)))
}

/// Only unrecognized syntax permits an image to try the binary forms.
fn decode_text(text: &str) -> Option<Result<SeedQrDecode, SeedQrRefusal>> {
    let payload = text.as_bytes();
    if payload.iter().all(u8::is_ascii_digit) && decode_numeric_shape(payload).is_some() {
        return Some(decode_numeric(payload));
    }
    if let Some((scheme, rest)) = text.split_at_checked(3)
        && scheme.eq_ignore_ascii_case("ur:")
    {
        return Some(decode_ur(rest));
    }
    let count = text.split_whitespace().count();
    entropy_bytes(count)?;
    Some(decode_words(text, count))
}

/// The numeric branch's shape: a digit count that divides into
/// 4-digit groups whose group count is a BIP 39 word count.
fn decode_numeric_shape(payload: &[u8]) -> Option<usize> {
    if !payload.len().is_multiple_of(4) {
        return None;
    }
    entropy_bytes(payload.len() / 4)
}

/// The numeric branch: the 4-digit groups map through the word list
/// and the spelled phrase's checksum validates.
fn decode_numeric(payload: &[u8]) -> Result<SeedQrDecode, SeedQrRefusal> {
    let word_count = payload.len() / 4;
    let wordlist = Language::English.word_list();
    let mut phrase = Zeroizing::new(String::with_capacity(word_count * 11));
    for (position, chunk) in payload.as_chunks::<4>().0.iter().enumerate() {
        let index_text =
            core::str::from_utf8(chunk).map_err(|error| SeedQrRefusal::NumericChecksum {
                detail: error.to_string(),
            })?;
        let index: u16 = index_text
            .parse()
            .map_err(
                |error: core::num::ParseIntError| SeedQrRefusal::NumericChecksum {
                    detail: error.to_string(),
                },
            )?;
        let word = wordlist
            .get(usize::from(index))
            .ok_or(SeedQrRefusal::NumericIndex { position })?;
        if !phrase.is_empty() {
            phrase.push(' ');
        }
        phrase.push_str(word);
    }
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &phrase).map_err(|error| {
        SeedQrRefusal::NumericChecksum {
            detail: error.to_string(),
        }
    })?;
    Ok(SeedQrDecode {
        source: SeedQrSource::Numeric,
        mnemonic_words: mnemonic.words().map(str::to_owned).collect(),
    })
}

/// The UR branch: the type must be `seed`, the body must be a
/// single-part bytewords payload, and the CBOR map must carry the
/// entropy. The outcome is the branch's own.
fn decode_ur(ur_rest: &str) -> Result<SeedQrDecode, SeedQrRefusal> {
    let Some((ur_type, body)) = ur_rest.split_once('/') else {
        return Err(SeedQrRefusal::UrType);
    };
    if !ur_type.eq_ignore_ascii_case("seed") {
        return Err(SeedQrRefusal::UrType);
    }
    if body.contains('/') {
        return Err(SeedQrRefusal::UrMultiPart);
    }
    let cbor = qr_ur::bytewords_minimal_decode(body)?;
    let entropy = qr_cbor::seed_entropy(&cbor)?;
    // The linter's name tripwire reads "from_entropy" as an RNG
    // constructor; the entropy here is the QR payload's own bytes
    // (caller-supplied, nothing drawn), so the mapping is the
    // sanctioned BIP 39 entropy-to-words conversion, the same shape
    // seed/mod.rs's exemption carries.
    #[cfg_attr(
        samlinter,
        expect(
            direct_rng,
            reason = "not randomness construction: the BIP 39 entropy-to-words mapping over the scanned QR payload"
        )
    )]
    let mnemonic =
        Mnemonic::from_entropy(&entropy).map_err(|error| SeedQrRefusal::EntropyUnreadable {
            detail: error.to_string(),
        })?;
    Ok(SeedQrDecode {
        source: SeedQrSource::UrSeed,
        mnemonic_words: mnemonic.words().map(str::to_owned).collect(),
    })
}

/// Exact words take precedence over longer words with the same prefix.
fn decode_words(text: &str, word_count: usize) -> Result<SeedQrDecode, SeedQrRefusal> {
    let wordlist = Language::English.word_list();
    let mut phrase = Zeroizing::new(String::with_capacity(word_count * 11));
    let mut abbreviated = false;
    for (position, token) in text.split_whitespace().enumerate() {
        let mut candidates = wordlist.iter().filter(|word| word.starts_with(token));
        let Some(matched) = candidates.next() else {
            return Err(SeedQrRefusal::WordsUnreadable {
                detail: format!(
                    "a word at position {position} is not in the BIP 39 English word list"
                ),
            });
        };
        // The sorted English list puts an exact word before its extensions.
        if *matched != token {
            if candidates.next().is_some() {
                return Err(SeedQrRefusal::WordsUnreadable {
                    detail: "the abbreviation is ambiguous; give the full word".to_owned(),
                });
            }
            abbreviated = true;
        }
        if !phrase.is_empty() {
            phrase.push(' ');
        }
        phrase.push_str(matched);
    }
    let source = if abbreviated {
        SeedQrSource::Abbreviated
    } else {
        SeedQrSource::Words
    };
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &phrase).map_err(|error| {
        SeedQrRefusal::WordsUnreadable {
            detail: error.to_string(),
        }
    })?;
    Ok(SeedQrDecode {
        source,
        mnemonic_words: mnemonic.words().map(str::to_owned).collect(),
    })
}

/// The byte branch: entropy-only (a valid entropy size) or the
/// canonical compact (one byte more: the checksum bits). Only the
/// canonical form carries a BIP 39 checksum to verify. `None`
/// when the length fits neither form (the chain's final refusal
/// composes the honest sentence).
fn decode_bytes(payload: &[u8]) -> Option<Result<SeedQrDecode, SeedQrRefusal>> {
    if word_count_for_entropy(payload.len()).is_some() {
        return Some((|| {
            // The linter's name tripwire again: the payload IS the
            // entropy the QR carried (caller-supplied bytes, nothing
            // drawn), the sanctioned BIP 39 mapping, the same shape
            // seed/mod.rs's exemption carries.
            #[cfg_attr(
                samlinter,
                expect(
                    direct_rng,
                    reason = "not randomness construction: the BIP 39 entropy-to-words mapping over the scanned QR payload"
                )
            )]
            let mnemonic = Mnemonic::from_entropy(payload).map_err(|error| {
                SeedQrRefusal::EntropyUnreadable {
                    detail: error.to_string(),
                }
            })?;
            Ok(SeedQrDecode {
                source: SeedQrSource::CompactEntropy,
                mnemonic_words: mnemonic.words().map(str::to_owned).collect(),
            })
        })());
    }
    // The canonical form's byte count: entropy bytes plus the
    // checksum bits' byte (one more per word count).
    if let Some(entropy_size) = entropy_size_for_canonical(payload.len()) {
        return Some(decode_canonical_compact(payload, entropy_size));
    }
    None
}

/// The entropy size whose canonical compact form is exactly `len`
/// bytes, `None` when `len` is no canonical size.
fn entropy_size_for_canonical(len: usize) -> Option<usize> {
    [16usize, 20, 24, 28, 32]
        .into_iter()
        .find(|size| canonical_bytes(*size) == Some(len))
}

/// The canonical compact decode: unpack the 11-bit word indexes
/// big-endian, require zero padding, and re-derive the mnemonic (the
/// last word's index carries the checksum bits, so the parse IS the
/// checksum validation).
fn decode_canonical_compact(
    payload: &[u8],
    entropy_size: usize,
) -> Result<SeedQrDecode, SeedQrRefusal> {
    let word_count =
        word_count_for_entropy(entropy_size).expect("the caller passes a table entropy size");
    let wordlist = Language::English.word_list();
    let mut phrase = Zeroizing::new(String::with_capacity(word_count * 11));
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in payload {
        accumulator = (accumulator << 8) | u32::from(byte);
        bits += 8;
        while bits >= 11 {
            bits -= 11;
            // An 11-bit group is always below the word list's 2048.
            let index =
                usize::try_from((accumulator >> bits) & 0x7FF).expect("an 11-bit mask fits usize");
            if !phrase.is_empty() {
                phrase.push(' ');
            }
            phrase.push_str(wordlist[index]);
        }
    }
    // The padding bits (11 * word_count short of the byte count)
    // must be zero; a nonzero remainder means a corrupt payload.
    if bits > 0 && (accumulator & ((1 << bits) - 1)) != 0 {
        return Err(SeedQrRefusal::CompactPadding);
    }
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &phrase).map_err(|error| {
        SeedQrRefusal::CompactChecksum {
            detail: error.to_string(),
        }
    })?;
    Ok(SeedQrDecode {
        source: SeedQrSource::CompactCanonical,
        mnemonic_words: mnemonic.words().map(str::to_owned).collect(),
    })
}

/// The final refusal when no branch's shape matched: the sentence
/// names what the payload holds and what a Seed QR can be.
fn unrecognized_payload(payload: &[u8]) -> SeedQrRefusal {
    let shape = match core::str::from_utf8(payload) {
        Ok(text) => {
            let tokens = text.split_whitespace().count();
            format!("{tokens} whitespace-separated token(s)")
        }
        Err(_) => "a binary payload".to_string(),
    };
    SeedQrRefusal::Unrecognized {
        detail: format!(
            "it is {shape} and {} bytes; paste BIP 39 words, 4-digit word indexes or ur:seed/...; compact bytes require a QR image",
            payload.len()
        ),
    }
}

/// Encode door 0: the full words, space-joined (no abbreviation).
pub fn full_words_payload(mnemonic: &Mnemonic) -> SeedQrPayload {
    SeedQrPayload::Text(Zeroizing::new(
        mnemonic.words().collect::<Vec<_>>().join(" "),
    ))
}

/// Encode door 1: the 4-letter space-joined form.
pub fn standard_words_payload(mnemonic: &Mnemonic) -> SeedQrPayload {
    let text: String = mnemonic
        .words()
        .map(|word| word.chars().take(4).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ");
    SeedQrPayload::Text(Zeroizing::new(text))
}

/// Encode door 2: the numeric form, 4 zero-padded digits per word.
pub fn numeric_payload(mnemonic: &Mnemonic) -> SeedQrPayload {
    let text = mnemonic
        .word_indices()
        .map(|index| format!("{index:04}"))
        .collect::<String>();
    SeedQrPayload::Text(Zeroizing::new(text))
}

/// Encode door 3: the entropy-only compact bytes.
pub fn compact_entropy_payload(mnemonic: &Mnemonic) -> SeedQrPayload {
    SeedQrPayload::Bytes(Zeroizing::new(mnemonic.to_entropy()))
}

/// Encode door 4: the canonical Compact SeedQR bytes (the words'
/// 11-bit indexes packed big-endian, zero-padded to a byte).
pub fn canonical_compact_payload(mnemonic: &Mnemonic) -> SeedQrPayload {
    let mut out = Vec::new();
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for index in mnemonic.word_indices() {
        accumulator = (accumulator << 11) | u32::try_from(index).expect("a BIP 39 index is 11-bit");
        bits += 11;
        while bits >= 8 {
            bits -= 8;
            out.push(
                u8::try_from((accumulator >> bits) & 0xFF).expect("the byte is masked to 8 bits"),
            );
        }
    }
    if bits > 0 {
        // The final partial byte: the pending high bits, zero-padded
        // at the low end.
        let pending = (accumulator & ((1 << bits) - 1)) << (8 - bits);
        out.push(u8::try_from(pending).expect("the shifted bits fit one byte"));
    }
    SeedQrPayload::Bytes(Zeroizing::new(out))
}

/// The variant's payload (the dispatch the render door and the
/// variant-aware surfaces share).
fn payload_for(mnemonic: &Mnemonic, variant: SeedQrVariant) -> SeedQrPayload {
    match variant {
        SeedQrVariant::FullWords => full_words_payload(mnemonic),
        SeedQrVariant::StandardWords => standard_words_payload(mnemonic),
        SeedQrVariant::Numeric => numeric_payload(mnemonic),
        SeedQrVariant::CompactEntropy => compact_entropy_payload(mnemonic),
        SeedQrVariant::CompactCanonical => canonical_compact_payload(mnemonic),
    }
}

/// The error-correction level the QRs render at: medium, the level
/// every phone scanner and the reference signer's default tolerate.
const RENDER_ECC: QrCodeEcc = QrCodeEcc::Medium;

/// Render door: the payload's QR matrix, for the UI's inline SVG.
pub fn render_seed_qr_typed(
    words: &[String],
    variant: SeedQrVariant,
) -> Result<SeedQrMatrix, SeedQrRefusal> {
    let mnemonic = mnemonic_of_words(words)?;
    let payload = payload_for(&mnemonic, variant);
    let qr = match payload {
        SeedQrPayload::Text(text) => QrCode::encode_text(text.as_str(), RENDER_ECC),
        SeedQrPayload::Bytes(bytes) => {
            if core::str::from_utf8(&bytes)
                .ok()
                .and_then(decode_text)
                .is_some()
            {
                return Err(SeedQrRefusal::AmbiguousCompact);
            }
            QrCode::encode_binary(bytes.as_slice(), RENDER_ECC)
        }
    }
    .map_err(|error| SeedQrRefusal::RenderTooLong {
        detail: error.to_string(),
    })?;
    let side = u32::try_from(qr.size()).expect("a QR code's size is positive (21 to 177)");
    let side_usize = usize::try_from(side).expect("u32 fits usize");
    let mut modules = Zeroizing::new(String::with_capacity(side_usize * side_usize));
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            modules.push(if qr.get_module(x, y) { '1' } else { '0' });
        }
    }
    Ok(SeedQrMatrix { side, modules })
}

#[cfg(test)]
mod tests;
