//! The seed-generation engine's wasm surface: BIP 39 mnemonics from the
//! OS CSPRNG, optionally reinforced by physical randomness (coins, dice,
//! hex paste), plus the mnemonic check and BIP 32 chain derivation over the
//! engine's xprv path.
//!
//! - The ENTROPY MODEL, binding on every door:
//!   - CSPRNG-first: the mnemonic's entropy is always a fresh draw from
//!     the OS's CSPRNG (`randomness::rngs::SysRng`: the kernel's entropy
//!     pool natively, the browser's Web Crypto in the wasm build).
//!   - Supplemental physical randomness NEVER replaces OS bytes. With a
//!     non-empty observation list the entropy is
//!     `E = OS-R XOR SHA-256("bitcoin-anvil/entropy/v1" || canonical(U))[0..len(R)]`
//!     where R is the fresh OS draw and U the user's observations in the
//!     canonical encoding below; the domain-separated mask makes the two
//!     sources' contributions independent, and the XOR keeps the mix at
//!     least as strong as the stronger source (neither alone can weaken
//!     the other).
//!   - A hex paste is one of the supplemental sources (alongside coins
//!     and dice), never a standalone seed: a user's pure-deterministic
//!     generation is refused by construction (the documented
//!     iancoleman-parity exception) -- there is no code path to a
//!     mnemonic without the OS draw, so a hex paste alone can never
//!     replace it.
//!   - User-only entropy is refused by construction: there is no code
//!     path to a mnemonic without the OS draw.
//!   - No quality measurement: the module counts observations and
//!     computes their NOMINAL entropy (fair coin, fair die, uniform
//!     hex bytes); it never claims the sources were fair, uncaptured,
//!     or private. Hex bytes are NOT trusted as a quality claim: the
//!     nominal rate is the bytes' ceiling (8 bits each), and the copy
//!     never says the paste is sufficient.
//!   - No summing with OS bits: progress reports cover the observations
//!     only; the OS contribution is never expressed as bits.
//!   - Unavailable OS entropy fails the request closed: the refusal names
//!     the CSPRNG failure; there is no fallback source.
//! - The CANONICAL ENCODING of the observations U (the mask's exact
//!   input, fixed so any reimplementation reproduces the mask):
//!   - The boundary JSON list is parsed, then re-encoded; the hash runs
//!     over this byte stream, never over the JSON text, so whitespace
//!     and key order cannot change the mask.
//!   - Stream = the fixed ASCII tag `bitcoin-anvil/entropy/v1` (24
//!     bytes), then, per observation in list order:
//!     - coin: source byte 0x00, outcome byte 0x00 ("heads") or 0x01
//!       ("tails");
//!     - dice: source byte 0x01, outcome byte the rolled face 0x01..=0x06;
//!     - hex: source byte 0x02, the byte length as two big-endian
//!       bytes, then the paste's bytes (the paste parses from hex text
//!       first, so case and spacing outside the byte stream cannot
//!       change the mask; an empty paste adds its 3 framing bytes and
//!       no more).
//!   -
//!   The framing is unambiguous (the coin/dice entries are fixed
//!   width; the hex entry carries its length). An empty list adds no
//!   bytes and no XOR.
//! - NOMINAL ENTROPY MATH (fixed-point, never a float in an output):
//!   - One coin toss: exactly 1.0 bits = 100 centipoints.
//!   - One die roll: log2(6) = 2.5849625007... bits, carried as
//!     2_584_962 microbits (floored) per roll; totals floor once, at the
//!     final centipoint conversion, so rounding never overstates.
//!   - One hex byte: 8.0 bits = 800 centipoints (the byte's nominal
//!     ceiling; never a quality claim).
//!   - 50 die rolls = 12_924 centipoints (129.24 bits, the published
//!     ~129.25); the 12-word reference is 128 bits, the 24-word target
//!     256 bits (`entropy_spec_typed`).
//! - SECRET FIELDS this module returns (render only behind D-1-6
//!   password-style controls; never persisted, never transmitted, never
//!   logged):
//!   - `GeneratedSeed::mnemonic_words` -- the BIP 39 mnemonic itself;
//!   - `GeneratedSeed::entropy_hex` -- the mixed entropy the draw used
//!     (the bytes the words encode), for the workbench's entropy
//!     reveal; as secret as the mnemonic;
//!   - `GeneratedSeed::supplemental_hex` -- the supplemental sources'
//!     canonical form (the mask's exact input; a hex paste's bytes ride
//!     in it);
//!   - `bip39_seed_hex_typed` -- the BIP 39 seed (PBKDF2 over the
//!     phrase and passphrase), for the workbench's root-key view;
//!   - `PathDerivation::xprv` -- the extended private key at the chain
//!     path;
//!   - `derive_addresses_typed` returns public material only (indexes,
//!     addresses, public keys), but re-derives the secret internally on
//!     every call.
//! - No storage, no network, no timestamps: nothing here touches
//!   persistence, dials anything, or reads a clock.
//!
//! Derivation goes through the engine's BIP 32 path
//! (`anvil_sign::derive_xprv`), the same seam the CLI's `key derive`
//! drives; BIP 39's seed is the crate's PBKDF2-HMAC-SHA512 2048-round
//! `to_seed` (passphrase NFKD-normalized per the spec).

pub mod bip85;
pub mod preset;
pub mod qr;

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_chain::ChainProfile;
use anvil_sign::derive_xprv;
use bip39::{Language, Mnemonic};
use bitcoin::Network;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::Secp256k1;
use randomness::TryRng as _;
use serde::{Deserialize, Serialize};

/// The domain-separation tag prefixed to every canonical observation
/// stream (fixed 24 ASCII bytes).
const ENTROPY_DOMAIN_TAG: &[u8; 24] = b"bitcoin-anvil/entropy/v1";

/// Nominal bits of one die roll, times one million, floored
/// (log2(6) = 2.5849625007...): the fixed-point die rate.
const DICE_MICROBITS: u128 = 2_584_962;

/// Nominal bits of one fair coin toss, times one million: exact.
const COIN_MICROBITS: u128 = 1_000_000;

/// Nominal bits of one pasted hex byte, times one million: the byte's
/// ceiling (8.0 bits), never a quality claim.
const HEX_MICROBITS: u128 = 8_000_000;

/// The largest hex paste the observation stream accepts, in bytes
/// (the paste is supplemental; the mask consumes at most the OS
/// draw's length, but the progress accounting stays bounded).
const MAX_HEX_PASTE_BYTES: usize = 1024;

/// The 12-word (128-bit) reference target in centipoints; the 24-word
/// target is 25_600 (`entropy_spec_typed(256)`).
const REFERENCE_CENTIPOINTS: u64 = 12_800;

/// The mnemonic strengths the engine generates, and the published reference
/// targets: 128 bits needs 128 coin tosses or 50 die rolls; 256 bits
/// needs 256 or 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EntropySpec {
    /// The entropy the mnemonic carries, in bits (128 = 12 words ... 256 = 24).
    pub bits: u32,
    /// Reference count of fair coin tosses reaching `bits` nominally.
    pub coins_required: u32,
    /// Reference count of fair die rolls reaching `bits` nominally.
    pub dice_required: u32,
}

/// The nominal-entropy progress of an observation transcript. Both bit
/// figures are CENTIPOINTS (bits x 100, integer): the UI divides by 100
/// for display and never receives a float.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EntropyProgress {
    /// How many observations the transcript holds.
    pub observations_count: u64,
    /// The observations' nominal entropy in centipoints (coin 100 per
    /// toss, die 258 per roll after the once-floored conversion).
    pub theoretical_bits: u64,
    /// The 12-word reference target in centipoints (12_800 = 128.00
    /// bits); the 24-word target comes from `entropy_spec_typed(256)`.
    pub reference_bits: u64,
}

/// A generated mnemonic. `mnemonic_words`, `entropy_hex`, and
/// `supplemental_hex` are SECRET (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GeneratedSeed {
    /// The 12 or 24 BIP 39 words, in order. SECRET.
    pub mnemonic_words: Vec<String>,
    /// The entropy strength in bits (128 or 256).
    pub entropy_bits: u32,
    /// The supplemental-entropy sentence: the observation counts and
    /// their nominal centipoints, or the no-supplement sentence. Facts
    /// only; never a quality claim.
    pub supplemental_note: String,
    /// The mixed entropy this draw used, hex: the OS draw XORed with
    /// the supplemental mask; exactly the bytes the words encode.
    /// SECRET.
    pub entropy_hex: String,
    /// The supplemental sources' canonical form: the observation
    /// stream's canonical encoding (the mask's exact input), hex.
    /// Empty when no observation was recorded. SECRET (a hex paste's
    /// bytes ride in it).
    pub supplemental_hex: String,
}

/// The syntax-and-checksum verdict for a mnemonic phrase. Verdict copy
/// lives in the UI; this carries only the engine's facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MnemonicCheck {
    /// The words parse as a valid BIP 39 mnemonic (word list, count,
    /// and checksum all accepted).
    pub valid: bool,
    /// How many words were submitted (0 when the list is empty).
    pub word_count: u64,
    /// The checksum was verified and passed. False means "not known to
    /// pass" -- a failed checksum, an unknown word, or a bad word count
    /// all land here; the UI's copy separates them by `word_count`.
    pub checksum_ok: bool,
}

/// One path's derivation. `xprv` is SECRET (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathDerivation {
    /// The path as submitted (e.g. `m/84'/0'/0'/0`).
    pub path: String,
    /// The extended private key at exactly this path. SECRET.
    pub xprv: String,
    /// The extended public key at exactly this path.
    pub xpub: String,
    /// The key at exactly this path: its fingerprint, hex.
    pub fingerprint_hex: String,
}

/// A mnemonic's derivations under one profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeedView {
    pub profile: String,
    /// The master key's fingerprint, hex: the wallet's root id,
    /// stable across every derivation. Distinct from each path's own
    /// `fingerprint_hex` (they agree only at the master itself).
    pub master_fingerprint_hex: String,
    /// One entry per requested path, in request order.
    pub chain_paths: Vec<PathDerivation>,
}

/// What a submitted path ends at, which decides what the UI renders
/// for it: an ADDRESS-CHAIN path's non-hardened children are the
/// addresses (pagination appends indexes); an ACCOUNT-LEVEL path ends
/// at an account node (a hardened component, or the master itself)
/// and renders only the keys at that node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PathClass {
    /// Ends at a non-hardened component: its children are addresses.
    AddressChain,
    /// Ends hardened (or is the bare master `m`): keys only.
    AccountLevel,
}

/// One paginated address: public material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DerivedAddress {
    /// The address index along the chain (the path's next component).
    pub index: u32,
    /// The address in the chain path's script kind.
    pub address: String,
    /// The index's compressed public key, hex.
    pub pubkey_hex: String,
}

/// One physical-randomness observation, VALIDATED: the canonical
/// internal form the mask and the accounting read. The wire shape is
/// [`ObservationEntry`] (the serde contract); this type carries the
/// hex paste already parsed to bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// One coin toss.
    Coin {
        /// The observed face.
        outcome: CoinOutcome,
    },
    /// One die roll.
    Dice {
        /// The observed face, 1..=6 (validated at the wire).
        outcome: u8,
    },
    /// One pasted hex string, parsed to its bytes (validated at the
    /// wire: even length, hex characters, the size cap).
    Hex {
        /// The paste's bytes.
        bytes: Vec<u8>,
    },
}

/// One physical-randomness observation at the wire boundary, in
/// both directions: the UI builds these as typed values (the doors
/// `*_from_entries`), the JSON text doors deserialize the same shape
/// (`{"source":"coin","outcome":"heads"|"tails"}` or
/// `{"source":"dice","outcome":1..=6}` or `{"source":"hex","hex":"..."}`;
/// unknown fields refused). Not yet validated: [`Observation`] is the
/// canonical form the mask and the accounting read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservationEntry {
    /// One coin toss.
    Coin {
        /// The observed face.
        outcome: CoinOutcome,
    },
    /// One die roll.
    Dice {
        /// The observed face, 1..=6 (validated after deserialization).
        outcome: u8,
    },
    /// One pasted hex string (the raw text; validated and parsed at
    /// the trust boundary).
    Hex {
        /// The paste as hex text.
        hex: String,
    },
}

/// A coin toss's face.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoinOutcome {
    /// Heads.
    Heads,
    /// Tails.
    Tails,
}

/// The seed module's refusals. No thiserror derive: the client
/// workspace's dependency set does not carry thiserror, so the
/// Display impl is written out in exactly the shape the derive makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedRefusal {
    /// A mnemonic strength other than 128 or 256 was requested.
    Strength {
        /// The rejected strength request.
        provided: u32,
    },
    /// The OS CSPRNG refused: no fallback exists, so the request fails
    /// closed (the entropy model).
    EntropySource {
        /// The CSPRNG's failure message.
        detail: String,
    },
    /// Pasted entropy did not parse or does not hold a BIP 39 length.
    EntropyShape {
        /// The honest parse or length sentence.
        detail: String,
    },
    /// The observations JSON did not parse into the canonical shape.
    ObservationsUnreadable {
        /// The parser's rejection message.
        detail: String,
    },
    /// A die outcome is outside 1..=6.
    ObservationOutcome {
        /// The observation's 0-based position in the list.
        position: usize,
        /// What the outcome must be.
        detail: String,
    },
    /// The mnemonic words did not parse (unknown word, bad count, or
    /// failed checksum; the engine's message names which).
    MnemonicUnreadable {
        /// The engine's rejection message.
        detail: String,
    },
    /// The path is not valid BIP 32 syntax, or (address listing only)
    /// it ends at an account node whose children are not addresses.
    PathShape {
        /// The rejected path.
        path: String,
        /// What the shape must be.
        detail: String,
    },
    /// The path's first component is not a standard purpose
    /// (44', 49', 84', 86'), so no script kind (and no address form)
    /// is implied for the address listing.
    PathPurpose {
        /// The rejected path.
        path: String,
    },
    /// The pagination count is outside 1..=20.
    PaginationCount {
        /// The rejected count.
        count: u32,
    },
    /// The pagination window runs past BIP 32's non-hardened index
    /// space (indexes below 2^31).
    PageIndexRange {
        /// The start index that produced the window.
        start_index: u32,
        /// What the window must stay within.
        detail: String,
    },
    /// A hex paste did not parse (odd length, or a character outside
    /// the hex alphabet).
    HexPasteUnreadable {
        /// What the paste must be.
        detail: String,
    },
    /// A hex paste is larger than the observation stream's cap.
    HexPasteTooLong {
        /// The paste's byte length.
        provided: usize,
    },
    /// The BIP-85 master is not usable: not a valid extended key, or
    /// not a master root key (depth 0).
    Bip85MasterKey {
        /// The parse's or the depth check's rejection.
        detail: String,
    },
    /// A BIP-85 index sits outside the hardened child space (at or
    /// above 2^31).
    Bip85Index {
        /// The rejected index.
        index: u32,
    },
    /// A BIP-85 mnemonic word count outside the spec's words table.
    Bip85WordCount {
        /// The rejected word-count request.
        provided: u32,
    },
    /// A BIP-85 hex length outside 16..=64 bytes.
    Bip85HexLength {
        /// The rejected byte-length request.
        provided: u32,
    },
    /// A BIP-85 password length outside 20..=86 characters.
    Bip85PasswordLength {
        /// The rejected character-count request.
        provided: u32,
    },
    /// A BIP-85 app's derived entropy is not a valid secret key (zero
    /// or above the curve order): the spec's hard fail; the user
    /// iterates to the next index.
    Bip85InvalidKey {
        /// The engine's rejection of the key material.
        detail: String,
    },
    /// A BIP 48 path is not the preset's shape, or its script level
    /// is outside 0'..=2'.
    Bip48Path {
        /// The engine's rejection (it names the path and the defect).
        detail: String,
    },
}

impl std::fmt::Display for SeedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeedRefusal::Strength { provided } => write!(
                f,
                "mnemonic strength must be 128, 160, 192, 224 or 256 bits (12, 15, 18, 21 or 24 words), got {provided}"
            ),
            SeedRefusal::EntropyShape { detail } => write!(f, "{detail}"),
            SeedRefusal::EntropySource { detail } => write!(
                f,
                "the operating system's randomness source refused the request, so no mnemonic was generated (there is no fallback source): {detail}"
            ),
            SeedRefusal::ObservationsUnreadable { detail } => write!(
                f,
                "the observations must be a JSON list of {{\"source\": \"coin\", \"outcome\": \"heads\"|\"tails\"}} or {{\"source\": \"dice\", \"outcome\": 1-6}} entries: {detail}"
            ),
            SeedRefusal::ObservationOutcome { position, detail } => write!(
                f,
                "observation {position} has an impossible outcome: {detail}"
            ),
            SeedRefusal::MnemonicUnreadable { detail } => write!(
                f,
                "the mnemonic words are not a valid BIP 39 phrase: {detail}"
            ),
            SeedRefusal::PathShape { path, detail } => write!(
                f,
                "derivation path {path:?} is not a valid BIP 32 path: {detail}"
            ),
            SeedRefusal::PathPurpose { path } => write!(
                f,
                "derivation path {path:?} must start with a standard purpose (m/44', m/49', m/84' or m/86') for addresses to be listed, which decides the address kind"
            ),
            SeedRefusal::PaginationCount { count } => write!(
                f,
                "address pagination asks for {count} addresses; a page is 1 to 20"
            ),
            SeedRefusal::PageIndexRange {
                start_index,
                detail,
            } => write!(
                f,
                "address pagination starting at index {start_index} leaves no valid page: {detail}"
            ),
            SeedRefusal::HexPasteUnreadable { detail } => write!(
                f,
                "the hex paste must be an even-length string of hex characters (0-9, a-f, A-F), paired digits per byte: {detail}"
            ),
            SeedRefusal::HexPasteTooLong { provided } => write!(
                f,
                "the hex paste is {provided} bytes; the observation stream accepts at most {MAX_HEX_PASTE_BYTES}"
            ),
            SeedRefusal::Bip85MasterKey { detail } => write!(
                f,
                "BIP-85 derives from the master root key (an xprv or tprv at depth 0): {detail}"
            ),
            SeedRefusal::Bip85Index { index } => write!(
                f,
                "the BIP-85 index {index} is outside the hardened child space (below 2^31)"
            ),
            SeedRefusal::Bip85WordCount { provided } => write!(
                f,
                "the BIP-85 mnemonic word count must be 12, 15, 18, 21 or 24, got {provided}"
            ),
            SeedRefusal::Bip85HexLength { provided } => write!(
                f,
                "the BIP-85 hex length must be 16 to 64 bytes, got {provided}"
            ),
            SeedRefusal::Bip85PasswordLength { provided } => write!(
                f,
                "the BIP-85 password length must be 20 to 86 characters, got {provided}"
            ),
            SeedRefusal::Bip85InvalidKey { detail } => write!(
                f,
                "this index's derived entropy is not a valid secret key (zero or above the curve order); iterate to the next index: {detail}"
            ),
            SeedRefusal::Bip48Path { detail } => write!(f, "{detail}"),
        }
    }
}

impl std::error::Error for SeedRefusal {}

impl From<SeedRefusal> for WasmError {
    fn from(refusal: SeedRefusal) -> Self {
        // Every variant's Display already names its layer and specifics
        // (D-2-6); the boundary error is that sentence, verbatim.
        WasmError::msg(refusal.to_string())
    }
}

// --- nominal entropy (fixed-point centipoints) ------------------------------

/// The nominal centipoints of a parsed observation stream: each source's
/// count times its microbit rate, summed, then floored once to
/// centipoints. Never a float in, never a float out.
fn nominal_centipoints(observations: &[Observation]) -> u64 {
    let microbits: u128 = observations
        .iter()
        .map(|observation| match observation {
            Observation::Coin { outcome: _ } => COIN_MICROBITS,
            Observation::Dice { outcome: _ } => DICE_MICROBITS,
            Observation::Hex { bytes } => {
                HEX_MICROBITS * u128::try_from(bytes.len()).expect("usize is at most u128")
            }
        })
        .sum();
    let centipoints = microbits / 10_000;
    // The transcript's byte length bounds its count (two bytes per
    // coin/dice observation, the hex paste's cap), so the sum is far
    // below u128's range; the quotient fits u64 for any count a real
    // transcript could carry.
    u64::try_from(centipoints).expect("nominal centipoints of a real transcript fit u64")
}

// --- typed doors ------------------------------------------------------------

/// The published reference targets for one mnemonic strength: 128 tosses
/// or 50 rolls for 12 words; 256 or 100 for 24. The five BIP 39
/// strengths (the words table: 128/160/192/224/256 bits) each reach
/// their target nominally at the reference counts, and the count one
/// below does not.
pub fn entropy_spec_typed(strength: u32) -> Result<EntropySpec, SeedRefusal> {
    // (bits, coins, dice): the dice counts are the ceilings of
    // bits / log2(6), the coin counts exact.
    let spec = match strength {
        128 => (128, 128, 50),
        160 => (160, 160, 62),
        192 => (192, 192, 75),
        224 => (224, 224, 87),
        256 => (256, 256, 100),
        provided => return Err(SeedRefusal::Strength { provided }),
    };
    Ok(EntropySpec {
        bits: spec.0,
        coins_required: spec.1,
        dice_required: spec.2,
    })
}

/// Parses one observation transcript off the boundary JSON and reports
/// its count and nominal entropy. The figures cover the observations
/// ONLY; the OS contribution is never expressed as bits.
pub fn entropy_progress_typed(observations_json: &str) -> Result<EntropyProgress, SeedRefusal> {
    progress_view(&parse_observations(observations_json)?)
}

/// The typed twin of [`entropy_progress_typed`]: the UI builds the
/// observations as [`ObservationEntry`] values (serde owns the wire
/// shape), so no caller hand-formats the boundary JSON.
pub fn entropy_progress_from_entries(
    entries: &[ObservationEntry],
) -> Result<EntropyProgress, SeedRefusal> {
    progress_view(&validate_entries(entries)?)
}

/// The progress view over validated observations: the count and the
/// nominal centipoints against the 12-word reference target.
fn progress_view(observations: &[Observation]) -> Result<EntropyProgress, SeedRefusal> {
    Ok(EntropyProgress {
        observations_count: observation_count(observations),
        theoretical_bits: nominal_centipoints(observations),
        reference_bits: REFERENCE_CENTIPOINTS,
    })
}

/// The observation counts a progress line names (each source's
/// count; zero counts drop from the line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationCounts {
    /// Recorded coin tosses.
    pub coins: u64,
    /// Recorded die rolls.
    pub dice: u64,
    /// Pasted hex bytes.
    pub hex_bytes: u64,
}

/// The live progress line: the observation counts, then the nominal
/// entropy against the reference target, one decimal. Integer math
/// only: the centipoints round half up to one decimal (the
/// remainder's place decides the digit), never a float in the line.
pub fn progress_line_text(
    centipoints: u64,
    reference_bits: u64,
    counts: ObservationCounts,
) -> String {
    let mut named = Vec::new();
    if counts.coins > 0 {
        named.push(format!(
            "{} toss{}",
            counts.coins,
            if counts.coins == 1 { "" } else { "es" }
        ));
    }
    if counts.dice > 0 {
        named.push(format!(
            "{} roll{}",
            counts.dice,
            if counts.dice == 1 { "" } else { "s" }
        ));
    }
    if counts.hex_bytes > 0 {
        named.push(format!("{} bytes pasted", counts.hex_bytes));
    }
    let decibits = (centipoints + 5) / 10;
    format!(
        "{} \u{b7} ~{}.{} theoretical bits of a {reference_bits}-bit reference",
        named.join(" \u{b7} "),
        decibits / 10,
        decibits % 10
    )
}

/// Generates a mnemonic: a fresh OS draw of `strength` bits, XORed with
/// the domain-separated hash of the canonical observations when they are
/// non-empty (the module doc's entropy model). Never user-only entropy.
pub fn generate_mnemonic_typed(
    strength: u32,
    observations_json: &str,
) -> Result<GeneratedSeed, SeedRefusal> {
    generate_from_observations(strength, &parse_observations(observations_json)?)
}

/// The typed twin of [`generate_mnemonic_typed`]: the same OS draw
/// and mask over [`ObservationEntry`] values built in Rust (A
/// caller never hand-formats the boundary JSON).
pub fn generate_mnemonic_from_entries(
    strength: u32,
    entries: &[ObservationEntry],
) -> Result<GeneratedSeed, SeedRefusal> {
    generate_from_observations(strength, &validate_entries(entries)?)
}

/// The generation's shared tail: the spec check, the fresh OS draw,
/// and the mix over the validated observations.
fn generate_from_observations(
    strength: u32,
    observations: &[Observation],
) -> Result<GeneratedSeed, SeedRefusal> {
    let spec = entropy_spec_typed(strength)?;
    let byte_len =
        usize::try_from(spec.bits / 8).expect("a 128/256-bit spec's byte length fits usize");
    let mut os_entropy = vec![0u8; byte_len];
    draw_os_entropy(&mut os_entropy)?;
    Ok(generate_mnemonic_from_parts(
        &os_entropy,
        observations,
        &spec,
    ))
}

/// The pure transform behind [`generate_mnemonic_typed`]: one OS draw
/// plus the parsed observations, mixed per the canonical encoding.
/// Private to the module so the mask is applied on exactly one path;
/// the native known-answer tests drive it through the submodule.
fn generate_mnemonic_from_parts(
    os_entropy: &[u8],
    observations: &[Observation],
    spec: &EntropySpec,
) -> GeneratedSeed {
    let mut entropy = os_entropy.to_vec();
    if !observations.is_empty() {
        let mask = supplemental_mask(observations);
        for (byte, mask_byte) in entropy.iter_mut().zip(mask.iter()) {
            *byte ^= mask_byte;
        }
    }
    // The linter's name tripwire reads "from_entropy" as an RNG
    // constructor; this is the BIP 39 word-mapping of bytes the OS
    // CSPRNG already drew (the sanctioned seam is `draw_os_entropy`
    // above), so the exemption carries the owner's approved design.
    #[cfg_attr(
        samlinter,
        expect(
            direct_rng,
            reason = "not randomness construction: the approved BIP 39 entropy-to-words mapping over the OS draw"
        )
    )]
    let mnemonic = Mnemonic::from_entropy(&entropy).expect(
        "the spec doors pass exactly 16, 20, 24, 28 or 32 bytes, all valid BIP 39 entropy lengths",
    );
    GeneratedSeed {
        mnemonic_words: mnemonic.words().map(str::to_owned).collect(),
        entropy_bits: spec.bits,
        supplemental_note: supplemental_note(observations),
        entropy_hex: bitcoin::hex::DisplayHex::as_hex(&entropy).to_string(),
        supplemental_hex: if observations.is_empty() {
            String::new()
        } else {
            bitcoin::hex::DisplayHex::as_hex(&canonical_stream(observations)).to_string()
        },
    }
}

/// The entropy-paste door: raw BIP 39 entropy (hex) maps through the
/// same words-mapping the generator runs, checksum included. Valid
/// lengths are the spec's own: 16, 20, 24, 28 or 32 bytes (the 12 to
/// 24-word set).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EntropyWords {
    pub words: Vec<String>,
    /// The entropy's bit width (the words' strength).
    pub entropy_bits: u32,
}

pub fn mnemonic_from_entropy_hex_typed(hex: &str) -> Result<EntropyWords, SeedRefusal> {
    let bytes = <Vec<u8> as bitcoin::hex::FromHex>::from_hex(hex.trim()).map_err(|_| {
        SeedRefusal::EntropyShape {
            detail: "the entropy is not valid hex (0-9, a-f, A-F, an even number of characters)"
                .to_string(),
        }
    })?;
    let bits = match bytes.len() {
        16 => 128,
        20 => 160,
        24 => 192,
        28 => 224,
        32 => 256,
        _ => {
            return Err(SeedRefusal::EntropyShape {
                detail: format!(
                    "the entropy holds {} bytes; BIP 39 needs 16, 20, 24, 28 or 32",
                    bytes.len()
                ),
            });
        }
    };
    // The same owner-approved mapping as the generator: the checksum's
    // bits ride the words (the door = the spec's mapping, no RNG).
    #[cfg_attr(
        samlinter,
        expect(
            direct_rng,
            reason = "not randomness construction: the approved BIP 39 entropy-to-words mapping over pasted entropy"
        )
    )]
    let mnemonic = Mnemonic::from_entropy(&bytes)
        .expect("the length arm above admits exactly the BIP 39 entropy sizes");
    Ok(EntropyWords {
        words: mnemonic.words().map(str::to_owned).collect(),
        entropy_bits: bits,
    })
}

/// The import report carries counts, never the submitted words.
pub fn mnemonic_inspection_typed(words: Vec<String>) -> InspectionReport {
    let check = mnemonic_check(&words);
    let count = check.word_count;
    let mut rows = vec![Row::text("Word count", count.to_string())];
    let rejected = || Badge::new(BadgeKind::Rejected, "Not a valid mnemonic");
    let (badge, conclusion, reason, next_action) = if check.valid {
        (
            Badge::new(BadgeKind::Verified, "Checksum valid"),
            format!("The phrase parses as a valid BIP 39 mnemonic of {count} words."),
            "The word list, the word count and the checksum were verified locally; nothing left this page.",
            "The workbench derives from this phrase now; the passphrase below applies explicitly, or correct the words first.",
        )
    } else if !is_bip39_word_count(count) {
        (
            rejected(),
            format!(
                "A BIP 39 mnemonic holds 12, 15, 18, 21 or 24 words; this phrase holds {count}."
            ),
            "The checksum could not be checked: the word count is not one a BIP 39 mnemonic has.",
            "Enter the words in order, separated by spaces; everything you typed is still in place.",
        )
    } else {
        let unknown = words.iter().filter(|word| !word_known_typed(word)).count();
        if unknown > 0 {
            rows.push(Row::text(
                "Words not in the BIP 39 English word list",
                unknown.to_string(),
            ));
            (
                rejected(),
                format!(
                    "The phrase is not a valid BIP 39 mnemonic: {unknown} word(s) are not in the BIP 39 English word list."
                ),
                "The word count fits, so each word was checked against the word list first; the checksum is only checked once every word is known.",
                "Open Review words: every unknown word's row is named. Correct the words; everything you typed is still in place.",
            )
        } else {
            (rejected(), "The phrase is not a valid BIP 39 mnemonic: every word is in the word list, but the checksum fails, so the phrase's structure is wrong.".into(),
            "The checksum is computed over the whole phrase, so a failed checksum names no wrong word; there is no such thing as one wrong word for a checksum.",
            "Check the words' order and spelling against your backup, or open Review words to compare them one by one. Everything you typed is still in place.")
        }
    };
    InspectionReport {
        heading: "Mnemonic check".into(),
        badge,
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason: reason.into(),
            evidence: vec![],
            next_action: next_action.into(),
        },
    }
}

/// Checks a mnemonic's syntax and checksum. `checksum_ok` is true
/// only when the words were checkable (known words, supported count)
/// AND the checksum passed; a phrase with an unknown word or a bad
/// count lands false without the checksum ever being computed.
pub fn mnemonic_check_typed(words: Vec<String>) -> MnemonicCheck {
    mnemonic_check(&words)
}

fn mnemonic_check(words: &[String]) -> MnemonicCheck {
    let phrase = words.join(" ");
    let words_ok =
        Mnemonic::parse_in_normalized_without_checksum_check(Language::English, &phrase).is_ok();
    let valid = Mnemonic::parse_in_normalized(Language::English, &phrase).is_ok();
    MnemonicCheck {
        valid,
        word_count: observation_count(words),
        checksum_ok: words_ok && valid,
    }
}

/// Whether one word is in the BIP 39 English word list, exactly as
/// spelled (the list is lowercase; the phrase parser folds no case,
/// and neither does this). The import review's per-field check.
pub fn word_known_typed(word: &str) -> bool {
    Language::English.find_word(word).is_some()
}

/// Whether the word count is one a BIP 39 mnemonic has (the words
/// table: 12, 15, 18, 21 or 24). The count is open-ended input:
/// every other number is absorbed by design.
#[cfg_attr(
    samlinter,
    expect(
        matches_macro,
        reason = "open-ended input: the word count is any u64; every non-BIP-39 count is absorbed by design"
    )
)]
pub fn is_bip39_word_count(count: u64) -> bool {
    matches!(count, 12 | 15 | 18 | 21 | 24)
}

/// The BIP 39 seed for a phrase: 64 bytes, hex. SECRET (module doc):
/// the wallet's root material every BIP 32 key derives from. The door
/// exposes the seed the derivation doors already compute internally
/// (`mnemonic_seed`, pinned by the official BIP 39 seed vectors) for
/// the workbench's root-key view; it is never persisted or logged.
pub fn bip39_seed_hex_typed(
    words: Vec<String>,
    passphrase: Option<String>,
) -> Result<String, SeedRefusal> {
    let seed = mnemonic_seed(&words, passphrase.as_deref())?;
    Ok(bitcoin::hex::DisplayHex::as_hex(&seed).to_string())
}

/// Classifies a submitted path: what it ends at (the `PathClass`
/// doc). Refuses only malformed paths, exactly like the derivation
/// door: the classification of a valid path is total.
pub fn path_class_typed(path: &str) -> Result<PathClass, SeedRefusal> {
    let parsed = parse_bip32_path(path)?;
    Ok(match parsed.as_ref().last() {
        Some(ChildNumber::Normal { index: _ }) => PathClass::AddressChain,
        None | Some(ChildNumber::Hardened { index: _ }) => PathClass::AccountLevel,
    })
}

/// Derives the requested chain paths from a mnemonic: engine BIP 32
/// (`anvil_sign::derive_xprv`) over BIP 39's seed. The returned `xprv`
/// fields are SECRET (module doc).
pub fn derive_from_mnemonic_typed(
    words: Vec<String>,
    passphrase: Option<String>,
    paths: Vec<String>,
    profile: ChainProfile,
) -> Result<SeedView, SeedRefusal> {
    let mnemonic_seed = mnemonic_seed(&words, passphrase.as_deref())?;
    let master = master_xprv(mnemonic_seed, profile)?;
    let mut chain_paths = Vec::new();
    for path in &paths {
        chain_paths.push(path_derivation(&master.to_string(), path)?);
    }
    let secp = Secp256k1::signing_only();
    Ok(SeedView {
        profile: profile.to_string(),
        master_fingerprint_hex: master.fingerprint(&secp).to_string(),
        chain_paths,
    })
}

/// Paginates addresses along one chain path: the path's key derived
/// forward by each requested index. Returns public material only.
pub fn derive_addresses_typed(
    words: Vec<String>,
    passphrase: Option<String>,
    path: &str,
    profile: ChainProfile,
    start_index: u32,
    count: u32,
) -> Result<Vec<DerivedAddress>, SeedRefusal> {
    if !(1..=20).contains(&count) {
        return Err(SeedRefusal::PaginationCount { count });
    }
    // The window is non-hardened space: every index below 2^31, checked
    // once up front so no page starts deriving and dies mid-way.
    let last = u64::from(start_index) + u64::from(count - 1);
    if last >= 1u64 << 31 {
        return Err(SeedRefusal::PageIndexRange {
            start_index,
            detail: "the page's last index must stay below 2^31 (the non-hardened space)"
                .to_string(),
        });
    }
    let parsed = parse_bip32_path(path)?;
    // Address listing paginates the path's non-hardened children: a
    // path ending at an account node names no addresses (the UI asks
    // for the keys there instead).
    match parsed.as_ref().last() {
        Some(ChildNumber::Normal { index: _ }) => {}
        None | Some(ChildNumber::Hardened { index: _ }) => {
            return Err(SeedRefusal::PathShape {
                path: path.to_string(),
                detail: "the path ends at an account node (a hardened component, or the master itself); address listing needs a chain whose last component is non-hardened".to_string(),
            });
        }
    }
    let kind = address_kind(&parsed, path)?;
    let mnemonic_seed = mnemonic_seed(&words, passphrase.as_deref())?;
    let master = master_xprv(mnemonic_seed, profile)?;
    let chain_key =
        derive_xprv(&master.to_string(), &parsed).map_err(|error| SeedRefusal::PathShape {
            path: path.to_string(),
            detail: error.to_string(),
        })?;
    let chain_key_string = chain_key.to_string();
    let secp = Secp256k1::signing_only();
    let mut page = Vec::new();
    for index in start_index..=start_index + (count - 1) {
        // count <= 20 and the window check bound the range below 2^31,
        // so from_normal_idx cannot refuse here.
        let child_number = ChildNumber::from_normal_idx(index)
            .expect("the window was validated below the non-hardened space");
        let leaf = derive_xprv(&chain_key_string, &DerivationPath::from(vec![child_number]))
            .map_err(|error| SeedRefusal::PageIndexRange {
                start_index,
                detail: error.to_string(),
            })?;
        let pubkey = Xpub::from_priv(&secp, &leaf).public_key;
        let address = address_for_kind(pubkey.into(), kind, profile).map_err(|error| {
            SeedRefusal::PathShape {
                path: path.to_string(),
                detail: error.to_string(),
            }
        })?;
        page.push(DerivedAddress {
            index,
            address: address.to_string(),
            pubkey_hex: pubkey.to_string(),
        });
    }
    Ok(page)
}

/// One index row of the all-kinds table: the same account's first
/// four standard purposes side by side (the iancoleman-style spread,
/// extended: taproot rides beside the legacy kinds). Every entry
/// derives from its own purpose path, so the pubkeys differ per kind.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DerivedAddressKinds {
    /// The address index along each chain (the shared leaf number).
    pub index: u32,
    /// Per kind, in the door's fixed order: BIP 44 (P2PKH), BIP 49
    /// (P2SH-P2WPKH), BIP 84 (P2WPKH), BIP 86 (P2TR).
    pub pubkeys: [String; 4],
    /// The addresses in the same fixed order.
    pub addresses: [String; 4],
    /// The leaf private keys in WIF, the same fixed order.
    pub wifs: [String; 4],
}

/// The ALL-KINDS table door: one pass over the mnemonic (the seed is
/// computed once), the four standard purpose chains derived for the
/// account and change branch, the requested page of leaf indices
/// carried across every kind. The paths are composed through the
/// same parsers the single-kind door runs, so a shape refusal here
/// reads exactly like that door's.
pub fn derive_address_kinds_typed(
    words: Vec<String>,
    passphrase: Option<String>,
    account: u32,
    change: u32,
    start_index: u32,
    count: u32,
    profile: ChainProfile,
) -> Result<Vec<DerivedAddressKinds>, SeedRefusal> {
    if !(1..=20).contains(&count) {
        return Err(SeedRefusal::PaginationCount { count });
    }
    // The window is non-hardened space: every index below 2^31,
    // checked once up front so no page starts deriving and dies
    // mid-way (the single-kind door's own rule).
    let last = u64::from(start_index) + u64::from(count - 1);
    if last >= 1u64 << 31 {
        return Err(SeedRefusal::PageIndexRange {
            start_index,
            detail: "the page's last index must stay below 2^31 (the non-hardened space)"
                .to_string(),
        });
    }
    let coin = preset::coin_type_component(profile);
    let purposes: [(u32, ChainKind); 4] = [
        (44, ChainKind::P2pkh),
        (49, ChainKind::P2shP2wpkh),
        (84, ChainKind::P2wpkh),
        (86, ChainKind::P2tr),
    ];
    let mnemonic_seed = mnemonic_seed(&words, passphrase.as_deref())?;
    let master = master_xprv(mnemonic_seed, profile)?;
    let master_string = master.to_string();
    let secp = Secp256k1::signing_only();
    let mut table = Vec::new();
    for index in start_index..=start_index + (count - 1) {
        let child_number = ChildNumber::from_normal_idx(index)
            .expect("the window was validated below the non-hardened space");
        let mut pubkeys: [String; 4] = Default::default();
        let mut addresses: [String; 4] = Default::default();
        let mut wifs: [String; 4] = Default::default();
        for (slot, (purpose, kind)) in purposes.iter().enumerate() {
            let path = format!("m/{purpose}'/{coin}'/{account}'/{change}/{index}");
            let parsed = parse_bip32_path(&path)?;
            let chain_key =
                derive_xprv(&master_string, &parsed).map_err(|error| SeedRefusal::PathShape {
                    path: path.clone(),
                    detail: error.to_string(),
                })?;
            let chain_string = chain_key.to_string();
            let leaf = derive_xprv(&chain_string, &DerivationPath::from(vec![child_number]))
                .map_err(|error| SeedRefusal::PageIndexRange {
                    start_index,
                    detail: error.to_string(),
                })?;
            let pubkey = Xpub::from_priv(&secp, &leaf).public_key;
            let address = address_for_kind(pubkey.into(), *kind, profile).map_err(|error| {
                SeedRefusal::PathShape {
                    path: path.clone(),
                    detail: error.to_string(),
                }
            })?;
            pubkeys[slot] = pubkey.to_string();
            addresses[slot] = address.to_string();
            wifs[slot] = crate::sign::derived_key_wif_typed(&leaf.to_string(), profile).map_err(
                |error| SeedRefusal::PathShape {
                    path: path.clone(),
                    detail: error.detail,
                },
            )?;
        }
        table.push(DerivedAddressKinds {
            index,
            pubkeys,
            addresses,
            wifs,
        });
    }
    Ok(table)
}

// --- seams the doors above share ---------------------------------------------

/// Draws fresh OS CSPRNG bytes through the sanctioned seam; a refusal
/// fails the request closed (no fallback source exists).
fn draw_os_entropy(bytes: &mut [u8]) -> Result<(), SeedRefusal> {
    randomness::rngs::SysRng
        .try_fill_bytes(bytes)
        .map_err(|error| SeedRefusal::EntropySource {
            detail: error.to_string(),
        })
}

/// Parses the boundary JSON into validated observations, rejecting
/// impossible die outcomes (the type system cannot range-check u8 in
/// serde) and malformed hex pastes. An empty or whitespace-only
/// string is the empty list: the UI sends `[]`, but this is the trust
/// boundary, and the door -- not the caller -- owns the wire
/// contract, so a bare empty string from any caller means "no
/// observations" instead of a parse error. Only here, once: every
/// door reads its observations through this parse.
fn parse_observations(observations_json: &str) -> Result<Vec<Observation>, SeedRefusal> {
    if observations_json.trim().is_empty() {
        return Ok(Vec::new());
    }
    let entries: Vec<ObservationEntry> =
        serde_json::from_str(observations_json).map_err(|error| {
            SeedRefusal::ObservationsUnreadable {
                detail: error.to_string(),
            }
        })?;
    validate_entries(&entries)
}

/// Validates wire entries into the canonical observations, rejecting
/// impossible die outcomes and malformed hex pastes. Both doors read
/// their observations through here: the JSON text doors after the
/// serde parse, the typed `*_from_entries` doors directly.
fn validate_entries(entries: &[ObservationEntry]) -> Result<Vec<Observation>, SeedRefusal> {
    entries
        .iter()
        .enumerate()
        .map(|(position, entry)| match entry {
            ObservationEntry::Coin { outcome } => Ok(Observation::Coin { outcome: *outcome }),
            ObservationEntry::Dice { outcome } => {
                if !(1..=6).contains(outcome) {
                    return Err(SeedRefusal::ObservationOutcome {
                        position,
                        detail: format!("a die shows 1 to 6, got {outcome}"),
                    });
                }
                Ok(Observation::Dice { outcome: *outcome })
            }
            ObservationEntry::Hex { hex } => {
                let bytes = hex_paste_bytes(hex)?;
                Ok(Observation::Hex { bytes })
            }
        })
        .collect()
}

/// Whether a hex paste passes the observation stream's shape law:
/// an even number of hex characters (0-9, a-f, A-F) within the
/// door's byte cap. The live progress line's predicate; the door's
/// own parse ([`hex_paste_bytes`]) stays the authority.
pub fn hex_paste_shaped(paste: &str) -> bool {
    paste.len().is_multiple_of(2)
        && paste.len() <= MAX_HEX_PASTE_BYTES * 2
        && paste.chars().all(|character| character.is_ascii_hexdigit())
}

/// Parses a hex paste into its bytes: an even-length string of hex
/// characters, within the size cap. The canonical bytes are the
/// paste's only trace in the observation stream (case and any
/// non-hex spelling cannot survive).
fn hex_paste_bytes(paste: &str) -> Result<Vec<u8>, SeedRefusal> {
    let shape_ok = paste.len().is_multiple_of(2)
        && paste.chars().all(|character| character.is_ascii_hexdigit());
    if !shape_ok {
        return Err(SeedRefusal::HexPasteUnreadable {
            detail: "enter the hex bytes only: an even number of hex characters (0-9, a-f, A-F)"
                .to_string(),
        });
    }
    let bytes = <Vec<u8> as bitcoin::hex::FromHex>::from_hex(paste).map_err(|error| {
        SeedRefusal::HexPasteUnreadable {
            detail: error.to_string(),
        }
    })?;
    if bytes.len() > MAX_HEX_PASTE_BYTES {
        return Err(SeedRefusal::HexPasteTooLong {
            provided: bytes.len(),
        });
    }
    Ok(bytes)
}

/// The mask's hash input: the fixed domain tag followed by each
/// observation's canonical bytes (the module doc's canonical encoding,
/// byte for byte): coin/dice two bytes each, hex a source byte, its
/// length, and its bytes.
fn canonical_stream(observations: &[Observation]) -> Vec<u8> {
    let mut stream = Vec::with_capacity(ENTROPY_DOMAIN_TAG.len() + 3 * observations.len());
    stream.extend_from_slice(ENTROPY_DOMAIN_TAG);
    for observation in observations {
        match observation {
            Observation::Coin { outcome } => {
                stream.push(0x00);
                stream.push(match outcome {
                    CoinOutcome::Heads => 0x00,
                    CoinOutcome::Tails => 0x01,
                });
            }
            Observation::Dice { outcome } => {
                stream.push(0x01);
                stream.push(*outcome);
            }
            Observation::Hex { bytes } => {
                stream.push(0x02);
                let length = u16::try_from(bytes.len())
                    .expect("the parse cap bounds hex pastes at 1024 bytes");
                stream.extend_from_slice(&length.to_be_bytes());
                stream.extend_from_slice(bytes);
            }
        }
    }
    stream
}

/// The domain-separated supplemental mask: SHA-256 over the canonical
/// stream, truncated to the OS draw's length by the caller.
fn supplemental_mask(observations: &[Observation]) -> [u8; 32] {
    sha256::Hash::hash(&canonical_stream(observations)).to_byte_array()
}

/// The supplemental-entropy sentence: observation counts and their
/// nominal centipoints. Facts only; never a quality claim; the hex
/// paste's insufficiency is named explicitly.
fn supplemental_note(observations: &[Observation]) -> String {
    if observations.is_empty() {
        return "No supplemental observations: the entropy is the OS CSPRNG draw alone."
            .to_string();
    }
    let (coins, dice, hex_bytes) = observations.iter().fold(
        (0u64, 0u64, 0u64),
        |(coins, dice, hex_bytes), observation| match observation {
            Observation::Coin { outcome: _ } => (coins + 1, dice, hex_bytes),
            Observation::Dice { outcome: _ } => (coins, dice + 1, hex_bytes),
            Observation::Hex { bytes } => (
                coins,
                dice,
                hex_bytes + u64::try_from(bytes.len()).expect("usize is at most u64"),
            ),
        },
    );
    let nominal = nominal_centipoints(observations);
    format!(
        "Supplemented with {coins} coin toss(es), {dice} dice roll(s) and {hex_bytes} hex byte(s); nominal supplement {nominal} centipoints (bits x 100, assuming fair sources). Supplemental randomness never replaces the OS CSPRNG and is never a quality measure. Hex bytes enter only as supplemental material mixed under the OS draw: a hex paste alone never generates a mnemonic."
    )
}

/// The BIP 39 seed: PBKDF2-HMAC-SHA512, 2048 rounds, over the parsed
/// phrase and the NFKD-normalized passphrase (empty when absent).
fn mnemonic_seed(words: &[String], passphrase: Option<&str>) -> Result<[u8; 64], SeedRefusal> {
    let phrase = words.join(" ");
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &phrase).map_err(|error| {
        SeedRefusal::MnemonicUnreadable {
            detail: error.to_string(),
        }
    })?;
    Ok(mnemonic.to_seed(passphrase.unwrap_or("")))
}

/// The master xprv for a BIP 39 seed under the profile's network.
fn master_xprv(seed: [u8; 64], profile: ChainProfile) -> Result<Xpriv, SeedRefusal> {
    Ok(Xpriv::new_master(Network::from(profile), &seed)
        .expect("a 64-byte BIP 39 seed always yields a master key"))
}

/// One path's full derivation view (the xprv is SECRET). The keys
/// are at exactly the submitted path, whatever it is: the address
/// rendering is the address door's business, not this one's.
fn path_derivation(master_xprv: &str, path_str: &str) -> Result<PathDerivation, SeedRefusal> {
    let path = parse_bip32_path(path_str)?;
    let child = derive_xprv(master_xprv, &path).map_err(|error| SeedRefusal::PathShape {
        path: path_str.to_string(),
        detail: error.to_string(),
    })?;
    let secp = Secp256k1::signing_only();
    let xpub = Xpub::from_priv(&secp, &child);
    Ok(PathDerivation {
        path: path_str.to_string(),
        xprv: child.to_string(),
        xpub: xpub.to_string(),
        fingerprint_hex: child.fingerprint(&secp).to_string(),
    })
}

/// The script kind each purpose preset implies (BIP 44/49/84/86).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainKind {
    /// P2PKH (BIP 44).
    P2pkh,
    /// P2SH-P2WPKH (BIP 49).
    P2shP2wpkh,
    /// P2WPKH (BIP 84).
    P2wpkh,
    /// P2TR key path (BIP 86).
    P2tr,
}

/// Validates a BIP 32 path's SYNTAX and nothing else: any depth,
/// hardened and non-hardened components mixed as BIP 32 allows. Only
/// malformed paths are refused, each with the named reason: a bad
/// charset, a component index outside BIP 32's 31-bit space, a depth
/// past the 255 limit.
fn parse_bip32_path(path_str: &str) -> Result<DerivationPath, SeedRefusal> {
    // The submitted path names its root ("m" or "M"): the empty
    // string is not a path, it is nothing.
    if !path_str.starts_with(['m', 'M']) {
        return Err(SeedRefusal::PathShape {
            path: path_str.to_string(),
            detail: "the path must name its master root: start with 'm'".to_string(),
        });
    }
    path_str
        .parse::<DerivationPath>()
        .map_err(|error| SeedRefusal::PathShape {
            path: path_str.to_string(),
            detail: format!("not a valid BIP 32 derivation path: {error}"),
        })
}

/// The script kind the path's first component implies for ADDRESS
/// LISTING (BIP 44/49/84/86). A path whose first component is not a
/// standard hardened purpose implies no address kind, so no address
/// can be rendered for it; the keys at the path itself derive fine.
fn address_kind(path: &DerivationPath, path_str: &str) -> Result<ChainKind, SeedRefusal> {
    // The arm's catch-all absorbs the open u32 index space of
    // ChildNumber (any value other than the four presets); every
    // refusal test pins one of those values.
    match path.as_ref().first() {
        Some(ChildNumber::Hardened { index: 44 }) => Ok(ChainKind::P2pkh),
        Some(ChildNumber::Hardened { index: 49 }) => Ok(ChainKind::P2shP2wpkh),
        Some(ChildNumber::Hardened { index: 84 }) => Ok(ChainKind::P2wpkh),
        Some(ChildNumber::Hardened { index: 86 }) => Ok(ChainKind::P2tr),
        _ => Err(SeedRefusal::PathPurpose {
            path: path_str.to_string(),
        }),
    }
}

/// The chain key's address in the kind the purpose preset named.
fn address_for_kind(
    pubkey: bitcoin::PublicKey,
    kind: ChainKind,
    profile: ChainProfile,
) -> Result<bitcoin::Address, anvil_keys::pubkey::PubkeyError> {
    match kind {
        ChainKind::P2pkh => Ok(anvil_keys::pubkey::p2pkh_address(&pubkey, profile)),
        ChainKind::P2shP2wpkh => anvil_keys::pubkey::p2sh_p2wpkh_address(&pubkey, profile),
        ChainKind::P2wpkh => anvil_keys::pubkey::p2wpkh_address(&pubkey, profile),
        ChainKind::P2tr => Ok(anvil_keys::pubkey::p2tr_address(&pubkey, profile)),
    }
}

/// A list length as u64 (usize is never wider than u64 on a supported target).
fn observation_count<T>(items: &[T]) -> u64 {
    u64::try_from(items.len()).expect("usize is at most u64")
}

// --- the BIP 48 multisig preset (paths only; the addresses are the UI's) ---

/// One resolved BIP 48 preset: the path string, the script kind it
/// names, and the account versions the level's keys serialize under
/// (SLIP-0132's multisig registry; the network and kind pick among
/// them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bip48PathView {
    /// The resolved path, e.g. `m/48'/0'/0'/1'`.
    pub path: String,
    /// The script kind the level names: "P2SH-P2WSH" (level 0') or
    /// "P2WSH" (levels 1' and 2').
    pub script: String,
    /// The registered account versions this level serializes under,
    /// in registry order (private/public, mainnet/testnet family).
    pub account_versions: Vec<String>,
}

/// Resolves the BIP 48 preset from its components: coin type,
/// account, script level (0, 1, or 2).
pub fn bip48_path_typed(
    coin: u32,
    account: u32,
    script_version: u32,
) -> Result<Bip48PathView, SeedRefusal> {
    let script = bip48_script_version(script_version)?;
    let path = anvil_keys::bip48::Bip48Path {
        coin,
        account,
        script,
    };
    Ok(bip48_path_view(path))
}

/// Parses a BIP 48 path string and resolves it (the render's inverse).
pub fn bip48_path_parse_typed(path: &str) -> Result<Bip48PathView, SeedRefusal> {
    let parsed = anvil_keys::bip48::parse(path).map_err(|error| SeedRefusal::Bip48Path {
        detail: error.to_string(),
    })?;
    Ok(bip48_path_view(parsed))
}

/// The script level from its component value (0, 1, 2), named refusal
/// outside.
fn bip48_script_version(
    component: u32,
) -> Result<anvil_keys::bip48::Bip48ScriptVersion, SeedRefusal> {
    anvil_keys::bip48::Bip48ScriptVersion::from_component(component).ok_or(SeedRefusal::Bip48Path {
        detail: format!(
            "the BIP 48 script version must be 0' (P2SH-P2WSH), 1' or 2' (P2WSH), got {component}'"
        ),
    })
}

/// The view: the rendered path, the script label, and the level's
/// registered account versions.
fn bip48_path_view(path: anvil_keys::bip48::Bip48Path) -> Bip48PathView {
    Bip48PathView {
        path: anvil_keys::bip48::render(path),
        script: path.script.script_label().to_string(),
        account_versions: anvil_keys::AccountVersion::bip48_script_versions(path.script)
            .iter()
            .map(|version| version.to_string())
            .collect(),
    }
}

/// Compare the same NFKD text that BIP 39 uses, without trimming whitespace.
pub fn passphrase_changes_wallet(previous_raw: &str, draft_raw: &str) -> bool {
    let mut previous = std::borrow::Cow::Borrowed(previous_raw);
    let mut draft = std::borrow::Cow::Borrowed(draft_raw);
    Mnemonic::normalize_utf8_cow(&mut previous);
    Mnemonic::normalize_utf8_cow(&mut draft);
    previous != draft
}

#[cfg(test)]
mod tests;
