//! Output report types the CLI owns (the library reports they extend carry
//! no serde surface of their own). Every JSON document of the binary is the
//! serialization of one report struct here or in a library crate; money never
//! appears as a float.

/// `anvil tx decode` JSON envelope for the optional views. Without
/// `--structure`/`--prevout`, JSON is the decode report alone; each view
/// appears only when requested, so `--structure` alone keeps its historical
/// `{transaction, structure}` shape.
#[derive(Debug, serde::Serialize)]
pub struct DecodeEnvelope<'a> {
    /// Structured facts of the parsed transaction.
    pub transaction: &'a anvil_core::DecodeReport,
    /// Byte-level layout of the raw serialization (`--structure`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub structure: Option<&'a anvil_core::StructureReport>,
    /// Fee view over the supplied prevout values (`--prevout`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee: Option<FeeReport>,
}

/// `anvil tx validate --prevout ...` JSON envelope: the validity report plus
/// the fee view. Attached only when the transaction parsed -- with no parsed
/// inputs there is no fee question to answer, and the parse error in the raw
/// report is the verdict.
#[derive(Debug, serde::Serialize)]
pub struct ValidityEnvelope<'a> {
    /// Layered validity status.
    pub validity: &'a anvil_core::ValidityReport,
    /// Fee view over the supplied prevout values.
    pub fee: FeeReport,
}

/// Fee display for `tx decode`/`tx validate` when `--prevout` values are
/// supplied. Built from anvil-core's fee module: exact-or-unknown, never a
/// fabricated number (spec section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeReport {
    /// Every input's prevout value was supplied.
    Exact {
        /// Fee in integer satoshis (inputs minus outputs).
        fee_sats: u64,
        /// Fee rate rounded DOWN to whole sat/vbyte -- anvil-core's named
        /// floor rounding; its ceiling accessor stays library-side.
        sat_per_vbyte_floor: u64,
    },
    /// Some inputs lack a supplied prevout value.
    Unknown {
        /// How many inputs' prevout values were not supplied.
        missing_count: usize,
    },
}

/// `anvil tx replay-mark` report: what the mark appended and what it costs.
/// Printed as JSON on stderr; the stdout channel carries the marked
/// transaction hex, the same channel split `tx edit` uses.
#[derive(Debug, serde::Serialize)]
pub struct ReplayMarkReport {
    /// Chain profile the mark targets (context only; never guessed from
    /// the bytes).
    pub profile: String,
    /// Mark payload length in bytes.
    pub payload_bytes: usize,
    /// Index of the appended OP_RETURN output (always the last output).
    pub op_return_index: usize,
    /// vsize before the mark, in vbytes.
    pub vsize_before: usize,
    /// vsize after the mark, in vbytes.
    pub vsize_after: usize,
    /// Fee view over the supplied prevout values.
    pub fee: ReplayMarkFee,
    /// Tracked input signatures the append invalidated.
    pub invalidated_inputs: Vec<anvil_core::InvalidatedInput>,
    /// Standardness warnings the mark raised (spec section 9).
    pub warnings: Vec<anvil_core::EditWarning>,
}

/// Fee view of a replay mark. The absolute fee never changes (the mark
/// appends a zero-value output); the fee RATE drops because the transaction
/// grows. Without prevout coverage the fee is unknown with the missing
/// count, never fabricated (spec section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReplayMarkFee {
    /// Prevout values covered every input.
    Exact {
        /// Fee in integer satoshis (identical before and after the mark).
        fee_sats: u64,
        /// Fee change in satoshis; zero for the zero-value mark.
        fee_delta_sats: u64,
        /// Fee rate before the mark, sat/vbyte floor.
        sat_per_vbyte_floor_before: u64,
        /// Fee rate after the mark, sat/vbyte floor.
        sat_per_vbyte_floor_after: u64,
    },
    /// Some inputs lack a supplied prevout value.
    Unknown {
        /// How many inputs' prevout values were not supplied.
        missing_count: usize,
    },
}

/// `anvil psbt inspect` JSON envelope: the library's full-field inspection
/// report (flattened, serialized verbatim) plus the fee view computed on the
/// same seam as `tx decode` -- exact when every input's value is known from
/// the PSBT's own UTXO data, unknown-with-missing-count otherwise.
#[derive(Debug, serde::Serialize)]
pub struct PsbtInspectEnvelope<'a> {
    /// Full-field PSBT report from anvil-psbt.
    #[serde(flatten)]
    pub psbt: &'a anvil_psbt::InspectReport,
    /// Fee view over the PSBT's own UTXO values.
    pub fee: FeeReport,
}

/// What `anvil sighash explain` produced: either the digest explanation (with
/// the verification verdict when `--sig`/`--pubkey` were supplied), or the
/// explicit taproot state where the digest cannot be computed without the
/// prevout data it commits to. Nothing is claimed that was not checked
/// (spec sections 7 and 12).
#[derive(Debug, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SighashExplainReport {
    /// The digest was computed by the engine; the verdict is present only
    /// when signature and key material were supplied.
    Explained {
        /// Engine-computed digest, algorithm, mode decomposition, coverage.
        /// Boxed: the report carries it only in this variant.
        explanation: Box<anvil_core::SighashExplanation>,
        /// Signature-layer verdict, when `--sig`/`--pubkey` were supplied.
        #[serde(skip_serializing_if = "Option::is_none")]
        verdict: Option<anvil_core::SignatureValidity>,
    },
    /// No digest was computed: a taproot signature commits to every
    /// prevout's amount and scriptPubKey, and `missing` inputs' prevouts
    /// were not supplied. Rendering this state is the honest answer; no
    /// digest is fabricated from partial data.
    TaprootNeedsPrevouts {
        /// The taproot input being analyzed.
        input: usize,
        /// How many prevouts the digest needs that were not supplied.
        missing: usize,
    },
}

/// `anvil psbt sign` per-input summary, printed as JSON on stderr for every
/// run: which inputs were signed, how, and what was warned. The stdout
/// channel carries the signed PSBT itself.
#[derive(Debug, serde::Serialize)]
pub struct PsbtSignReport {
    /// One row per requested input index, in request order.
    pub inputs: Vec<PsbtSignInputReport>,
}

/// One signed input's facts.
#[derive(Debug, serde::Serialize)]
pub struct PsbtSignInputReport {
    /// The input index as requested.
    pub index: usize,
    /// The input's type in the PSBT inspector/finalizer vocabulary.
    pub input_type: anvil_psbt::InputType,
    /// Whether this run added the partial signature; `false` means an
    /// existing signature for this key was kept unchanged.
    pub signature_added: bool,
    /// Typed warnings raised for this input.
    pub warnings: Vec<PsbtSignWarning>,
}

/// Warnings `anvil psbt sign` can raise for one input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, strum::Display)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum PsbtSignWarning {
    /// A partial signature for this key was already present; it is kept
    /// unchanged (deterministic signing would reproduce it).
    ExistingSignatureKept,
}

/// `anvil sign message` report.
#[derive(Debug, serde::Serialize)]
pub struct MessageSignReport {
    /// The signature in Core's `signmessage` base64 form (recoverable
    /// ECDSA, 65-byte compact).
    pub signature: String,
    /// The signing address: the P2PKH address of the key's public form
    /// (compressed or uncompressed, matching the key encoding), which
    /// Core's `verifymessage` accepts.
    pub address: String,
    /// Canonical profile name the address was rendered for.
    pub profile: String,
}

/// `anvil key derive` report. The `xprv` field carries secret key material
/// BY DESIGN: the command's purpose is deriving keys for CLI composition,
/// so its output is local-only and must never be piped to logs, telemetry,
/// or shared files.
#[derive(Debug, serde::Serialize)]
pub struct KeyDeriveReport {
    /// The derived child key, serialized xprv (secret material by design).
    pub xprv: String,
    /// Fingerprint of the child key, hex.
    pub fingerprint: String,
    /// Fingerprint of the parent key, hex.
    pub parent_fingerprint: String,
}

/// `anvil script assemble` report.
#[derive(Debug, serde::Serialize)]
pub struct AssembleReport {
    /// Assembled script bytes, hex.
    pub hex: String,
    /// Core-compatible asm of the assembled script.
    pub asm: String,
    /// Script size in bytes.
    pub size: usize,
}

/// `anvil script disassemble` report.
#[derive(Debug, serde::Serialize)]
pub struct DisassembleReport {
    /// Core-compatible asm string.
    pub asm: String,
    /// Script size in bytes.
    pub size: usize,
}

/// `anvil script inspect` report: the script and each parsed instruction.
#[derive(Debug, serde::Serialize)]
pub struct ScriptInspectReport {
    /// Script bytes, hex.
    pub script_hex: String,
    /// Script size in bytes.
    pub size: usize,
    /// Parsed instructions with byte offsets.
    pub items: Vec<ScriptItemReport>,
}

/// One parsed instruction of `anvil script inspect`.
#[derive(Debug, serde::Serialize)]
pub struct ScriptItemReport {
    /// Byte offset of the instruction's first byte within the script.
    pub offset: usize,
    /// Opcode (or push-form) byte, rendered as `0xNN`.
    pub opcode: String,
    /// Core opcode name; `None` for direct push bytes 0x00..=0x4e, which have
    /// no name row in Core's table.
    pub name: Option<String>,
    /// Pushed data bytes, hex; `Some` only for data pushes.
    pub data_hex: Option<String>,
    /// Whether the push encoding is minimal per Core's `CheckMinimalPush`;
    /// `Some` only for data pushes.
    pub minimal: Option<bool>,
    /// `true` when the push's data runs past the end of the script.
    pub truncated: bool,
}

/// `anvil address encode` report.
#[derive(Debug, serde::Serialize)]
pub struct AddressEncoded {
    /// Canonical profile name the address was encoded for.
    pub profile: String,
    /// Encoded address string.
    pub address: String,
}

/// How `anvil key inspect` recognized its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
#[strum(serialize_all = "snake_case")]
pub enum KeyInputKind {
    /// Wallet-import-format string.
    Wif,
    /// 64-character private-key hex.
    PrivkeyHex,
    /// Serialized extended private key.
    Xprv,
    /// Serialized extended public key.
    Xpub,
}

/// `anvil key inspect` report: public material only. A field flags secret
/// presence; no secret bytes appear anywhere in the document.
#[derive(Debug, serde::Serialize)]
pub struct KeyInspectReport {
    /// How the input was recognized.
    pub input_kind: String,
    /// Canonical profile name the key was validated against.
    pub profile: String,
    /// Compression flag carried by the encoding; `Some` for WIF (which
    /// carries the flag), `None` for private-key hex (which does not).
    pub compressed: Option<bool>,
    /// Public key, 33-byte compressed serialization, hex.
    pub pubkey_compressed: String,
    /// Public key, 65-byte uncompressed serialization, hex.
    pub pubkey_uncompressed: String,
    /// Hash160 of the compressed public key, hex.
    pub hash160_compressed: String,
    /// Hash160 of the uncompressed public key, hex.
    pub hash160_uncompressed: String,
    /// Addresses derived from the public material.
    pub addresses: KeyAddresses,
    /// `true` when the source material contains a secret key; the secret
    /// bytes themselves are never printed.
    pub has_secret_material: bool,
    /// BIP 32 layout fields, present only for extended keys.
    pub extended: Option<ExtendedKeyFields>,
}

/// Addresses derived from one key's public material.
#[derive(Debug, serde::Serialize)]
pub struct KeyAddresses {
    /// P2PKH paying to the compressed key's hash.
    pub p2pkh_compressed_key: String,
    /// P2PKH paying to the uncompressed key's hash.
    pub p2pkh_uncompressed_key: String,
    /// P2WPKH of the compressed key.
    pub p2wpkh: String,
    /// P2SH-P2WPKH of the compressed key.
    pub p2sh_p2wpkh: String,
    /// P2TR with the compressed key as untweaked internal key.
    pub p2tr: String,
}

/// BIP 32 layout fields of an inspected extended key.
#[derive(Debug, serde::Serialize)]
pub struct ExtendedKeyFields {
    /// Derivation depth from the master key (0 for the master).
    pub depth: u8,
    /// Parent key fingerprint, hex.
    pub parent_fingerprint: String,
    /// Child number in BIP 32 display form (for example `5` or `5'`).
    pub child_number: String,
    /// Child number as the raw 32-bit consensus value.
    pub child_number_raw: u32,
    /// Whether the child number is hardened.
    pub hardened: bool,
    /// Chain code, hex.
    pub chain_code: String,
    /// Public key of the extended key, hex; an xprv's key payload is a
    /// secret, so its derived public key is shown instead.
    pub pubkey: String,
}
