//! Output report types the CLI owns (the library reports they extend carry
//! no serde surface of their own). Every JSON document of the binary is the
//! serialization of one report struct here or in a library crate; money never
//! appears as a float.

use anvil_chain::ChainProfile;
use bitcoin::hex::DisplayHex as _;
use std::time::Duration;

/// `anvil tx decode` JSON envelope for the optional views. Without
/// `--structure`/`--prevout`, JSON is the decode report alone (the shape
/// the demo harness and regtest scripts consume); with either view the
/// envelope carries them, plus the user-supplied profile label when one
/// was given.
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
    /// The user-supplied profile label (the human channel's `profile:`
    /// line); decode itself is profile-independent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// `anvil tx validate` JSON envelope: the validity report plus the output
/// context. The profile is a required flag of the command (the human
/// channel always prints it), so the JSON always carries it; the fee view
/// is attached only when the transaction parsed -- with no parsed inputs
/// there is no fee question to answer, and the parse error in the
/// validity report is the verdict.
#[derive(Debug, serde::Serialize)]
pub struct ValidityEnvelope<'a> {
    /// Layered validity status.
    pub validity: &'a anvil_core::ValidityReport,
    /// The required profile label (the human channel's `profile:` line).
    pub profile: String,
    /// Fee view over the supplied prevout values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee: Option<FeeReport>,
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

/// `anvil tx dust` report: one standardness dust verdict per output, in
/// output order. Standardness, not consensus: a dust output is
/// consensus-valid but Core's default relay policy will not forward it.
#[derive(Debug, serde::Serialize)]
pub struct DustReport {
    /// Chain profile shown as context; the dust check is
    /// profile-independent.
    pub profile: String,
    /// Per-output verdicts, in output order.
    pub outputs: Vec<DustRowReport>,
}

/// One output's dust facts.
#[derive(Debug, serde::Serialize)]
pub struct DustRowReport {
    /// Output index, in output order.
    pub index: usize,
    /// Output value in integer satoshis.
    pub value_sat: u64,
    /// The standardness dust verdict.
    pub verdict: DustVerdictReport,
}

/// Dust verdict for one output, in the CLI's tagged JSON vocabulary;
/// mirror of anvil-core's `DustCheck` (a new engine variant fails the
/// `From` until it is mirrored).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum DustVerdictReport {
    /// Value is at or above the minimal non-dust amount.
    NotDust,
    /// Value is below the minimal non-dust amount for this script.
    Dust {
        /// The smallest non-dust value for this scriptPubKey, integer
        /// satoshis.
        minimal_non_dust_sat: u64,
    },
}

impl From<anvil_core::DustCheck> for DustVerdictReport {
    fn from(check: anvil_core::DustCheck) -> Self {
        match check {
            anvil_core::DustCheck::NotDust => Self::NotDust,
            anvil_core::DustCheck::Dust { minimal_non_dust } => Self::Dust {
                minimal_non_dust_sat: minimal_non_dust.to_sat(),
            },
        }
    }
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

/// One transaction's analysis facts for `tx rbf-check` and `tx cpfp`:
/// identity, size, and the fee view over the supplied prevout values
/// (exact or unknown-with-missing-count, never fabricated).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AnalysisTxRow {
    /// txid, display order.
    pub txid: String,
    /// Virtual size in vbytes.
    pub vsize: usize,
    /// Fee view over the supplied prevout values.
    pub fee: FeeReport,
}

/// `anvil tx rbf-check` report: the parsed event (candidate, replaced set,
/// relay parameter) and the BIP 125 verdict. Mirrors anvil-analysis's
/// typed verdict, which carries no serde surface of its own.
#[derive(Debug, serde::Serialize)]
pub struct RbfCheckReport {
    /// Requested profile (context labeling; the rules are
    /// profile-independent).
    pub profile: String,
    /// The incremental relay fee the bandwidth rule used, whole sat/vbyte.
    pub incremental_relay_sat_per_vbyte: u64,
    /// The candidate replacement transaction.
    pub candidate: AnalysisTxRow,
    /// The replaced transactions, in command-line order.
    pub replaced: Vec<AnalysisTxRow>,
    /// The BIP 125 decision.
    pub verdict: RbfVerdictReport,
}

/// The BIP 125 verdict, mirrored from anvil-analysis's `RbfVerdict` plus
/// the CLI's third state: without full prevout coverage the fee rules are
/// UNDECIDABLE (the library's plain-data shape has no unknown-fee state,
/// so the check runs only over fully covered fee data).
#[derive(Debug, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum RbfVerdictReport {
    /// Every rule passes; the replacement is valid per BIP 125.
    Allowed,
    /// At least one rule fails; every failure is reported, in rule order.
    Rejected {
        /// The failed rules with their evidence.
        failures: Vec<RbfFailureReport>,
    },
    /// Fee rules undecided: some input's prevout value was not supplied.
    /// The missing outpoints are named; nothing is guessed.
    FeeUndecidable {
        /// The outpoints whose prevout value was not supplied, sorted.
        missing_prevouts: Vec<String>,
    },
}

/// One failed BIP 125 rule with its evidence, mirrored from
/// anvil-analysis's `RbfRuleFailure` (exhaustively, so an upstream rule
/// addition fails the build here too).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum RbfFailureReport {
    /// Every replaced transaction must signal replaceability.
    ReplacedTxNotSignaled {
        /// The txids of the replaced transactions that did not signal.
        txids: Vec<String>,
    },
    /// The candidate replaces nothing.
    NoConflicts,
    /// The candidate's fee is not strictly higher than the replaced fees.
    AbsoluteFee {
        /// The candidate's fee in satoshis.
        candidate_fee_sat: u64,
        /// The smallest qualifying fee in satoshis.
        minimum_fee_sat: u64,
    },
    /// The candidate's fee does not cover its own bandwidth at the
    /// incremental relay fee.
    FeeRate {
        /// The candidate's fee in satoshis.
        candidate_fee_sat: u64,
        /// The smallest qualifying fee in satoshis.
        minimum_fee_sat: u64,
    },
    /// Too many replaced transactions (BIP 125's anti-DoS bound).
    ConflictCount {
        /// How many transactions the event replaces.
        count: usize,
        /// The BIP 125 bound.
        max: usize,
    },
    /// Candidate inputs that are neither spent by a replaced transaction
    /// nor known confirmed.
    NewUnconfirmedInputs {
        /// The candidate inputs that satisfy neither condition, sorted.
        outpoints: Vec<String>,
    },
}

/// `anvil tx cpfp` report: the package members, the target, and the
/// package verdict (effective rate + exact lift, or the unknown-fee
/// state).
#[derive(Debug, serde::Serialize)]
pub struct CpfpCheckReport {
    /// Requested profile (context labeling; the arithmetic is
    /// profile-independent).
    pub profile: String,
    /// The target rate the lift is measured against, whole sat/vbyte.
    pub target_sat_per_vbyte: u64,
    /// The paying child.
    pub child: AnalysisTxRow,
    /// The lifted parents, in command-line order.
    pub parents: Vec<AnalysisTxRow>,
    /// The package decision.
    pub verdict: CpfpVerdictReport,
}

/// The CPFP package verdict: the fee analysis when every member's fee is
/// decidable, the explicit unknown state otherwise (never a fabricated
/// rate).
#[derive(Debug, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum CpfpVerdictReport {
    /// The package's effective fee rate and the exact lift requirement.
    Analyzed {
        /// Every member's fee over every member's vsize.
        effective_fee_rate: PackageRateReport,
        /// What the sponsor side must add for the target.
        lift: LiftReport,
    },
    /// Fee undecided: some input's prevout value was not supplied.
    FeeUnknown {
        /// The outpoints whose prevout value was not supplied, sorted.
        missing_prevouts: Vec<String>,
    },
}

/// The package's effective fee rate as an exact sat/vbyte fraction plus
/// its named floor rounding (sats over vbytes, no float).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PackageRateReport {
    /// Pooled package fee in integer satoshis.
    pub fee_sats: u64,
    /// Pooled package vsize in vbytes.
    pub vsize: u64,
    /// The rate rounded DOWN to whole sat/vbyte.
    pub sat_per_vbyte_floor: u64,
}

/// The exact lift requirement, mirrored from anvil-analysis's
/// `LiftRequirement`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "lift", rename_all = "snake_case")]
pub enum LiftReport {
    /// The package already meets the target.
    AlreadyAtTarget,
    /// The sponsor side must add exactly this many satoshis of fee.
    Requires {
        /// Additional fee in integer satoshis.
        additional_fee_sat: u64,
    },
}

/// `anvil tx replay-check` report: the replay exposure of a transaction
/// pair, mirrored from anvil-analysis's `ReplayExposure`. The profiles
/// name the compared chains; the verdict is a STRUCTURAL fact only and
/// makes no replay-protection claim.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct ReplayCheckReport {
    /// Profile the first transaction belongs to.
    pub first_profile: String,
    /// Profile the second (candidate) transaction belongs to.
    pub second_profile: String,
    /// Outpoints both transactions spend, sorted and deduplicated,
    /// TXID:VOUT (display order).
    pub shared_outpoints: Vec<String>,
    /// How the two output lists relate.
    pub outputs_relation: OutputsRelationReport,
    /// The structural verdict.
    pub verdict: ReplayVerdictReport,
}

/// How the two output lists relate, mirrored.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "relation", rename_all = "snake_case")]
pub enum OutputsRelationReport {
    /// Identical outputs in identical order.
    Identical,
    /// Common prefix preserved; each appended output is classified.
    Appended {
        /// The appended outputs in order.
        appended: Vec<AppendedOutputReport>,
    },
    /// Reordered, removed, or modified outputs.
    Changed,
}

/// One appended output's shape, mirrored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppendedOutputReport {
    /// The canonical zero-value OP_RETURN replay mark.
    CanonicalMark,
    /// A zero-value OP_RETURN that is not the canonical mark.
    OtherOpReturn,
    /// Any other output, including a nonzero-value OP_RETURN.
    Other,
}

/// The structural replay verdict, mirrored.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ReplayVerdictReport {
    /// No shared outpoint: independent spends.
    Distinct,
    /// Same txid: one transaction on both chains, rebroadcast is a no-op.
    SameTx,
    /// Shared outpoints and no mark: a signature valid on one chain
    /// replays on the other.
    ReplayablePair,
    /// Shared outpoints and the candidate carries at least one mark.
    /// STRUCTURAL ONLY: the chain-restriction effect stays unverified
    /// (DESIGN.md Chain profiles).
    Marked {
        /// Which marks the candidate carries.
        coverage: MarkCoverageReport,
    },
}

/// The candidate's zero-value OP_RETURN marks, counted by payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct MarkCoverageReport {
    /// Marks carrying the canonical 81-byte payload.
    pub canonical_marks: usize,
    /// Marks carrying any other payload.
    pub other_marks: usize,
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
    /// The kept partial signature does not verify against the input's
    /// recomputed digest: it is stale or foreign, and it is reported so it
    /// is never presented as spendable (it stays: BIP 174 co-signing
    /// preserves another signer's entry).
    KeptSignatureNotVerifying,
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

/// `anvil key decompress` report: the uncompressed form of one public key.
#[derive(Debug, serde::Serialize)]
pub struct KeyDecompressReport {
    /// Public key, 65-byte uncompressed serialization, hex.
    pub pubkey_uncompressed: String,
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

/// `anvil address compare` report: the explicit profile, each address's
/// typed facts, and the comparison verdict (the UI bridge's comparison
/// rule: payload equality first, then kind equality).
#[derive(Debug, serde::Serialize)]
pub struct AddressCompareReport {
    /// Chain profile both addresses were decoded under (explicit, never
    /// guessed).
    pub profile: String,
    /// First address's facts.
    pub address_a: AddressSideReport,
    /// Second address's facts.
    pub address_b: AddressSideReport,
    /// The comparison verdict.
    pub verdict: AddressVerdictReport,
}

/// One compared address's typed facts.
#[derive(Debug, serde::Serialize)]
pub struct AddressSideReport {
    /// The verbatim input string.
    pub original: String,
    /// The address type the payload encumbers.
    pub kind: anvil_keys::AddressKind,
}

/// The comparison verdict of `anvil address compare`.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum AddressVerdictReport {
    /// Both addresses pay the same kind to the same bytes.
    SameRecipient {
        /// The shared address kind.
        kind: anvil_keys::AddressKind,
        /// The shared payload bytes, hex.
        payload_hex: String,
    },
    /// Same address kind, different payload bytes: two distinct
    /// recipients of the same type.
    SameKindDifferentPayload {
        /// The shared address kind.
        kind: anvil_keys::AddressKind,
    },
    /// Different address kinds.
    DifferentKind {
        /// The first address's kind.
        kind_a: anvil_keys::AddressKind,
        /// The second address's kind.
        kind_b: anvil_keys::AddressKind,
    },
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

/// `anvil node probe` report, printed as JSON on stderr for every run; the
/// stdout channel carries the human form (the same split `psbt sign`
/// uses). Mirrors anvil-node's Debug-only report types, which carry no
/// serde surface of their own.
#[derive(Debug, serde::Serialize)]
pub struct NodeProbeReport {
    /// Host as dialed.
    pub host: String,
    /// Port as dialed.
    pub port: u16,
    /// Canonical profile name the probe ran under (context labeling; the
    /// profile is never guessed from the target).
    pub profile: String,
    /// Network magic of the requested profile, hex; every received frame
    /// was checked against these bytes.
    pub magic: String,
    /// What the connection attempt and handshake produced.
    pub outcome: NodeProbeOutcome,
}

impl NodeProbeReport {
    /// Builds the report from the library's probe report plus the profile
    /// that named the magic (the library report carries the magic bytes,
    /// never the profile; several profiles share a magic, so the profile
    /// cannot be recovered from them).
    pub fn from_library(report: anvil_node::ProbeReport, profile: ChainProfile) -> Self {
        Self {
            host: report.host,
            port: report.port,
            profile: profile.to_string(),
            magic: report.magic.as_hex().to_string(),
            outcome: NodeProbeOutcome::from(report.outcome),
        }
    }
}

/// The probe's tagged verdict, mirrored. Unreachable is a verdict, not an
/// error: the probe completed and learned the node is unreachable.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum NodeProbeOutcome {
    /// The connection could not be established at all.
    Unreachable {
        /// Why the connection failed.
        cause: NodeUnreachableCause,
    },
    /// The node completed the P2P v1 handshake with us.
    Handshaked {
        /// Monotonic TCP connect latency, microseconds.
        connect_latency_us: u64,
        /// Everything the peer's `version` message carried.
        peer: NodePeerInfo,
        /// The peer sent `wtxidrelay` (BIP 339).
        wtxidrelay: bool,
        /// The peer sent `sendaddrv2`.
        sendaddrv2: bool,
        /// The peer sent a `ping`, which the probe answered with `pong`.
        ping_received: bool,
    },
}

impl From<anvil_node::SessionReport> for NodeProbeOutcome {
    fn from(session: anvil_node::SessionReport) -> Self {
        Self::Handshaked {
            connect_latency_us: connect_latency_us(session.connect_latency),
            peer: NodePeerInfo::from(session.peer),
            wtxidrelay: session.wtxidrelay,
            sendaddrv2: session.sendaddrv2,
            ping_received: session.ping_received,
        }
    }
}

impl From<anvil_node::ProbeOutcome> for NodeProbeOutcome {
    fn from(outcome: anvil_node::ProbeOutcome) -> Self {
        match outcome {
            anvil_node::ProbeOutcome::Unreachable(cause) => Self::Unreachable {
                cause: NodeUnreachableCause::from(cause),
            },
            anvil_node::ProbeOutcome::Handshaked(session) => Self::from(session),
        }
    }
}

/// Why the node was unreachable, mirrored with the OS error kept as text
/// (the error itself is not serializable data).
#[derive(Debug, serde::Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum NodeUnreachableCause {
    /// The host name did not resolve to any address.
    HostUnresolved,
    /// The connect attempt ran past the probe deadline.
    TimedOut,
    /// The OS failed the connection attempt (refused, network
    /// unreachable, ...).
    Io {
        /// The OS error's text.
        error: String,
    },
}

impl From<anvil_node::UnreachableCause> for NodeUnreachableCause {
    fn from(cause: anvil_node::UnreachableCause) -> Self {
        match cause {
            anvil_node::UnreachableCause::HostUnresolved => Self::HostUnresolved,
            anvil_node::UnreachableCause::TimedOut => Self::TimedOut,
            anvil_node::UnreachableCause::Io(error) => Self::Io {
                error: error.to_string(),
            },
        }
    }
}

impl NodeUnreachableCause {
    /// The human cause line: the library's own wording for the typed
    /// causes, the OS error's text for I/O (the library's Display is
    /// consumed by the conversion, so the wordings are pinned by tests).
    pub fn cause_text(&self) -> &str {
        match self {
            Self::HostUnresolved => "host name did not resolve to any address",
            Self::TimedOut => "connection attempt timed out",
            Self::Io { error } => error,
        }
    }
}

/// The peer's `version` message fields, mirrored.
#[derive(Debug, serde::Serialize)]
pub struct NodePeerInfo {
    /// The peer's protocol version (e.g. 70016).
    pub protocol_version: i32,
    /// The raw services bitmask; the named decode is in `services_named`.
    pub services: u64,
    /// The services bitmask decoded to Bitcoin Core's flag names.
    pub services_named: String,
    /// The peer's user agent, terminal-safe: control characters (a
    /// hostile peer's terminal escape sequences) are escaped before any
    /// terminal renders them.
    pub user_agent: String,
    /// The peer's claimed chain height at handshake time.
    pub start_height: i32,
    /// Whether the peer announced it will relay transactions to us.
    pub relay: bool,
}

impl From<anvil_node::PeerInfo> for NodePeerInfo {
    fn from(peer: anvil_node::PeerInfo) -> Self {
        Self {
            protocol_version: peer.protocol_version,
            services: peer.services,
            services_named: peer.services_named(),
            user_agent: peer.user_agent_display(),
            start_height: peer.start_height,
            relay: peer.relay,
        }
    }
}

/// Connect latency in microseconds. The latency is bounded by the
/// caller-named timeout, and a timeout the CLI can express is seconds-scale:
/// u64 microseconds (a 584,942-year span) cannot be exceeded by a real
/// connect against it.
fn connect_latency_us(latency: Duration) -> u64 {
    u64::try_from(latency.as_micros()).expect(
        "latency is bounded by the caller-named timeout; u64 microseconds spans 584,942 years",
    )
}

/// `anvil tx to-psbt` report, printed as JSON on stderr; the stdout
/// channel carries the PSBT base64 (the same split `tx replay-mark` uses).
#[derive(Debug, serde::Serialize)]
pub struct ToPsbtReport {
    /// Canonical profile name the command ran under (context labeling; a
    /// transaction carries no network data, so the profile is never
    /// guessed from the bytes).
    pub profile: String,
    /// txid of the unsigned transaction, display order.
    pub txid: String,
    /// Input count of the constructed PSBT.
    pub input_count: usize,
    /// Output count of the constructed PSBT.
    pub output_count: usize,
    /// Per-input facts, in input order.
    pub inputs: Vec<ToPsbtInputReport>,
}

/// One constructed input's facts: what the transaction itself knows.
#[derive(Debug, serde::Serialize)]
pub struct ToPsbtInputReport {
    /// Input index.
    pub index: usize,
    /// Outpoint txid of the spent output, display order.
    pub outpoint_txid: String,
    /// Outpoint index of the spent output.
    pub outpoint_vout: u32,
    /// Raw sequence value.
    pub sequence: u32,
    /// What the constructor knows about the spent output.
    pub utxo: UtxoKnowledge,
}

/// What the constructor knows about an input's spent output. A raw
/// unsigned transaction carries no UTXO data, so the creator role records
/// none; the enum is the typed knowledge state, ready for an updater
/// seam that supplies witness/non-witness UTXOs later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "knowledge", rename_all = "snake_case")]
pub enum UtxoKnowledge {
    /// No UTXO information is knowable from the transaction itself.
    Unknown,
}

/// `anvil rpc check` report: the node's chain identity facts against the
/// requested profile. Human form on stdout, this JSON on stderr.
#[derive(Debug, serde::Serialize)]
pub struct RpcCheckReport {
    /// Requested profile (context labeling; never guessed from the node).
    pub profile: String,
    /// Host as dialed.
    pub host: String,
    /// Port as dialed (config port or the profile's Core default).
    pub port: u16,
    /// Chain name the profile requires (Core's chainparams name).
    pub chain_expected: String,
    /// Chain name the node reported in getblockchaininfo.
    pub chain_reported: String,
    /// Whether the two chain names match.
    pub chains_match: bool,
    /// The node's tip height.
    pub blocks: u64,
    /// The node's header-chain height.
    pub headers: u64,
    /// The node's tip block hash, hex.
    pub best_block_hash: String,
    /// Whether the node is in initial block download.
    pub initial_block_download: bool,
}

/// `anvil rpc utxos` report: one row per requested outpoint.
#[derive(Debug, serde::Serialize)]
pub struct RpcUtxosReport {
    /// Requested profile.
    pub profile: String,
    /// Host as dialed.
    pub host: String,
    /// Port as dialed.
    pub port: u16,
    /// Per-outpoint rows, in request order.
    pub utxos: Vec<RpcUtxoRow>,
}

/// One outpoint's fetch result.
#[derive(Debug, serde::Serialize)]
pub struct RpcUtxoRow {
    /// The requested outpoint, TXID:VOUT (display order).
    pub outpoint: String,
    /// What the node answered.
    pub state: RpcUtxoState,
}

/// The typed state of one outpoint lookup.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcUtxoState {
    /// The node reports the output unspent: exact satoshis (parsed from
    /// the node's decimal token with integer arithmetic), the locally
    /// classified script type, and confirmations.
    Unspent {
        /// Output value in integer satoshis.
        amount_sats: u64,
        /// Locally classified script type (the decode vocabulary).
        script_type: anvil_core::ScriptClass,
        /// scriptPubKey bytes, hex.
        script_pubkey_hex: String,
        /// Confirmations (0 for a mempool UTXO).
        confirmations: u64,
    },
    /// The node answered null: the outpoint is spent or unknown to the
    /// node (gettxout cannot distinguish the two).
    Absent,
}

/// `anvil rpc fee` report: the node's estimate viewed in integer satoshis.
/// The insufficient-data and shapeless answers are typed refusals (exit 3)
/// before a report exists, so the report only carries the rate case.
#[derive(Debug, serde::Serialize)]
pub struct RpcFeeReport {
    /// Requested profile.
    pub profile: String,
    /// The confirmation target that was requested, in blocks.
    pub target_blocks: u32,
    /// Feerate in integer satoshis per kilovbyte (exact from the token).
    pub sat_per_kvbyte: u64,
    /// Feerate floored to whole satoshis per vbyte (kilovbyte / 1000).
    pub sat_per_vbyte_floor: u64,
    /// The horizon the node actually targeted.
    pub blocks: u64,
}

/// `anvil rpc broadcast` report: the full pre-broadcast display of spec
/// section 16. Human form on stdout, this JSON on stderr; with `--yes` the
/// outcome carries the send. The dry run builds this report OFFLINE only.
#[derive(Debug, serde::Serialize)]
pub struct RpcBroadcastReport {
    /// Requested profile (the network shown before any send).
    pub profile: String,
    /// Locally computed txid (display order), never taken from the node.
    pub txid: String,
    /// The exact raw transaction hex as supplied.
    pub raw_tx_hex: String,
    /// Per-input facts, in input order.
    pub inputs: Vec<RpcBroadcastInput>,
    /// Per-output facts, in output order.
    pub outputs: Vec<RpcBroadcastOutput>,
    /// Total input value when prevout coverage was complete; None means
    /// some inputs lack a supplied value (the fee view says which).
    pub total_in_sats: Option<u64>,
    /// Total output value in integer satoshis.
    pub total_out_sats: u64,
    /// The fee view over the supplied prevout values.
    pub fee: FeeReport,
    /// The signature-material layer's per-input status (present material
    /// is a candidate, not a verified signature).
    pub signatures: anvil_core::SignatureLayer,
    /// Standardness warnings over the outputs.
    pub warnings: Vec<RpcBroadcastWarning>,
    /// What happened.
    pub outcome: RpcBroadcastOutcome,
}

/// One broadcast input's facts.
#[derive(Debug, serde::Serialize)]
pub struct RpcBroadcastInput {
    /// Input index.
    pub index: usize,
    /// Outpoint txid (display order).
    pub previous_txid: String,
    /// Outpoint index.
    pub previous_vout: u32,
    /// Raw sequence value.
    pub sequence: u32,
    /// Whether the sequence signals BIP 125 replaceability.
    pub rbf: bool,
}

/// One broadcast output's facts.
#[derive(Debug, serde::Serialize)]
pub struct RpcBroadcastOutput {
    /// Output index.
    pub index: usize,
    /// Output value in integer satoshis.
    pub value_sats: u64,
    /// Locally classified script type.
    pub script_type: anvil_core::ScriptClass,
    /// The address this output pays, when the script encodes one for the
    /// requested profile; None for scripts without an address form.
    pub address: Option<String>,
    /// scriptPubKey bytes, hex.
    pub script_pubkey_hex: String,
}

/// The typed broadcast warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RpcBroadcastWarning {
    /// The output is dust under standard relay policy.
    DustOutput {
        /// The output's index.
        index: usize,
        /// The value below which the output is dust (its minimal
        /// non-dust bound).
        minimal_non_dust_sats: u64,
    },
}

/// The broadcast outcome: the dry run, the pre-flight-refused send, or
/// the node's acceptance.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RpcBroadcastOutcome {
    /// Nothing was sent; no byte reached any socket.
    DryRun,
    /// The node accepted the transaction after the pre-flight
    /// connection check passed.
    Sent {
        /// The node's echoed txid (its acceptance token:
        /// sendrawtransaction's reply, parsed strictly as a Txid), not a
        /// locally computed one; the report's summary `txid` field stays
        /// the locally computed one.
        txid: String,
        /// The pre-flight connection check that approved the send (the
        /// same report `anvil rpc check` builds).
        preflight: RpcCheckReport,
    },
    /// The pre-flight connection check refused the send: nothing was
    /// sent.
    Refused {
        /// Why the destination was not verified.
        refusal: RpcBroadcastRefusal,
    },
}

/// The typed pre-flight refusal of `anvil rpc broadcast --yes`: the
/// destination was not verified, so nothing left the machine.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum RpcBroadcastRefusal {
    /// The node answered the pre-flight with a chain other than the
    /// profile requires; the check report rides as the evidence.
    ChainMismatch {
        /// The pre-flight's check report (its chains_match is false by
        /// construction).
        preflight: RpcCheckReport,
    },
    /// No valid getblockchaininfo came back: the node was unreachable,
    /// refused the credentials, or answered unusable bytes. The
    /// failure's own message rides as the evidence.
    Unreachable {
        /// The failed pre-flight call's own message.
        detail: String,
    },
}

/// `anvil network electrum-fetch` report: the server, the transport and
/// verification mode, the first-use pin when one was recorded, and one
/// row per requested transaction.
#[derive(Debug, serde::Serialize)]
pub struct ElectrumFetchReport {
    /// The server, normalized `host:port`.
    pub server: String,
    /// The transport and verification mode the flags chose.
    pub transport: ElectrumTransportMode,
    /// The pin recorded on a TOFU first connect, when it happened.
    pub new_pin: Option<ElectrumPinReport>,
    /// One row per requested transaction, request order.
    pub rows: Vec<ElectrumFetchRow>,
}

/// The transport and verification mode of the fetch.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "transport", rename_all = "snake_case")]
pub enum ElectrumTransportMode {
    /// TLS with the named certificate policy.
    Tls {
        /// The certificate policy.
        verification: ElectrumVerificationReport,
    },
    /// Plaintext TCP: nothing to verify.
    Plain,
}

/// The TLS certificate policy, for the report.
#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElectrumVerificationReport {
    /// Trust on first use, pinned in the known-hosts store.
    Tofu,
    /// Pinned to an explicit certificate file.
    PinnedCert,
    /// Not verified (the honest flag): encrypted, unauthenticated.
    Unverified,
}

/// The first-use pin worth announcing: the recorded fingerprint and
/// whether the same certificate verified against the public roots.
#[derive(Debug, serde::Serialize)]
pub struct ElectrumPinReport {
    /// The SHA-256 fingerprint, hex.
    pub fingerprint: String,
    /// Whether the certificate chains to a public root (a self-signed
    /// server's does not).
    pub publicly_verified: bool,
}

/// One requested transaction's outcome.
#[derive(Debug, serde::Serialize)]
pub struct ElectrumFetchRow {
    /// The requested txid (display order).
    pub txid: String,
    /// Fetched or failed, with the cause.
    pub state: ElectrumFetchState,
}

/// One fetch outcome: the raw hex, or the typed failure.
#[derive(Debug, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ElectrumFetchState {
    /// The server returned the transaction: the raw hex, txid-checked.
    Fetched {
        /// The raw transaction hex.
        raw_hex: String,
    },
    /// The server refused or answered off-target; the batch continued.
    Failed {
        /// Why the item failed.
        cause: ElectrumFetchCauseRow,
    },
}

/// The per-item failure causes.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ElectrumFetchCauseRow {
    /// The server answered with a JSON-RPC error object.
    Rpc {
        /// The JSON-RPC error code the server sent.
        code: i64,
        /// The server's error message, quoted as-is.
        message: String,
    },
    /// The result field was not decodable transaction hex.
    NotTransactionHex,
    /// The decoded transaction's txid is not the requested one.
    WrongTransaction {
        /// The txid of what the server actually sent.
        actual_txid: String,
    },
}
