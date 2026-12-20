//! Argument surface: the clap command tree and its value parsers.
//!
//! Names follow spec section 18; deviations are documented in README.md.
//! Argument parsing stays shape-only: strings, integers, and enums. Anything
//! content-level (hex, addresses, keys, transaction ids) is validated in the
//! command modules so failures classify as data errors (exit code 3), not
//! usage errors.

use anvil_chain::ChainProfile;
use anvil_core::SighashMode;
use clap::{Args, Parser, Subcommand, ValueEnum};
use strum::IntoEnumIterator;

// TODO(file-io): spec-18 file-based input/output is deferred -- stdin `-` covers scripting today; --in/--out file flags land with the PSBT commands that need file formats.

/// `anvil`: offline Bitcoin transaction workbench.
#[derive(Debug, Parser)]
#[command(
    name = "anvil",
    version,
    propagate_version = true,
    about = "Offline Bitcoin transaction workbench (no network, no secret output)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level command groups.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Decode, validate, diff, and edit raw transactions.
    Tx(TxCommand),
    /// Assemble, disassemble, and inspect Bitcoin Script.
    Script(ScriptCommand),
    /// Decode and encode addresses.
    Address(AddressCommand),
    /// Inspect keys and extended keys; secret bytes are never printed.
    Key(KeyCommand),
    /// Inspect, combine, finalize, extract, and edit PSBTs (BIP 174).
    Psbt(PsbtCommand),
    /// Explain what a signature commits to and verify one signature.
    Sighash(SighashCommand),
}

/// `anvil psbt ...`
#[derive(Debug, Args)]
pub struct PsbtCommand {
    #[command(subcommand)]
    pub subcommand: PsbtSubcommand,
}

/// PSBT subcommands.
#[derive(Debug, Subcommand)]
pub enum PsbtSubcommand {
    /// Full-field inspection with the per-input missing-information report.
    Inspect(PsbtInspectArgs),
    /// Merge PSBTs per BIP 174; conflicting data is refused, never picked.
    Combine(PsbtCombineArgs),
    /// Finalize supported input types into a finalized PSBT.
    Finalize(PsbtFinalizeArgs),
    /// Extract the finalized transaction hex.
    Extract(PsbtExtractArgs),
    /// Apply one explicit edit operation; nothing reorders implicitly.
    Edit(PsbtEditArgs),
}

/// Input encoding of a PSBT argument.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PsbtEncoding {
    /// Try hex, then base64; a string valid as both is read as hex.
    Auto,
    /// Force base64 (the BIP 174 interchange encoding).
    Base64,
    /// Force hex (the byte-level view).
    Hex,
}

/// Arguments of `anvil psbt inspect`.
#[derive(Debug, Args)]
pub struct PsbtInspectArgs {
    /// PSBT base64 or hex, or `-` to read standard input.
    pub psbt: String,
    /// Chain profile used to render addresses; the profile is never guessed
    /// from the PSBT (it carries no network data).
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Input encoding; the default auto-detects base64 vs hex.
    #[arg(long, value_enum, default_value_t = PsbtEncoding::Auto)]
    pub encoding: PsbtEncoding,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil psbt combine`.
#[derive(Debug, Args)]
pub struct PsbtCombineArgs {
    /// First PSBT (base64 or hex), or `-` to read standard input.
    pub psbt_a: String,
    /// Second PSBT (base64 or hex).
    pub psbt_b: String,
    /// Further PSBTs to fold into the merge, in order.
    pub more: Vec<String>,
    /// Input encoding; the default auto-detects base64 vs hex.
    #[arg(long, value_enum, default_value_t = PsbtEncoding::Auto)]
    pub encoding: PsbtEncoding,
}

/// Arguments of `anvil psbt finalize`.
#[derive(Debug, Args)]
pub struct PsbtFinalizeArgs {
    /// PSBT base64 or hex, or `-` to read standard input.
    pub psbt: String,
    /// Input encoding; the default auto-detects base64 vs hex.
    #[arg(long, value_enum, default_value_t = PsbtEncoding::Auto)]
    pub encoding: PsbtEncoding,
}

/// Arguments of `anvil psbt extract`.
#[derive(Debug, Args)]
pub struct PsbtExtractArgs {
    /// PSBT base64 or hex, or `-` to read standard input.
    pub psbt: String,
    /// Input encoding; the default auto-detects base64 vs hex.
    #[arg(long, value_enum, default_value_t = PsbtEncoding::Auto)]
    pub encoding: PsbtEncoding,
}

/// Arguments of `anvil psbt edit`: one operation over one PSBT.
#[derive(Debug, Args)]
pub struct PsbtEditArgs {
    #[command(subcommand)]
    pub op: PsbtEditOp,
}

/// The PSBT an edit operates on; flattened into every edit operation so
/// `--psbt` is accepted next to each operation's own arguments.
#[derive(Debug, Args)]
pub struct PsbtSource {
    /// PSBT to edit (base64 or hex), or `-` to read standard input.
    #[arg(long)]
    pub psbt: String,
    /// Input encoding; the default auto-detects base64 vs hex.
    #[arg(long, value_enum, default_value_t = PsbtEncoding::Auto)]
    pub encoding: PsbtEncoding,
}

/// PSBT edit operations, each wired to one anvil-psbt edit function.
#[derive(Debug, Subcommand)]
pub enum PsbtEditOp {
    /// Append an input spending the given previous outpoint. The new input's
    /// scriptSig stays empty: a PSBT's unsigned transaction carries no
    /// scriptSigs, so `psbt edit` has no scriptSig argument.
    AddInput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Previous outpoint txid (display order).
        txid: String,
        /// Previous output index.
        vout: u32,
        /// Sequence value.
        sequence: u32,
    },
    /// Append an output paying an address or a raw scriptPubKey hex.
    AddOutput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Chain profile the address must be valid on (spec section 20: a
        /// wrong-network address is rejected, never silently accepted).
        #[arg(long, value_parser = parse_profile)]
        profile: ChainProfile,
        /// Bitcoin address or scriptPubKey hex (addresses are tried first).
        address_or_script: String,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Set the value of the output at the given index.
    SetValue {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Output index to change.
        index: usize,
        /// New value in integer satoshis.
        value_sats: u64,
    },
    /// Set the sequence of the input at the given index.
    SetSequence {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Input index to change.
        index: usize,
        /// New sequence value.
        sequence: u32,
    },
    /// Set the locktime (raw consensus value: block height below
    /// 500000000, otherwise timestamp).
    SetLocktime {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Locktime in consensus form.
        locktime: u32,
    },
    /// Append an OP_RETURN output carrying the data. The value defaults to
    /// zero: an OP_RETURN output is unspendable, so a nonzero value is
    /// unrecoverable (the edit reports a warning, it does not refuse).
    AddOpReturn {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Data bytes to push after OP_RETURN, hex.
        data_hex: String,
        /// Value in satoshis; UNRECOVERABLE on an unspendable output.
        /// Defaults to zero.
        #[arg(long)]
        value: Option<u64>,
    },
}

/// `anvil sighash ...`
#[derive(Debug, Args)]
pub struct SighashCommand {
    #[command(subcommand)]
    pub subcommand: SighashSubcommand,
}

/// Sighash subcommands.
#[derive(Debug, Subcommand)]
pub enum SighashSubcommand {
    /// Explain what a signature over one input commits to, and optionally
    /// verify one signature against the recomputed digest.
    Explain(SighashExplainArgs),
}

/// Arguments of `anvil sighash explain`.
#[derive(Debug, Args)]
pub struct SighashExplainArgs {
    /// Raw transaction hex, or `-` to read standard input.
    pub tx: String,
    /// Input index to explain.
    #[arg(long)]
    pub input: usize,
    /// Sighash type name (DEFAULT, ALL, NONE, SINGLE, ALL|ANYONECANPAY,
    /// NONE|ANYONECANPAY, SINGLE|ANYONECANPAY).
    #[arg(long = "sighash-type", value_name = "NAME", value_parser = parse_sighash_type)]
    pub sighash_type: SighashMode,
    /// The output an input spends as TXID:VOUT:SATS:SCRIPT-HEX (repeatable).
    /// The digest commits to the value AND the scriptPubKey, so the script is
    /// part of the spec; a bare amount cannot produce a digest.
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS:SCRIPT")]
    pub prevout: Vec<String>,
    /// Verify this signature against the recomputed digest: strict DER with
    /// a sighash suffix for legacy/segwit v0, BIP 340 for taproot.
    #[arg(long, requires = "pubkey")]
    pub sig: Option<String>,
    /// Public key to verify under, hex (33/65 bytes ECDSA, 32 bytes x-only).
    #[arg(long, requires = "sig")]
    pub pubkey: Option<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// `anvil tx ...`
#[derive(Debug, Args)]
pub struct TxCommand {
    #[command(subcommand)]
    pub subcommand: TxSubcommand,
}

/// Transaction subcommands.
#[derive(Debug, Subcommand)]
pub enum TxSubcommand {
    /// Decode a raw transaction into structured facts (decode is not
    /// validation).
    Decode(TxDecodeArgs),
    /// Layered validity status: parse, structure, signature material.
    Validate(TxValidateArgs),
    /// Field-level diff of two raw transactions.
    Diff(TxDiffArgs),
    /// Apply one explicit edit operation; nothing reorders implicitly.
    Edit(EditArgs),
}

/// Arguments of `anvil tx decode`.
#[derive(Debug, Args)]
pub struct TxDecodeArgs {
    /// Raw transaction hex, or `-` to read standard input.
    pub tx: String,
    /// Chain profile shown as output context; decoding itself is
    /// profile-independent.
    #[arg(long, value_parser = parse_profile)]
    pub profile: Option<ChainProfile>,
    /// Append the byte-level structure view (offsets, varints, boundaries).
    #[arg(long)]
    pub structure: bool,
    /// Previous output value per outpoint as TXID:VOUT:SATS (repeatable).
    /// When the supplied values cover every input, the exact fee and its
    /// sat/vbyte rate (floor rounding) join the report; otherwise the fee is
    /// reported as unknown with the missing count, never fabricated.
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS")]
    pub prevout: Vec<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil tx validate`.
#[derive(Debug, Args)]
pub struct TxValidateArgs {
    /// Raw transaction hex, or `-` to read standard input.
    pub tx: String,
    /// Chain profile shown as output context; Phase 1 validity layers are
    /// profile-independent.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Previous output value per outpoint as TXID:VOUT:SATS (repeatable).
    /// When the supplied values cover every input, the exact fee and its
    /// sat/vbyte rate (floor rounding) join the report; otherwise the fee is
    /// reported as unknown with the missing count, never fabricated.
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS")]
    pub prevout: Vec<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil tx diff`.
#[derive(Debug, Args)]
pub struct TxDiffArgs {
    /// First transaction hex, or `-` to read standard input.
    pub tx_a: String,
    /// Second transaction hex, or `-` to read standard input.
    pub tx_b: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil tx edit`: one operation over one transaction.
#[derive(Debug, Args)]
pub struct EditArgs {
    #[command(subcommand)]
    pub op: EditOp,
}

/// The transaction an edit operates on; flattened into every edit operation
/// so `--tx` is accepted next to each operation's own arguments.
#[derive(Debug, Args)]
pub struct TxSource {
    /// Transaction hex to edit, or `-` to read standard input.
    #[arg(long)]
    pub tx: String,
}

/// Edit operations, each wired to one anvil-core edit function.
#[derive(Debug, Subcommand)]
pub enum EditOp {
    /// Append an input spending the given previous outpoint.
    AddInput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Previous outpoint txid (display order).
        txid: String,
        /// Previous output index.
        vout: u32,
        /// scriptSig hex; an empty string means an empty scriptSig.
        script_sig_hex: String,
        /// Sequence value.
        sequence: u32,
    },
    /// Append an output paying an address or a raw scriptPubKey hex.
    AddOutput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Chain profile the address must be valid on (spec section 20: a
        /// wrong-network address is rejected, never silently accepted).
        #[arg(long, value_parser = parse_profile)]
        profile: ChainProfile,
        /// Bitcoin address or scriptPubKey hex (addresses are tried first).
        address_or_script: String,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Remove the input at the given index.
    RemoveInput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Input index to remove.
        index: usize,
    },
    /// Remove the output at the given index.
    RemoveOutput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Output index to remove.
        index: usize,
    },
    /// Reorder inputs with an explicit permutation of all indices; the first
    /// value becomes the new input 0.
    ReorderInputs {
        #[command(flatten)]
        tx_source: TxSource,
        /// New order as old indices, one per input (a permutation of
        /// 0..input_count).
        #[arg(required = true)]
        order: Vec<usize>,
    },
    /// Reorder outputs with an explicit permutation of all indices; the first
    /// value becomes the new output 0.
    ReorderOutputs {
        #[command(flatten)]
        tx_source: TxSource,
        /// New order as old indices, one per output (a permutation of
        /// 0..output_count).
        #[arg(required = true)]
        order: Vec<usize>,
    },
    /// Set the transaction version.
    SetVersion {
        #[command(flatten)]
        tx_source: TxSource,
        /// Protocol version.
        ///
        /// Named `new_version` because clap reserves `version` for its
        /// auto-generated flag.
        new_version: i32,
    },
    /// Set the locktime (raw consensus value: block height below
    /// 500000000, otherwise timestamp).
    SetLocktime {
        #[command(flatten)]
        tx_source: TxSource,
        /// Locktime in consensus form.
        locktime: u32,
    },
    /// Set the sequence of the input at the given index.
    SetSequence {
        #[command(flatten)]
        tx_source: TxSource,
        /// Input index to change.
        index: usize,
        /// New sequence value.
        sequence: u32,
    },
}

/// `anvil script ...`
#[derive(Debug, Args)]
pub struct ScriptCommand {
    #[command(subcommand)]
    pub subcommand: ScriptSubcommand,
}

/// Script subcommands.
#[derive(Debug, Subcommand)]
pub enum ScriptSubcommand {
    /// Assemble an asm token string into script hex.
    Assemble(ScriptAssembleArgs),
    /// Show a script hex as Core-compatible asm.
    Disassemble(ScriptDisassembleArgs),
    /// Show a script hex as items with byte offsets and minimal-push flags.
    Inspect(ScriptInspectArgs),
}

/// Arguments of `anvil script assemble`.
#[derive(Debug, Args)]
pub struct ScriptAssembleArgs {
    /// Whitespace-separated asm tokens (opcode names, 0x-hex, decimals).
    pub tokens: String,
    /// Encoding mode: minimal is what Core's minimal-push rule accepts;
    /// non-minimal builds integers as script-number pushes and data via
    /// OP_PUSHDATA.
    #[arg(long, value_enum, default_value_t = AsmModeArg::Minimal)]
    pub mode: AsmModeArg,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Script assembly encoding mode.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AsmModeArg {
    /// Minimal encodings (default).
    Minimal,
    /// Deliberately non-minimal encodings.
    NonMinimal,
}

/// Arguments of `anvil script disassemble`.
#[derive(Debug, Args)]
pub struct ScriptDisassembleArgs {
    /// Script hex.
    pub script_hex: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil script inspect`.
#[derive(Debug, Args)]
pub struct ScriptInspectArgs {
    /// Script hex.
    pub script_hex: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// `anvil address ...`
#[derive(Debug, Args)]
pub struct AddressCommand {
    #[command(subcommand)]
    pub subcommand: AddressSubcommand,
}

/// Address subcommands.
#[derive(Debug, Subcommand)]
pub enum AddressSubcommand {
    /// Decode an address string against an explicit profile.
    Decode(AddressDecodeArgs),
    /// Encode an address from a hash, program, script, or public key.
    Encode(AddressEncodeArgs),
}

/// Arguments of `anvil address decode`.
#[derive(Debug, Args)]
pub struct AddressDecodeArgs {
    /// Address string.
    pub address: String,
    /// Chain profile the address must be valid on.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil address encode`; the profile applies to every form.
#[derive(Debug, Args)]
pub struct AddressEncodeArgs {
    #[command(subcommand)]
    pub kind: AddressEncodeKind,
    /// Chain profile to encode for.
    #[arg(long, global = true, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Address encoding forms.
#[derive(Debug, Subcommand)]
pub enum AddressEncodeKind {
    /// P2PKH from a 20-byte public-key hash.
    P2pkh {
        /// Hash160 of the public key, hex.
        hash_hex: String,
    },
    /// P2SH from a 20-byte script hash.
    P2sh {
        /// Hash160 of the redeem script, hex.
        hash_hex: String,
    },
    /// P2SH from the redeem script itself (enforces the 520-byte limit).
    P2shScript {
        /// Redeem script hex.
        script_hex: String,
    },
    /// P2WPKH from a compressed public key.
    P2wpkh {
        /// Public key hex (33-byte compressed form).
        pubkey_hex: String,
    },
    /// P2SH-P2WPKH (nested segwit) from a compressed public key.
    P2shP2wpkh {
        /// Public key hex (33-byte compressed form).
        pubkey_hex: String,
    },
    /// P2WSH from the witness script.
    P2wsh {
        /// Witness script hex.
        script_hex: String,
    },
    /// P2TR from an untweaked internal key with no merkle root.
    P2tr {
        /// Public key hex (33-byte compressed form).
        pubkey_hex: String,
    },
}

/// `anvil key ...`
#[derive(Debug, Args)]
pub struct KeyCommand {
    #[command(subcommand)]
    pub subcommand: KeySubcommand,
}

/// Key subcommands.
#[derive(Debug, Subcommand)]
pub enum KeySubcommand {
    /// Inspect a WIF, private-key hex, or extended key; the output contains
    /// public material only, never secret bytes.
    Inspect(KeyInspectArgs),
}

/// Arguments of `anvil key inspect`.
#[derive(Debug, Args)]
pub struct KeyInspectArgs {
    /// WIF, 64-character private-key hex, or serialized xpub/xprv; `-` reads
    /// the secret from standard input. Prefer `-`: a secret passed as an
    /// argument leaks via shell history and /proc cmdline (spec section 18).
    pub key: String,
    /// Chain profile the key encoding must belong to.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Output format of a command.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Format {
    /// Structured JSON of the command's report struct.
    Json,
    /// Line-based human rendering (one fact per line, integer satoshis).
    Human,
}

/// Parses a profile name case-insensitively ("mainnet", "Mainnet",
/// "MAINNET") by routing through ChainProfile's derived `EnumString` parse
/// with one ASCII-capitalize normalization; no hand-rolled variant scan.
fn parse_profile(name: &str) -> Result<ChainProfile, String> {
    // Canonical names are capitalized ("Mainnet", "Testnet3", ...), so
    // ASCII-capitalizing the lowercased input maps every casing to the
    // canonical name; a non-ASCII-boundary first byte skips the capitalize
    // and the derived parse rejects it.
    let mut capitalized = name.to_ascii_lowercase();
    if let Some(first) = capitalized.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    capitalized.parse::<ChainProfile>().map_err(|_| {
        let names: Vec<String> = ChainProfile::iter()
            .map(|profile| profile.to_string().to_ascii_lowercase())
            .collect();
        format!(
            "unknown profile {name:?}; valid profiles: {}",
            names.join(", ")
        )
    })
}

/// Parses a sighash type name case-insensitively ("ALL", "all",
/// "ALL|ANYONECANPAY", "all_anyone_can_pay") into SighashMode.
///
/// Hand-written because the boundary type lives in anvil-core, whose
/// `SighashMode` does not derive `EnumString`; the names are that enum's
/// variant spellings. A name added upstream without a row here fails the
/// parse loudly, it never maps to a wrong mode.
fn parse_sighash_type(name: &str) -> Result<SighashMode, String> {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "default" => Ok(SighashMode::Default),
        "all" => Ok(SighashMode::All),
        "none" => Ok(SighashMode::None),
        "single" => Ok(SighashMode::Single),
        "allanyonecanpay" => Ok(SighashMode::AllAnyoneCanPay),
        "noneanyonecanpay" => Ok(SighashMode::NoneAnyoneCanPay),
        "singleanyonecanpay" => Ok(SighashMode::SingleAnyoneCanPay),
        _ => Err(format!(
            "unknown sighash type {name:?}; valid names: DEFAULT, ALL, NONE, SINGLE, \
             ALL|ANYONECANPAY, NONE|ANYONECANPAY, SINGLE|ANYONECANPAY"
        )),
    }
}

#[cfg(test)]
mod tests;
