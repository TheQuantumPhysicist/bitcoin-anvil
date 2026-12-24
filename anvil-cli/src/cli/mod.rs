//! Argument surface: the clap command tree and its value parsers.
//!
//! Names follow spec section 18; deviations are documented in README.md.
//! Argument parsing stays shape-only: strings, integers, and enums. Anything
//! content-level (hex, addresses, keys, transaction ids) is validated in the
//! command modules so failures classify as data errors (exit code 3), not
//! usage errors.

use anvil_analysis::DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE;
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
    /// Inspect, combine, finalize, extract, edit, and sign PSBTs (BIP 174).
    Psbt(PsbtCommand),
    /// Explain what a signature commits to and verify one signature.
    Sighash(SighashCommand),
    /// Sign messages with a private key (Core's `signmessage` format).
    Sign(SignCommand),
    /// Probe one node's reachability (one explicit connection, one P2P
    /// handshake, one report).
    Node(NodeCommand),
    /// Optional Bitcoin Core RPC: explicit, user-initiated queries and the
    /// one explicit broadcast flow.
    Rpc(RpcCommand),
    /// Optional Electrum-server fetch: explicit, user-initiated parent
    /// transaction lookups over the Electrum JSON-RPC wire (native TCP).
    Network(NetworkCommand),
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
    /// Add partial signatures to named inputs; the key comes from stdin.
    Sign(PsbtSignArgs),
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
    /// Append an output paying a raw scriptPubKey given as hex (no address
    /// decoding: the bytes are the script).
    AddScriptOutput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// scriptPubKey hex.
        script_hex: String,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Append a bare multisig output: OP_<m> <keys...> OP_<n>
    /// OP_CHECKMULTISIG, assembled by the script assembler. Degenerate
    /// shapes are refused explicitly (m in 1..=n, n at most 20, the
    /// CHECKMULTISIG consensus limit; no smaller silent cap); a key count
    /// above the 3-key standardness limit is consensus-valid but
    /// non-standard to relay, so it is reported as a warning, never refused.
    AddMultisigOutput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Required signature count m (1..=n).
        #[arg(long)]
        required: usize,
        /// Public key hex (33 or 65 bytes), one per key, in script order.
        #[arg(long = "pubkey", required = true, value_name = "HEX")]
        pubkeys: Vec<String>,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Remove the input at the given index, transaction input and input
    /// map together. Signature metadata destroyed by the removal (the
    /// removed input's own included) is reported on stderr.
    RemoveInput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Input index to remove.
        index: usize,
    },
    /// Remove the output at the given index, transaction output and
    /// output map together. Invalidates signature metadata (the output set
    /// changed); reported on stderr.
    RemoveOutput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Output index to remove.
        index: usize,
    },
    /// Replace the input at the given index in place: the new input
    /// spends the given previous outpoint (the same shape as add-input,
    /// at an existing position), its scriptSig stays empty, and its map
    /// starts empty like an added input's. The signature metadata
    /// destroyed by the replacement (the replaced input's own included)
    /// is reported on stderr, as ONE report for the composed op.
    ReplaceInput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Input index to replace.
        index: usize,
        /// Previous outpoint txid (display order).
        txid: String,
        /// Previous output index.
        vout: u32,
        /// Sequence value.
        sequence: u32,
    },
    /// Replace the output at the given index in place: the raw
    /// scriptPubKey hex and value land at the existing position (the
    /// same shape as add-script-output). Invalidates signature metadata
    /// (the output set changed); reported on stderr, as ONE report for
    /// the composed op.
    ReplaceOutput {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Output index to replace.
        index: usize,
        /// scriptPubKey hex.
        script_hex: String,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Append the zero-value OP_RETURN replay mark with an explicit
    /// payload: exactly one of --payload-hex, --message, --default-mark.
    ReplayMark {
        #[command(flatten)]
        psbt_source: PsbtSource,
        #[command(flatten)]
        payload: ReplayMarkPayload,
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
    /// Replace the scriptPubKey of the output at the given index (the
    /// value is kept). Invalidates every input's signature metadata
    /// (signatures commit to the output set); reported on stderr.
    SetScriptPubkey {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Output index to change.
        index: usize,
        /// New scriptPubKey hex.
        script_pubkey_hex: String,
    },
    /// Set the redeem script of the input at the given index (P2SH
    /// inputs). Invalidates only that input's signature metadata
    /// (signatures commit to the scripts their validation goes
    /// through); reported on stderr.
    SetRedeemScript {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Input index to change.
        index: usize,
        /// Redeem script hex.
        script_hex: String,
    },
    /// Set the witness script of the input at the given index (P2WSH
    /// inputs). Invalidates only that input's signature metadata;
    /// reported on stderr.
    SetWitnessScript {
        #[command(flatten)]
        psbt_source: PsbtSource,
        /// Input index to change.
        index: usize,
        /// Witness script hex.
        script_hex: String,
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

/// Arguments of `anvil psbt sign`.
#[derive(Debug, Args)]
pub struct PsbtSignArgs {
    /// PSBT base64 or hex, or `-` to read standard input. `-` here AND in
    /// the key slot cannot both be served: standard input is read once per
    /// process.
    pub psbt: String,
    /// Chain profile the key encoding must belong to (the WIF version byte
    /// and the xprv version bytes are checked against it).
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Input index to sign (repeatable, at least one).
    #[arg(long, required = true)]
    pub input: Vec<usize>,
    /// BIP 32 derivation path applied to the xprv before signing (for
    /// example m/84'/0'/0'/0/0); a WIF carries no path.
    #[arg(long = "path", value_name = "BIP32_PATH")]
    pub path: Option<String>,
    /// Key material slot: `-` is the only accepted value, reading the WIF
    /// or xprv from standard input. There is no argv form for key material:
    /// argv leaks via shell history and /proc cmdline (spec section 18).
    #[arg(value_name = "KEY-FROM-STDIN", value_parser = stdin_only_key)]
    pub key: String,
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
    /// Per-output standardness dust verdicts (Core's default relay
    /// policy; standardness, not consensus).
    Dust(TxDustArgs),
    /// Apply one explicit edit operation; nothing reorders implicitly.
    Edit(EditArgs),
    /// Append the zero-value OP_RETURN replay mark (the replay-prevention
    /// convenience path; spec section 15's motivating workflow).
    ReplayMark(ReplayMarkArgs),
    /// Construct a PSBT from a raw unsigned transaction (BIP 174's
    /// creator role; the hardware handoff step of the replay recipe).
    ToPsbt(TxToPsbtArgs),
    /// BIP 125 replacement check: does the candidate validly replace the
    /// named transactions (anvil-analysis's typed per-rule verdict).
    RbfCheck(RbfCheckArgs),
    /// Child-pays-for-parent package fee analysis: the package's effective
    /// rate and the exact fee the sponsor side must add for a target.
    Cpfp(CpfpArgs),
    /// Cross-chain replay exposure of two transactions (structural facts
    /// only; spec section 15).
    ReplayCheck(ReplayCheckArgs),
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

/// Arguments of `anvil tx dust`.
#[derive(Debug, Args)]
pub struct TxDustArgs {
    /// Raw transaction hex, or `-` to read standard input.
    pub tx: String,
    /// Chain profile shown as output context; the dust check is
    /// profile-independent (Core's default relay policy, no profile data).
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil tx replay-mark`.
#[derive(Debug, Args)]
pub struct ReplayMarkArgs {
    /// Raw transaction hex to mark, or `-` to read standard input.
    pub tx: String,
    /// Chain profile the mark targets, shown as output context; the
    /// profile is never guessed from the bytes.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// The mark payload: exactly one of --payload-hex, --message, or
    /// --default-mark.
    #[command(flatten)]
    pub payload: ReplayMarkPayload,
    /// Previous output value per outpoint as TXID:VOUT:SATS (repeatable).
    /// When the supplied values cover every input, the report carries the
    /// exact fee and its floor rate before and after the mark; otherwise
    /// the fee is reported as unknown with the missing count, never
    /// fabricated.
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS")]
    pub prevout: Vec<String>,
}

/// Arguments of `anvil tx to-psbt`.
#[derive(Debug, Args)]
pub struct TxToPsbtArgs {
    /// Raw unsigned transaction hex, or `-` to read standard input.
    pub tx: String,
    /// Chain profile named as report context; a transaction carries no
    /// network data, so the profile is never guessed from the bytes.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
}

/// Arguments of `anvil tx rbf-check`.
#[derive(Debug, Args)]
pub struct RbfCheckArgs {
    /// Candidate replacement transaction hex, or `-` to read standard input.
    pub candidate_tx: String,
    /// Transactions the candidate replaces, hex (repeatable). Omitting the
    /// flag means the candidate replaces nothing, and the verdict reports
    /// exactly that (the BIP 125 conflicts failure).
    #[arg(long = "replaced", value_name = "TX")]
    pub replaced: Vec<String>,
    /// Chain profile shown as report context; the BIP 125 rules are
    /// profile-independent.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Incremental relay fee in whole satoshis per vbyte for the bandwidth
    /// rule (Core's default 1).
    #[arg(long, default_value_t = DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE)]
    pub incremental_relay: u64,
    /// Previous output value per outpoint as TXID:VOUT:SATS (repeatable),
    /// covering every input of the candidate AND of every replaced
    /// transaction. Without full coverage the fee rules are UNDECIDABLE and
    /// the verdict says so; no fee is ever fabricated.
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS")]
    pub prevout: Vec<String>,
    /// Outpoints known to be confirmed, TXID:VOUT (repeatable). A candidate
    /// input that no replaced transaction spends and this list does not
    /// name counts as a new unconfirmed input: missing knowledge rejects,
    /// never allows.
    #[arg(long = "confirmed", value_name = "TXID:VOUT")]
    pub confirmed: Vec<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil tx cpfp`.
#[derive(Debug, Args)]
pub struct CpfpArgs {
    /// Child transaction hex (the fee sponsor), or `-` to read standard
    /// input.
    pub child_tx: String,
    /// Parent transactions the child lifts, hex (repeatable, at least one).
    #[arg(long = "parent", required = true, value_name = "TX")]
    pub parents: Vec<String>,
    /// Target fee rate in whole satoshis per vbyte.
    #[arg(long)]
    pub target: u64,
    /// Chain profile shown as report context; the fee arithmetic is
    /// profile-independent.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Previous output value per outpoint as TXID:VOUT:SATS (repeatable),
    /// covering every input of the child AND of every parent. Without full
    /// coverage the package fee is unknown and no rate is fabricated.
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS")]
    pub prevout: Vec<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil tx replay-check`.
#[derive(Debug, Args)]
pub struct ReplayCheckArgs {
    /// First transaction hex (the original), or `-` to read standard input.
    pub tx_a: String,
    /// Second transaction hex (the candidate), or `-` to read standard
    /// input.
    pub tx_b: String,
    /// Chain profile the first transaction belongs to (report context: the
    /// analysis is structural and reads no rule data).
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Chain profile the second (candidate) transaction belongs to.
    /// Defaults to Mainnet, the Bitcoin counterpart of every current
    /// profile (all are Bitcoin-family chains). The chosen pair is echoed
    /// in the report, never guessed silently.
    #[arg(long, value_parser = parse_profile)]
    pub against_profile: Option<ChainProfile>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// The replay-mark payload sources: exactly one, chosen explicitly. There
/// is no silent default: a mark is a deliberate on-chain statement, and
/// the documented 81-byte payload is used only when `--default-mark` says
/// so.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct ReplayMarkPayload {
    /// Payload bytes to push after OP_RETURN, hex.
    #[arg(long)]
    pub payload_hex: Option<String>,
    /// Payload as UTF-8 text (the message's bytes are pushed; the message
    /// goes on-chain, so it is public data and safe as an argument).
    #[arg(long)]
    pub message: Option<String>,
    /// Use the documented default mark: the 81-byte domain-separation
    /// payload (ASCII tag plus zero padding), producing the 84-byte
    /// minimally pushed script of the motivating workflow.
    #[arg(long)]
    pub default_mark: bool,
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
    /// Append an output paying a raw scriptPubKey given as hex (no address
    /// decoding: the bytes are the script).
    AddScriptOutput {
        #[command(flatten)]
        tx_source: TxSource,
        /// scriptPubKey hex.
        script_hex: String,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Append a bare multisig output: OP_<m> <keys...> OP_<n>
    /// OP_CHECKMULTISIG, assembled by the script assembler. Degenerate
    /// shapes are refused explicitly (m in 1..=n, n at most 20, the
    /// CHECKMULTISIG consensus limit; no smaller silent cap); a key count
    /// above the 3-key standardness limit is consensus-valid but
    /// non-standard to relay, so it is reported as a warning, never refused.
    AddMultisigOutput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Required signature count m (1..=n).
        #[arg(long)]
        required: usize,
        /// Public key hex (33 or 65 bytes), one per key, in script order.
        #[arg(long = "pubkey", required = true, value_name = "HEX")]
        pubkeys: Vec<String>,
        /// Value in integer satoshis.
        value_sats: u64,
    },
    /// Append an OP_RETURN output carrying the data. The value defaults to
    /// zero: an OP_RETURN output is unspendable, so a nonzero value is
    /// unrecoverable (the edit reports a warning, it does not refuse).
    AddOpReturn {
        #[command(flatten)]
        tx_source: TxSource,
        /// Data bytes to push after OP_RETURN, hex.
        data_hex: String,
        /// Value in satoshis; UNRECOVERABLE on an unspendable output.
        /// Defaults to zero.
        #[arg(long)]
        value: Option<u64>,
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
    /// Replace the input at the given index in place: the same argument
    /// shape as add-input, at an existing position. Every tracked
    /// signature is invalidated (the input set changed); reported on
    /// stderr.
    ReplaceInput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Input index to replace.
        index: usize,
        /// Previous outpoint txid (display order).
        txid: String,
        /// Previous output index.
        vout: u32,
        /// scriptSig hex; an empty string means an empty scriptSig.
        script_sig_hex: String,
        /// Sequence value.
        sequence: u32,
    },
    /// Replace the output at the given index in place: the raw
    /// scriptPubKey hex and value land at the existing position (no
    /// address decoding, the same shape as add-script-output). Every
    /// tracked signature is invalidated (the output set changed);
    /// reported on stderr.
    ReplaceOutput {
        #[command(flatten)]
        tx_source: TxSource,
        /// Output index to replace.
        index: usize,
        /// scriptPubKey hex.
        script_hex: String,
        /// Value in integer satoshis.
        value_sats: u64,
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
    /// Compare two addresses under one profile: do they pay the same
    /// recipient?
    Compare(AddressCompareArgs),
}

/// Arguments of `anvil address compare`.
#[derive(Debug, Args)]
pub struct AddressCompareArgs {
    /// First address string, or `-` to read standard input.
    pub address_a: String,
    /// Second address string, or `-` to read standard input.
    pub address_b: String,
    /// Chain profile both addresses must be valid on (spec section 20:
    /// the profile is never guessed from the strings).
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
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

/// Arguments of `anvil address encode`.
#[derive(Debug, Args)]
pub struct AddressEncodeArgs {
    #[command(subcommand)]
    pub kind: AddressEncodeKind,
}

/// The arguments shared by every encode form, flattened into each kind.
/// They live on the kind, not the parent: clap refuses a required global
/// argument (the profile has no default), and a non-global parent argument
/// is not accepted after the kind argument -- the README-documented
/// placement (`address encode p2pkh <HASH160> --profile mainnet`).
#[derive(Debug, Args)]
pub struct AddressEncodeCommon {
    /// Chain profile to encode for.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Address encoding forms.
#[derive(Debug, Subcommand)]
pub enum AddressEncodeKind {
    /// P2PKH from a 20-byte public-key hash.
    P2pkh {
        /// Hash160 of the public key, hex.
        hash_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
    /// P2SH from a 20-byte script hash.
    P2sh {
        /// Hash160 of the redeem script, hex.
        hash_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
    /// P2SH from the redeem script itself (enforces the 520-byte limit).
    P2shScript {
        /// Redeem script hex.
        script_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
    /// P2WPKH from a compressed public key.
    P2wpkh {
        /// Public key hex (33-byte compressed form).
        pubkey_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
    /// P2SH-P2WPKH (nested segwit) from a compressed public key.
    P2shP2wpkh {
        /// Public key hex (33-byte compressed form).
        pubkey_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
    /// P2WSH from the witness script.
    P2wsh {
        /// Witness script hex.
        script_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
    /// P2TR from an untweaked internal key with no merkle root.
    P2tr {
        /// Public key hex (33-byte compressed form).
        pubkey_hex: String,
        #[command(flatten)]
        common: AddressEncodeCommon,
    },
}

/// `anvil sign ...`
#[derive(Debug, Args)]
pub struct SignCommand {
    #[command(subcommand)]
    pub subcommand: SignSubcommand,
}

/// Sign subcommands.
#[derive(Debug, Subcommand)]
pub enum SignSubcommand {
    /// Sign a message with a private key (Core's `signmessage` format).
    Message(SignMessageArgs),
}

/// Arguments of `anvil sign message`.
#[derive(Debug, Args)]
pub struct SignMessageArgs {
    /// Message to sign (public data, safe as an argument).
    pub message: String,
    /// Chain profile the key encoding must belong to; the signing address
    /// renders for it.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Key material slot: `-` is the only accepted value, reading the WIF
    /// or xprv from standard input. There is no argv form for key material:
    /// argv leaks via shell history and /proc cmdline (spec section 18).
    #[arg(value_name = "KEY-FROM-STDIN", value_parser = stdin_only_key)]
    pub key: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// `anvil node ...`
#[derive(Debug, Args)]
pub struct NodeCommand {
    #[command(subcommand)]
    pub subcommand: NodeSubcommand,
}

/// `anvil rpc ...`
#[derive(Debug, Args)]
pub struct RpcCommand {
    #[command(subcommand)]
    pub subcommand: RpcSubcommand,
}

/// `anvil network ...`
#[derive(Debug, Args)]
pub struct NetworkCommand {
    #[command(subcommand)]
    pub subcommand: NetworkSubcommand,
}

/// Network subcommands. Every one is an explicit user action: nothing
/// here runs unless the user typed it.
#[derive(Debug, Subcommand)]
pub enum NetworkSubcommand {
    /// Fetch parent transactions from one Electrum server over NATIVE
    /// TCP (no helper process): the Electrum JSON-RPC wire, TLS with
    /// TOFU certificate pinning by default. Prints each transaction's
    /// raw hex plus a paste-ready block for the web page's Paste-offline
    /// method: this command does the network leg, the page computes
    /// offline.
    ElectrumFetch(NetworkElectrumFetchArgs),
}

/// Arguments of `anvil network electrum-fetch`.
#[derive(Debug, Args)]
pub struct NetworkElectrumFetchArgs {
    /// Electrum server as HOST or HOST:PORT (IPv6 hosts bracketed, as
    /// `[::1]:50002`). The default ports are the Electrum convention:
    /// 50002 with TLS, 50001 plaintext.
    #[arg(long = "server", value_name = "HOST[:PORT]")]
    pub server: String,
    /// TLS on (the default), stated explicitly. A no-op kept so the
    /// command reads the same with or without it.
    #[arg(long)]
    pub tls: bool,
    /// Plaintext TCP instead of TLS: the query crosses the network
    /// unencrypted, and the certificate options do not apply.
    #[arg(long = "no-tls", conflicts_with = "tls")]
    pub no_tls: bool,
    /// Pin the server's TLS certificate to the certificate in this file
    /// (PEM or DER); a mismatch refuses. TLS only.
    #[arg(long = "cert", value_name = "FILE", conflicts_with_all = ["no_verify", "no_tls"])]
    pub cert: Option<String>,
    /// Skip certificate verification (honest flag): the TLS session is
    /// encrypted but the server is NOT authenticated, so the connection
    /// is exposed to whoever is on the path. TLS only.
    #[arg(long = "no-verify", conflicts_with_all = ["cert", "no_tls"])]
    pub no_verify: bool,
    /// Timeout budget, in seconds, per operation: the connect attempt
    /// (and TLS handshake), then each request-reply round.
    #[arg(long, default_value_t = DEFAULT_ELECTRUM_TIMEOUT)]
    pub timeout: u64,
    /// Transaction ids (display order) of the parent transactions to
    /// fetch; at least one.
    #[arg(required = true, value_name = "TXID")]
    pub txids: Vec<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// The default timeout budget of `anvil network electrum-fetch`, in
/// seconds (the probe's customary 10).
pub const DEFAULT_ELECTRUM_TIMEOUT: u64 = 10;

/// RPC subcommands. Every one is EXPLICIT user action: nothing here runs
/// unless the user typed it, and the broadcast is additionally gated by
/// `--yes` (spec section 16).
#[derive(Debug, Subcommand)]
pub enum RpcSubcommand {
    /// Connect once, fetch blockchain info, and check the node's chain
    /// against the profile; a mismatch is a typed refusal naming both
    /// sides (exit 3).
    Check(RpcCheckArgs),
    /// Fetch UTXOs by outpoint: exact satoshis, script type, confirmations.
    Utxos(RpcUtxosArgs),
    /// Fee estimate from the node, viewed in integer satoshis.
    Fee(RpcFeeArgs),
    /// Show the FULL transaction summary locally (dry run), or with `--yes`
    /// send it and print the txid. Without `--yes` no byte reaches the
    /// socket: the summary is computed offline and the config's node is
    /// never dialed. With `--yes` a pre-flight connection check (one
    /// getblockchaininfo through the `anvil rpc check` machinery) runs
    /// FIRST: an unreachable node or a chain mismatch refuses the send
    /// (exit 3, the report printed, nothing sent).
    Broadcast(RpcBroadcastArgs),
}

/// Arguments of `anvil rpc check`.
#[derive(Debug, Args)]
pub struct RpcCheckArgs {
    /// RPC connection config (JSON file): host, optional port, auth mode.
    /// Credentials are never in the file: cookie path or stdin mode.
    #[arg(long = "config", value_name = "FILE")]
    pub config: String,
    /// Chain profile the node must run (spec section 15: identical address
    /// formats never imply identical networks).
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
}

/// Arguments of `anvil rpc utxos`.
#[derive(Debug, Args)]
pub struct RpcUtxosArgs {
    /// Outpoints TXID:VOUT (display order), at least one.
    #[arg(required = true, value_name = "TXID:VOUT")]
    pub outpoints: Vec<String>,
    /// Chain profile for the default port and the report context.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// RPC connection config (JSON file).
    #[arg(long = "config", value_name = "FILE")]
    pub config: String,
}

/// Arguments of `anvil rpc fee`.
#[derive(Debug, Args)]
pub struct RpcFeeArgs {
    /// Chain profile for the default port and the report context.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// RPC connection config (JSON file).
    #[arg(long = "config", value_name = "FILE")]
    pub config: String,
    /// Confirmation target in blocks.
    #[arg(long, default_value_t = DEFAULT_FEE_TARGET)]
    pub target: u32,
}

/// The default confirmation target of `anvil rpc fee` (Core's customary
/// 6-block horizon).
pub const DEFAULT_FEE_TARGET: u32 = 6;

/// Arguments of `anvil rpc broadcast`.
#[derive(Debug, Args)]
pub struct RpcBroadcastArgs {
    /// Raw transaction hex, or `-` to read standard input.
    pub tx: String,
    /// Chain profile for the address rendering and the report context.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// RPC connection config (JSON file). Read (and validated) only when
    /// the command performs a network action (the `--yes` send); a dry
    /// run dials nothing and never reads the file.
    #[arg(long = "config", value_name = "FILE")]
    pub config: String,
    /// Prevout values per outpoint as TXID:VOUT:SATS (repeatable); when
    /// they cover every input, the exact fee and its sat/vbyte rate join
    /// the summary. To source them from the node instead, run
    /// `anvil rpc utxos` first (the dry run never dials).
    #[arg(long = "prevout", value_name = "TXID:VOUT:SATS")]
    pub prevout: Vec<String>,
    /// SEND for real. Without this flag the command is a local dry run:
    /// no byte is written to any socket, exit 0. With it, the pre-flight
    /// connection check runs first: a mismatched or unreachable node is
    /// refused with the report printed and nothing sent.
    #[arg(long)]
    pub yes: bool,
}

/// Node subcommands.
#[derive(Debug, Subcommand)]
pub enum NodeSubcommand {
    /// Probe one node: one explicit TCP connection, one P2P v1 handshake,
    /// one report, then a clean close. An unreachable node is a verdict
    /// (exit 0); a connected node that misbehaves is a data error (3).
    Probe(NodeProbeArgs),
}

/// Arguments of `anvil node probe`.
#[derive(Debug, Args)]
pub struct NodeProbeArgs {
    /// Host name or IP of the node to probe. Name resolution happens
    /// before the timeout budget starts (std name resolution has no
    /// timeout); pass an IP literal to keep the budget exact.
    pub host: String,
    /// TCP port of the node.
    pub port: u16,
    /// Chain profile whose network magic authenticates every received
    /// frame; the profile is never guessed from the target.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Shared timeout budget, in seconds, for the connect attempt and the
    /// whole handshake, counted from the call.
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,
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
    /// Derive a child xprv along a BIP 32 path; the output IS secret.
    Derive(KeyDeriveArgs),
    /// Print the 65-byte uncompressed form of a standalone public key.
    Decompress(KeyDecompressArgs),
}

/// Arguments of `anvil key inspect`.
#[derive(Debug, Args)]
pub struct KeyInspectArgs {
    /// Key material slot: `-` is the only accepted value, reading the WIF,
    /// private-key hex, or xprv from standard input. There is no argv form
    /// for key material: argv leaks via shell history and /proc cmdline
    /// (spec section 18). The output contains public material only.
    #[arg(value_name = "KEY-FROM-STDIN", value_parser = stdin_only_key)]
    pub key: String,
    /// Chain profile the key encoding must belong to.
    #[arg(long, value_parser = parse_profile)]
    pub profile: ChainProfile,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil key derive`.
#[derive(Debug, Args)]
pub struct KeyDeriveArgs {
    /// Key material slot: `-` is the only accepted value, reading the xprv
    /// from standard input. There is no argv form for key material: argv
    /// leaks via shell history and /proc cmdline (spec section 18). The
    /// OUTPUT is also secret: this command prints private key material by
    /// design (deriving keys for CLI composition), so never pipe it to
    /// logs, telemetry, or shared files; it is a local-only operation.
    #[arg(value_name = "KEY-FROM-STDIN", value_parser = stdin_only_key)]
    pub xprv: String,
    /// BIP 32 derivation path (for example m/84'/0'/0'/0/0).
    #[arg(long = "path", value_name = "BIP32_PATH")]
    pub path: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

/// Arguments of `anvil key decompress`.
#[derive(Debug, Args)]
pub struct KeyDecompressArgs {
    /// Public key hex (33-byte compressed or 65-byte uncompressed
    /// serialized form), or `-` to read standard input. A public key is
    /// public material, so the hex form is safe as an argument; `-` serves
    /// script composition.
    pub pubkey: String,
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

/// The key-material slot accepts only `-`: there is no argv form for key
/// material anywhere in the CLI (the four slots: `psbt sign`, `sign
/// message`, `key inspect`, `key derive`), because argv leaks via shell
/// history and /proc cmdline (spec section 18). The slot exists to carry
/// `-`, and every other value is a usage error (exit 2) carrying this
/// explanation, so a key can never end up on the command line by typo or
/// by habit.
fn stdin_only_key(value: &str) -> Result<String, String> {
    if value == "-" {
        Ok(value.to_owned())
    } else {
        Err(String::from(
            "key material is read from standard input only: pass `-` as the last \
             argument and write the WIF or xprv to standard input; there is no \
             argv form for key material because argv leaks via shell history \
             and /proc cmdline (spec section 18)",
        ))
    }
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
