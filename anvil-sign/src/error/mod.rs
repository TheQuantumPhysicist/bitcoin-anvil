//! Errors from signing and key ingestion.
//!
//! No variant ever carries or displays key material: engine errors name the
//! defect class (bad checksum, wrong length, invalid key shape) and never
//! echo the input string (spec section 14: no secret disclosure through
//! error reports).

use anvil_core::{ScriptClass, SighashAlgorithm, SighashError};

/// Errors from key ingestion, sighash computation, and signature production.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    /// The WIF string did not decode against the requested profile.
    #[error("invalid WIF: {source}")]
    Wif {
        /// Engine WIF failure (bad base58, wrong version, bad key).
        #[from]
        source: anvil_keys::WifError,
    },
    /// The xprv string or a derivation step failed engine parsing.
    #[error("invalid extended key: {source}")]
    Xprv {
        /// Engine bip32 failure (bad base58, wrong length, bad derivation).
        #[from]
        source: bitcoin::bip32::Error,
    },
    /// The signature hash could not be computed for the input (bad index,
    /// missing prevouts, unusable sighash type, ...).
    #[error("sighash computation failed: {source}")]
    Sighash {
        /// The anvil-core sighash error naming the defect.
        #[from]
        source: SighashError,
    },
    /// An input index named an input the transaction or PSBT does not have.
    #[error("input index {index} is out of range for {inputs} input(s)")]
    InputIndex {
        /// The rejected index.
        index: usize,
        /// The number of inputs the PSBT has.
        inputs: usize,
    },
    /// A PSBT input has neither a witness UTXO nor a non-witness UTXO, so
    /// its scriptPubKey (and for segwit, its amount) is unknown.
    #[error("PSBT input {input}: no UTXO (witness_utxo and non_witness_utxo both absent)")]
    PsbtMissingUtxo {
        /// The input without UTXO data.
        input: usize,
    },
    /// A P2SH PSBT input carries no redeem script, so the wrapped input type
    /// cannot be determined (BIP 174: the redeemer needs it).
    #[error("PSBT input {input}: P2SH redeem script absent, input type undeterminable")]
    PsbtRedeemScriptMissing {
        /// The input whose redeem script is missing.
        input: usize,
    },
    /// A PSBT input's script shape is outside this pass's signing surface.
    /// The class is named, never guessed into a near-miss type.
    #[error("PSBT input {input}: unsupported script class {class}")]
    PsbtUnsupportedScriptClass {
        /// The input whose script shape is unsupported.
        input: usize,
        /// The detected class (the redeem script's for a P2SH wrapper).
        class: ScriptClass,
    },
    /// The PSBT input pins a sighash type (BIP 174) different from the
    /// requested mode; signing with the requested mode would produce a
    /// partial signature the PSBT cannot accept.
    #[error(
        "PSBT input {input}: stored sighash type {stored:#010x} does not match requested {requested:#010x}"
    )]
    PsbtSighashTypeMismatch {
        /// The input whose stored type disagrees.
        input: usize,
        /// The type the PSBT input pins.
        stored: u32,
        /// The type the caller requested.
        requested: u32,
    },
    /// The ECDSA signer was given a taproot digest; BIP 340 is the only
    /// algorithm a BIP 341 digest verifies under.
    #[error("not an ECDSA digest: the explain path computed {found}")]
    NotEcdsaDigest {
        /// The algorithm the digest was computed with.
        found: SighashAlgorithm,
    },
    /// The BIP 340 signer was given a legacy or segwit-v0 digest; ECDSA is
    /// the only algorithm those digests verify under.
    #[error("not a taproot digest: the explain path computed {found}")]
    NotTaprootDigest {
        /// The algorithm the digest was computed with.
        found: SighashAlgorithm,
    },
    /// The control block's leaf version is a reserved future version; BIP
    /// 342 defines CHECKSIG semantics only for 0xC0, so the signature's
    /// meaning at spend time is undefined.
    #[error("tapscript leaf version {version:#04x} is a reserved future version")]
    TaprootFutureLeafVersion {
        /// The rejected leaf-version byte.
        version: u8,
    },
    /// The tweaked output key does not match the prevout scriptPubKey's
    /// output key: the caller's merkle root or secret does not belong to
    /// the output being spent, so the signature could never verify.
    #[error("the tweaked output key does not match the prevout's output key")]
    TaprootOutputKeyMismatch,
    /// The control block does not prove the leaf script inside the prevout
    /// output key's taptree (BIP 341's script-path validation fails).
    #[error("control block does not commit the leaf script to the prevout's output key")]
    TaprootControlBlockNotCommitted,
    /// The prevout scriptPubKey is not a P2TR output, so it carries no
    /// output key for control-block validation.
    #[error("input {input}: prevout scriptPubKey is not P2TR")]
    TaprootPrevoutNotTaproot {
        /// The input whose prevout script is not P2TR.
        input: usize,
    },
    /// The leaf script executes OP_CODESEPARATOR, which shifts the sighash
    /// to the executed separator position; the engine's digest models no
    /// separator executed, so the digest would not match the spend.
    #[error(
        "leaf script contains OP_CODESEPARATOR; the digest depends on the executed separator position"
    )]
    TaprootLeafScriptCodeSeparator,
    /// The leaf script is not a parseable script (a push runs past the
    /// end), so it can never execute as written.
    #[error("leaf script is not parseable (a push runs past the script end)")]
    TaprootLeafScriptMalformed,
    /// The hash-type byte does not set the unified opt-in bit, so no
    /// unified message exists for it (BKIP-0001 section 7.1: the verifier
    /// uses the script type's existing message instead).
    #[error("hash type {hash_type:#04x} does not opt into the unified signature hash")]
    UnifiedNotOptedIn {
        /// The rejected hash-type byte.
        hash_type: u8,
    },
    /// For taproot and tapscript the byte is outside {ALL, NONE, SINGLE} x
    /// ANYONECANPAY x UNIFIED; BIP 341's strictness is kept at consensus
    /// (BKIP-0001 section 7.1), so the unified message is undefined.
    #[error("hash type {hash_type:#04x} is not a defined taproot unified hash type")]
    UnifiedTaprootHashtype {
        /// The rejected hash-type byte.
        hash_type: u8,
    },
    /// The signature is the 64-byte SIGHASH_DEFAULT taproot form, which
    /// appends no hash-type byte and so cannot opt in; its verification
    /// belongs on the BIP 341 path, not the unified one.
    #[error(
        "SIGHASH_DEFAULT carries no hash-type byte, so a taproot signature cannot opt into the unified message"
    )]
    UnifiedSignatureHasNoHashType,
    /// SIGHASH_SINGLE commits to the output at the input's index and the
    /// transaction has none (BKIP-0001 section 7.2: the message fails,
    /// never guesses -- the legacy sentinel-1 behavior, the SIGHASH_SINGLE
    /// bug, is not carried over).
    #[error(
        "SIGHASH_SINGLE input {index} has no corresponding output (transaction has {outputs} output(s))"
    )]
    UnifiedSingleOutputMissing {
        /// The input whose named output is absent.
        index: usize,
        /// How many outputs the transaction has.
        outputs: usize,
    },
    /// The message commits to every input's spent amount and scriptPubKey
    /// (BKIP-0001 section 7.3), so the spent outputs must be supplied one
    /// per input, in input order; a partial list cannot be computed over.
    #[error(
        "unified signature hash needs one spent output per input: {supplied} supplied for {inputs} input(s)"
    )]
    UnifiedSpentOutputsMismatch {
        /// How many inputs the transaction has.
        inputs: usize,
        /// How many spent outputs were supplied.
        supplied: usize,
    },
    /// Deriving `requested` more steps would push the BIP 32 depth byte
    /// past its 255 maximum (depth is one byte).
    #[error(
        "derivation path too deep: an extended key at depth {depth} cannot derive {requested} more step(s) (BIP 32 depth limit 255)"
    )]
    DepthBeyondLimit {
        /// The depth of the key derivation starts from.
        depth: u8,
        /// The number of steps the path requests.
        requested: usize,
    },
}
