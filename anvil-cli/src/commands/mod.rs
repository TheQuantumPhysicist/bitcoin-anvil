//! Command dispatch: one parsed clap invocation -> one finished output.

pub mod address;
pub mod key;
pub mod network;
pub mod node;
pub mod psbt;
pub mod rpc;
pub mod script;
pub mod sighash;
pub mod sign;
pub mod tx;

use crate::cli::Command;
use crate::error::CliError;
use crate::output::Output;
use crate::reports::FeeReport;
use anvil_chain::ChainProfile;
use bitcoin::bip32::DerivationPath;
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, Txid};
use std::collections::HashMap;
use std::str::FromStr as _;

/// Runs one parsed command to its output.
pub fn dispatch(cli: crate::cli::Cli) -> Result<Output, CliError> {
    match cli.command {
        Command::Tx(tx) => tx::run(tx),
        Command::Script(script) => script::run(script),
        Command::Address(address) => address::run(address),
        Command::Key(key) => key::run(key),
        Command::Psbt(psbt) => psbt::run(psbt),
        Command::Sighash(sighash) => sighash::run(sighash),
        Command::Sign(sign) => sign::run(sign),
        Command::Node(node) => node::run(node),
        Command::Rpc(rpc) => rpc::run(rpc),
        Command::Network(network) => network::run(network),
    }
}

/// Resolves an input argument: `-` reads standard input (leading and
/// trailing whitespace trimmed), any other value is used verbatim. Serves
/// transaction/script hex AND key secrets alike: secrets are read from
/// standard input so they never sit in shell history or /proc cmdline (spec
/// section 18: never require secrets as command-line arguments).
pub fn read_input(arg: &str) -> Result<String, CliError> {
    if arg == "-" {
        read_trimmed(&mut std::io::stdin())
    } else {
        Ok(arg.to_owned())
    }
}

/// Reads everything from `reader` and trims surrounding whitespace: the exact
/// normalization `-` applies, extracted so tests can feed a reader without
/// owning the process's standard input.
fn read_trimmed(reader: &mut impl std::io::Read) -> Result<String, CliError> {
    let mut buffer = String::new();
    reader.read_to_string(&mut buffer)?;
    Ok(buffer.trim().to_owned())
}

/// Fails when more than one operand asks for standard input: it can be read
/// once per process, so a second `-` would silently diff empty data.
fn single_stdin_operand(operands: &[&str]) -> Result<(), CliError> {
    let stdin_count = operands.iter().filter(|operand| **operand == "-").count();
    if stdin_count > 1 {
        return Err(CliError::msg(format!(
            "only one operand may be `-`, got {stdin_count}"
        )));
    }
    Ok(())
}

/// Parses a txid string (display order) as a data-level check.
fn parse_txid(txid: &str) -> Result<Txid, CliError> {
    Txid::from_str(txid).map_err(CliError::data)
}

/// One `TXID:VOUT` outpoint; content-level validation is a data error (3),
/// like every other value the CLI interprets. Shared by `rpc utxos` and
/// `tx rbf-check --confirmed`.
fn parse_outpoint(spec: &str) -> Result<OutPoint, CliError> {
    let Some((txid, vout)) = spec.split_once(':') else {
        return Err(CliError::msg(format!(
            "malformed outpoint {spec:?}: expected TXID:VOUT"
        )));
    };
    let txid = parse_txid(txid)?;
    let vout: u32 = vout.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed outpoint {spec:?}: vout {vout:?} is not a u32"
        ))
    })?;
    Ok(OutPoint::new(txid, vout))
}

/// Output value in satoshis, guarded against the engine's consensus money
/// cap so an impossible amount never reaches an edit or a spec.
fn checked_amount(value_sats: u64) -> Result<Amount, CliError> {
    if value_sats > Amount::MAX_MONEY.to_sat() {
        return Err(CliError::msg(format!(
            "value {value_sats} sat exceeds the consensus cap of {} sat (21,000,000 BTC)",
            Amount::MAX_MONEY.to_sat()
        )));
    }
    Ok(Amount::from_sat(value_sats))
}

/// Satoshi amount from one decimal field of a larger spec; the context names
/// the whole spec in the error so failures point at the actual input.
fn parse_amount(context: &str, raw: &str) -> Result<Amount, CliError> {
    let value_sats: u64 = raw.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed {context}: {raw:?} is not a u64 satoshi amount"
        ))
    })?;
    checked_amount(value_sats)
}

/// The fee view over per-input prevout values, on anvil-core's fee seam:
/// exact fee plus floor sat/vbyte rate when every input is covered,
/// unknown-with-missing-count otherwise. Nothing is fabricated (spec 8).
fn fee_view(tx: &Transaction, prevouts: &[Option<Amount>]) -> Result<FeeReport, CliError> {
    let estimate = anvil_core::fee(tx, prevouts).map_err(CliError::data)?;
    Ok(match estimate {
        anvil_core::FeeEstimate::Exact(fee) => {
            // A parsed transaction always has positive vsize, so an exact fee
            // always carries a rate; `fee_rate`'s `None` guards callers that
            // bypass the parse.
            let rate = anvil_core::fee_rate(&estimate, tx.vsize())
                .expect("parsed transaction has positive vsize, so an exact fee always has a rate");
            FeeReport::Exact {
                fee_sats: fee.to_sat(),
                sat_per_vbyte_floor: rate.sat_per_vbyte_floor(),
            }
        }
        anvil_core::FeeEstimate::Unknown { missing_count } => FeeReport::Unknown { missing_count },
    })
}

/// Outpoint values from `TXID:VOUT:SATS` specs (the `tx decode`/`tx validate`
/// `--prevout` form). Conflicting values for one outpoint are a data error:
/// the fee must not depend on which spec won.
fn prevout_values(specs: &[String]) -> Result<HashMap<OutPoint, Amount>, CliError> {
    let mut values = HashMap::new();
    for spec in specs {
        let (outpoint, amount) = parse_prevout(spec)?;
        match values.insert(outpoint, amount) {
            // Same value twice is harmless (idempotent); conflicting values
            // would make the fee depend on which spec won.
            Some(existing) if existing != amount => {
                return Err(CliError::msg(format!(
                    "conflicting --prevout values for {outpoint}: {existing} and {amount} sat"
                )));
            }
            _ => {}
        }
    }
    Ok(values)
}

/// One `TXID:VOUT:SATS` value: the amount of the output spent by input
/// (txid, vout). Malformed specs are data failures (exit code 3).
fn parse_prevout(spec: &str) -> Result<(OutPoint, Amount), CliError> {
    let mut fields = spec.split(':');
    let (Some(txid), Some(vout), Some(sats), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(CliError::msg(format!(
            "malformed --prevout {spec:?}: expected TXID:VOUT:SATS"
        )));
    };
    let txid = parse_txid(txid)?;
    let vout: u32 = vout.parse().map_err(|_| {
        CliError::msg(format!(
            "malformed --prevout {spec:?}: vout {vout:?} is not a u32"
        ))
    })?;
    let amount = parse_amount(&format!("--prevout {spec:?}"), sats)?;
    Ok((OutPoint::new(txid, vout), amount))
}

/// Parses a BIP 32 derivation path (`m/84'/0'/0'` form). Content-level
/// validation stays a data error (exit 3), like every other value the CLI
/// interprets (txids, hex, addresses); only argument shape is a clap
/// usage error.
fn parse_derivation_path(path: &str) -> Result<DerivationPath, CliError> {
    DerivationPath::from_str(path).map_err(CliError::data)
}

/// One resolved signing key: the secret and the compression flag matching
/// the encoding it entered through. The secret stays a `Copy` engine type
/// in this scope; nothing here stores a string or byte copy.
struct SigningKey {
    secret: SecretKey,
    compressed: bool,
}

/// Recognizes the key encoding (WIF, then extended key; the shapes are
/// disjoint) and applies the optional derivation path. Network validation
/// happens at the string layer (anvil-keys, against the profile): a
/// wrong-network WIF or xprv is a data error (exit 3) naming both sides.
/// Every failed attempt is surfaced in one error; no guess is swallowed.
/// Shared by `psbt sign` and `sign message`.
fn read_signing_key(
    key_material: &str,
    profile: ChainProfile,
    path: Option<&DerivationPath>,
) -> Result<SigningKey, CliError> {
    match anvil_sign::decode_wif(key_material, profile) {
        Ok(decoded) => {
            if let Some(path) = path {
                return Err(CliError::msg(format!(
                    "a WIF key cannot derive a path ({path}); --path applies to an xprv"
                )));
            }
            Ok(SigningKey {
                secret: decoded.secret,
                compressed: decoded.compressed,
            })
        }
        Err(wif_error) => {
            let info = anvil_keys::bip32::inspect(key_material, profile).map_err(|xkey_error| {
                CliError::msg(format!(
                    "key material is not a recognized signing encoding; \
                     WIF: {wif_error}; extended key: {xkey_error}"
                ))
            })?;
            let parent_secret = match info.key {
                anvil_keys::XKey::Private(secret) => secret,
                // An xpub names no spendable key: refusing is the only
                // honest answer, never a signature from a guessed key.
                anvil_keys::XKey::Public(_) => {
                    return Err(CliError::msg(
                        "extended key is public (xpub); signing needs a WIF or xprv",
                    ));
                }
            };
            let secret = match path {
                Some(path) => {
                    anvil_sign::derive_xprv(key_material, path)
                        .map_err(CliError::data)?
                        .private_key
                }
                None => parent_secret,
            };
            // BIP 32 serializations carry compressed public keys by definition.
            Ok(SigningKey {
                secret,
                compressed: true,
            })
        }
    }
}

/// Resolves an `add-output` target: an address string first, then raw script
/// hex. An address is decoded through anvil-keys against the explicit profile
/// (spec section 20: a wrong-network address is a data error naming both
/// networks, never silently accepted); only a string that is not an address
/// at all falls back to script hex. Shared by `tx edit` and `psbt edit`.
fn script_pubkey_from_address_or_script(
    address_or_script: &str,
    profile: ChainProfile,
) -> Result<ScriptBuf, CliError> {
    match anvil_keys::address::decode_address(address_or_script, profile) {
        Ok(decoded) => Ok(decoded.to_address().script_pubkey()),
        // Not an address at all: the string may still be raw script hex.
        Err(anvil_keys::AddressError::Parse {
            input: _,
            source: _,
        }) => ScriptBuf::from_hex(address_or_script).map_err(CliError::data),
        Err(error) => Err(CliError::data(error)),
    }
}

/// Consensus bound of OP_CHECKMULTISIG: the script interpreter rejects more
/// than 20 keys; there is no smaller cap to hide behind.
const CHECKMULTISIG_KEY_MAX: usize = 20;

/// Standard relay policy accepts bare multisig outputs up to 3 keys; above
/// that the output class is non-standard to relay while consensus-valid.
const BARE_MULTISIG_STANDARD_KEY_MAX: usize = 3;

/// Bare multisig scriptPubKey through the anvil-script assembler:
/// `OP_m <keys...> OP_n OP_CHECKMULTISIG`, minimal encodings. Degenerate
/// shapes are refused explicitly per the no-silent-cap rule: m in 1..=n,
/// n at most 20 (the CHECKMULTISIG consensus limit), every key parsed as
/// a real public key. A key count above the 3-key standardness limit is
/// reported as a warning, never refused. Returns the script and the
/// warnings; shared by `tx edit` and `psbt edit`.
fn multisig_script_pubkey(
    required: usize,
    pubkey_hexes: &[String],
) -> Result<(ScriptBuf, Vec<anvil_core::EditWarning>), CliError> {
    let key_count = pubkey_hexes.len();
    if key_count == 0 {
        return Err(CliError::msg("multisig output needs at least one --pubkey"));
    }
    if key_count > CHECKMULTISIG_KEY_MAX {
        return Err(CliError::msg(format!(
            "multisig key count {key_count} exceeds the CHECKMULTISIG consensus limit of {CHECKMULTISIG_KEY_MAX}"
        )));
    }
    if required == 0 {
        return Err(CliError::msg(
            "multisig threshold m must be at least 1: an m-of-n output with m = 0 is spendable by anyone",
        ));
    }
    if required > key_count {
        return Err(CliError::msg(format!(
            "multisig threshold m = {required} exceeds the key count n = {key_count}"
        )));
    }
    let mut tokens = required.to_string();
    for (position, pubkey_hex) in pubkey_hexes.iter().enumerate() {
        // A multisig script pushes real public keys: a malformed one is a
        // data error naming the offending key, never a garbage push.
        anvil_keys::pubkey::from_hex(pubkey_hex)
            .map_err(|error| CliError::msg(format!("--pubkey #{}: {error}", position + 1)))?;
        tokens.push_str(" 0x");
        tokens.push_str(pubkey_hex);
    }
    tokens.push(' ');
    tokens.push_str(&key_count.to_string());
    tokens.push_str(" OP_CHECKMULTISIG");
    let script =
        anvil_script::assemble(&tokens, anvil_script::AsmMode::Minimal).map_err(CliError::data)?;
    let warnings = if key_count > BARE_MULTISIG_STANDARD_KEY_MAX {
        vec![anvil_core::EditWarning::NonstandardBareMultisigKeys]
    } else {
        Vec::new()
    };
    Ok((script, warnings))
}

/// Resolves the replay-mark payload sources (clap's arg group guarantees
/// exactly one is set) to the exact bytes pushed after OP_RETURN. There is
/// no silent payload: the documented 81-byte mark is used only when the
/// user passes `--default-mark` (spec section 15's motivating workflow).
fn replay_mark_payload(payload: &crate::cli::ReplayMarkPayload) -> Result<Vec<u8>, CliError> {
    match (&payload.payload_hex, &payload.message, payload.default_mark) {
        (Some(hex), None, false) => Vec::from_hex(hex).map_err(CliError::data),
        (None, Some(text), false) => Ok(text.clone().into_bytes()),
        (None, None, true) => Ok(anvil_core::REPLAY_MARK_DEFAULT_PAYLOAD.to_vec()),
        // Clap's arg group enforces exactly one source (exit 2 at the
        // boundary); this arm absorbs only hand-built structs and fails
        // loudly instead of guessing.
        _ => Err(CliError::msg(
            "exactly one of --payload-hex, --message, or --default-mark is required",
        )),
    }
}
