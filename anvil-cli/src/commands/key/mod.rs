//! `anvil key inspect`: structured public-material view of a WIF,
//! private-key hex, or serialized extended key.
//!
//! - Inputs are converted FROM only; the output contains public material and
//!   a secret-presence flag, never secret bytes (spec section 14: no secret
//!   transmission, no secret logging).
//! - Recognition order is extended key, then WIF, then private-key hex: the
//!   three encodings have disjoint shapes (78-byte base58 payload,
//!   33/34-byte base58 payload, 32-byte hex), so at most one decodes and the
//!   others fall through with shape errors.

use crate::cli::{
    Format, KeyCommand, KeyDecompressArgs, KeyDeriveArgs, KeyInspectArgs, KeySubcommand,
};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{
    ExtendedKeyFields, KeyAddresses, KeyDecompressReport, KeyDeriveReport, KeyInputKind,
    KeyInspectReport,
};
use anvil_chain::ChainProfile;
use bitcoin::PublicKey;
use bitcoin::secp256k1::{Secp256k1, SecretKey};

/// Runs one `anvil key ...` invocation.
pub fn run(command: KeyCommand) -> Result<Output, CliError> {
    match command.subcommand {
        KeySubcommand::Inspect(args) => inspect(args),
        KeySubcommand::Derive(args) => derive(args),
        KeySubcommand::Decompress(args) => decompress(args),
    }
}

/// `anvil key inspect`: recognize the input encoding, then report public
/// material only.
pub fn inspect(args: KeyInspectArgs) -> Result<Output, CliError> {
    // `-` resolves through the shared stdin resolver so secrets stay out
    // of argv (spec section 18); the slot's value parser admits only `-`,
    // so no other value can reach here. Resolved material is trimmed.
    let key_input = super::read_input(&args.key)?;
    let key_input = key_input.trim();
    let profile = args.profile;
    let report = match anvil_keys::bip32::inspect(key_input, profile) {
        Ok(info) => extended_report(info, profile)?,
        Err(xkey_error) => match anvil_keys::wif::decode(key_input, profile) {
            Ok(decoded) => secret_report(
                &decoded.secret,
                Some(decoded.compressed),
                profile,
                KeyInputKind::Wif,
            )?,
            Err(wif_error) => match anvil_keys::wif::secret_from_privkey_hex(key_input) {
                Ok(secret) => secret_report(&secret, None, profile, KeyInputKind::PrivkeyHex)?,
                Err(hex_error) => {
                    // Every failed attempt is surfaced: no encoding guess is
                    // silently swallowed.
                    return Err(CliError::msg(format!(
                        "input is not a recognized key encoding; \
                         extended key: {xkey_error}; WIF: {wif_error}; private-key hex: {hex_error}"
                    )));
                }
            },
        },
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::key(&report),
    }))
}

/// `anvil key derive <XPRV|-> --path <BIP32_PATH>`: the child xprv with its
/// own fingerprint and the parent's. Derivation goes through anvil-sign
/// (`derive_xprv`, engine BIP 32); no version-byte check happens here
/// because derivation is network-agnostic -- the child carries the input's
/// version bytes, and the output is the input's own network encoding.
/// Unlike every other command, the stdout carries secret key material BY
/// DESIGN: the tool's purpose is deriving keys for CLI composition. The
/// output is local-only and must never be piped to logs, telemetry, or
/// shared files.
pub fn derive(args: KeyDeriveArgs) -> Result<Output, CliError> {
    // `-` resolves through the shared stdin resolver (secrets stay out of
    // argv, spec section 18); the slot's value parser admits only `-`, so
    // no other value can reach here. Resolved material is trimmed.
    let xprv_input = super::read_input(&args.xprv)?;
    let xprv_input = xprv_input.trim();
    let path = super::parse_derivation_path(&args.path)?;
    let child = anvil_sign::derive_xprv(xprv_input, &path).map_err(CliError::data)?;
    // Rendering fact, not semantics: the child's fingerprint is the
    // hash160 of its compressed public key, computed by the engine over the
    // derived key the signer seam returned.
    let secp = Secp256k1::signing_only();
    let report = KeyDeriveReport {
        xprv: child.to_string(),
        fingerprint: child.fingerprint(&secp).to_string(),
        parent_fingerprint: child.parent_fingerprint.to_string(),
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::key_derive(&report),
    }))
}

/// `anvil key decompress <PUBKEY|->`: the 65-byte uncompressed form of a
/// standalone public key (Coinbin's `pubkeydecompress` parity). The input
/// parses through the anvil-keys pubkey seam, which validates the curve
/// point for either serialized form; a malformed key is a typed data
/// refusal, never a best-effort render.
pub fn decompress(args: KeyDecompressArgs) -> Result<Output, CliError> {
    let pubkey_input = super::read_input(&args.pubkey)?;
    let pubkey = anvil_keys::pubkey::from_hex(pubkey_input.trim()).map_err(CliError::data)?;
    // The parsed key keeps its input's compression flag; the report always
    // carries the uncompressed convention, so the key is re-wrapped from the
    // 65-byte serialization (the same house helper key inspect uses).
    let uncompressed_key = wrapped_public(pubkey.inner, false);
    let report = KeyDecompressReport {
        pubkey_uncompressed: uncompressed_key.to_string(),
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::key_decompress(&report),
    }))
}

/// Public material of one secret key. The secret itself stays here, in this
/// function's scope, and never enters the report.
fn secret_report(
    secret: &SecretKey,
    compressed: Option<bool>,
    profile: ChainProfile,
    input_kind: KeyInputKind,
) -> Result<KeyInspectReport, CliError> {
    key_report(
        anvil_keys::pubkey::from_secret(secret, true),
        anvil_keys::pubkey::from_secret(secret, false),
        compressed,
        profile,
        input_kind,
        true,
        None,
    )
}

/// Public material of one extended key. An xprv's key payload is secret: the
/// report carries its derived public key and the presence flag only.
fn extended_report(
    info: anvil_keys::ExtendedKeyInfo,
    profile: ChainProfile,
) -> Result<KeyInspectReport, CliError> {
    let (input_kind, has_secret_material, compressed_key) = match info.key {
        anvil_keys::XKey::Public(public_key) => {
            (KeyInputKind::Xpub, false, wrapped_public(public_key, true))
        }
        anvil_keys::XKey::Private(secret) => (
            KeyInputKind::Xprv,
            true,
            anvil_keys::pubkey::from_secret(&secret, true),
        ),
    };
    let uncompressed_key = match info.key {
        anvil_keys::XKey::Public(public_key) => wrapped_public(public_key, false),
        anvil_keys::XKey::Private(secret) => anvil_keys::pubkey::from_secret(&secret, false),
    };
    let extended = ExtendedKeyFields {
        depth: info.depth,
        parent_fingerprint: info.parent_fingerprint.to_string(),
        child_number: info.child_number.to_string(),
        child_number_raw: u32::from(info.child_number),
        hardened: info.child_number.is_hardened(),
        chain_code: info.chain_code.to_string(),
        pubkey: compressed_key.to_string(),
    };
    key_report(
        compressed_key,
        uncompressed_key,
        // Both extended-key encodings carry compressed public keys by
        // definition (BIP 32 serialization).
        Some(true),
        profile,
        input_kind,
        has_secret_material,
        Some(extended),
    )
}

/// Wraps a raw secp256k1 key into the engine's flagged `PublicKey` type; the
/// compression flag must match the serialization length handed over.
fn wrapped_public(public_key: bitcoin::secp256k1::PublicKey, compressed: bool) -> PublicKey {
    let bytes: &[u8] = if compressed {
        &public_key.serialize()
    } else {
        &public_key.serialize_uncompressed()
    };
    PublicKey::from_slice(bytes).expect("engine-serialized public key is valid")
}

/// Assembles the report from the two public-key serializations and their
/// derived addresses; the only field that ever references the secret is the
/// presence flag.
fn key_report(
    compressed_key: PublicKey,
    uncompressed_key: PublicKey,
    compressed: Option<bool>,
    profile: ChainProfile,
    input_kind: KeyInputKind,
    has_secret_material: bool,
    extended: Option<ExtendedKeyFields>,
) -> Result<KeyInspectReport, CliError> {
    let p2wpkh = anvil_keys::pubkey::p2wpkh_address(&compressed_key, profile)
        .map_err(CliError::data)?
        .to_string();
    let p2sh_p2wpkh = anvil_keys::pubkey::p2sh_p2wpkh_address(&compressed_key, profile)
        .map_err(CliError::data)?
        .to_string();
    Ok(KeyInspectReport {
        input_kind: input_kind.to_string(),
        profile: profile.to_string(),
        compressed,
        pubkey_compressed: compressed_key.to_string(),
        pubkey_uncompressed: uncompressed_key.to_string(),
        hash160_compressed: anvil_keys::pubkey::hash160(&compressed_key).to_string(),
        hash160_uncompressed: anvil_keys::pubkey::hash160(&uncompressed_key).to_string(),
        addresses: KeyAddresses {
            p2pkh_compressed_key: anvil_keys::pubkey::p2pkh_address(&compressed_key, profile)
                .to_string(),
            p2pkh_uncompressed_key: anvil_keys::pubkey::p2pkh_address(&uncompressed_key, profile)
                .to_string(),
            p2wpkh,
            p2sh_p2wpkh,
            p2tr: anvil_keys::pubkey::p2tr_address(&compressed_key, profile).to_string(),
        },
        has_secret_material,
        extended,
    })
}

#[cfg(test)]
mod tests;
