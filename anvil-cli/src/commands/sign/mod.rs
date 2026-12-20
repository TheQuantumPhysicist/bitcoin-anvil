//! `anvil sign message`: legacy Bitcoin signed-message signing (Core's
//! `signmessage` format).
//!
//! - The message is public data and safe as an argument; the key (WIF or
//!   xprv) enters through the shared stdin-only slot, so no secret ever
//!   sits in argv (spec section 18).
//! - The signature is recoverable ECDSA with an RFC 6979 deterministic
//!   nonce, base64-encoded exactly as Core prints it; the signing address
//!   is the P2PKH address of the key's public form in the encoding's
//!   compression convention, which Core's `verifymessage` accepts.
//! - BIP 322 is a different protocol and is not implemented; the typed gap
//!   lives in anvil-sign (see its crate docs), not here.

use crate::cli::{Format, SignCommand, SignMessageArgs, SignSubcommand};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::MessageSignReport;

/// Runs one `anvil sign ...` invocation.
pub fn run(command: SignCommand) -> Result<Output, CliError> {
    match command.subcommand {
        SignSubcommand::Message(args) => message(args),
    }
}

/// `anvil sign message <MESSAGE> -`: signature and signing address.
pub fn message(args: SignMessageArgs) -> Result<Output, CliError> {
    // `-` resolves through the shared stdin resolver (secrets stay out of
    // argv, spec section 18); the resolved material is trimmed.
    let key_material = crate::commands::read_input(&args.key)?;
    let key_material = key_material.trim();
    // No --path flag on this surface: the task signs with the key as given.
    // An xprv needing a child key can derive first with `key derive` and
    // feed this command through a pipe.
    let signing_key = crate::commands::read_signing_key(key_material, args.profile, None)?;
    let signature =
        anvil_sign::sign_message(&args.message, &signing_key.secret, signing_key.compressed);
    let signing_pubkey =
        anvil_keys::pubkey::from_secret(&signing_key.secret, signing_key.compressed);
    let report = MessageSignReport {
        signature,
        address: anvil_keys::pubkey::p2pkh_address(&signing_pubkey, args.profile).to_string(),
        profile: args.profile.to_string(),
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::message_sign(&report),
    }))
}

#[cfg(test)]
mod tests;
