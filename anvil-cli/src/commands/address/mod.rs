//! `anvil address ...`: decode against an explicit profile, encode from a
//! hash, script, or public key. All semantics come from anvil-keys; nothing
//! here guesses a profile from the string.

use crate::cli::{
    AddressCommand, AddressDecodeArgs, AddressEncodeArgs, AddressEncodeKind, AddressSubcommand,
    Format,
};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::AddressEncoded;
use bitcoin::ScriptBuf;
use bitcoin::hex::FromHex;

/// Runs one `anvil address ...` invocation.
pub fn run(command: AddressCommand) -> Result<Output, CliError> {
    match command.subcommand {
        AddressSubcommand::Decode(args) => decode(args),
        AddressSubcommand::Encode(args) => encode(args),
    }
}

/// `anvil address decode`: payload facts of a validated address string.
pub fn decode(args: AddressDecodeArgs) -> Result<Output, CliError> {
    let decoded =
        anvil_keys::address::decode_address(&args.address, args.profile).map_err(CliError::data)?;
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&decoded)?,
        Format::Human => crate::human::address_decode(&decoded),
    }))
}

/// `anvil address encode <kind>`: one address from one input form.
pub fn encode(args: AddressEncodeArgs) -> Result<Output, CliError> {
    let profile = args.profile;
    let address = match args.kind {
        AddressEncodeKind::P2pkh { hash_hex } => {
            let hash: [u8; 20] = fixed_hex(hash_hex)?;
            anvil_keys::address::p2pkh_from_pubkey_hash(hash, profile)
        }
        AddressEncodeKind::P2sh { hash_hex } => {
            let hash: [u8; 20] = fixed_hex(hash_hex)?;
            anvil_keys::address::p2sh_from_script_hash(hash, profile)
        }
        AddressEncodeKind::P2shScript { script_hex } => {
            let script = script_from_hex(script_hex)?;
            anvil_keys::address::p2sh_from_script(&script, profile).map_err(CliError::data)?
        }
        AddressEncodeKind::P2wpkh { pubkey_hex } => {
            let pubkey = anvil_keys::pubkey::from_hex(&pubkey_hex).map_err(CliError::data)?;
            anvil_keys::pubkey::p2wpkh_address(&pubkey, profile).map_err(CliError::data)?
        }
        AddressEncodeKind::P2shP2wpkh { pubkey_hex } => {
            let pubkey = anvil_keys::pubkey::from_hex(&pubkey_hex).map_err(CliError::data)?;
            anvil_keys::pubkey::p2sh_p2wpkh_address(&pubkey, profile).map_err(CliError::data)?
        }
        AddressEncodeKind::P2wsh { script_hex } => {
            let script = script_from_hex(script_hex)?;
            anvil_keys::address::p2wsh_from_script(&script, profile)
        }
        AddressEncodeKind::P2tr { pubkey_hex } => {
            let pubkey = anvil_keys::pubkey::from_hex(&pubkey_hex).map_err(CliError::data)?;
            anvil_keys::pubkey::p2tr_address(&pubkey, profile)
        }
    };
    let report = AddressEncoded {
        profile: profile.to_string(),
        address: address.to_string(),
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::address_encode(&report),
    }))
}

/// Parses exactly 20 bytes of hex; any other length is a data failure.
fn fixed_hex(hex: String) -> Result<[u8; 20], CliError> {
    <[u8; 20]>::from_hex(&hex).map_err(CliError::data)
}

/// Parses script hex; malformed hex is a data failure.
fn script_from_hex(hex: String) -> Result<ScriptBuf, CliError> {
    ScriptBuf::from_hex(&hex).map_err(CliError::data)
}

#[cfg(test)]
mod tests;
