//! `anvil address ...`: decode against an explicit profile, encode from a
//! hash, script, or public key. All semantics come from anvil-keys; nothing
//! here guesses a profile from the string.

use crate::cli::{
    AddressCommand, AddressDecodeArgs, AddressEncodeArgs, AddressEncodeCommon, AddressEncodeKind,
    AddressSubcommand, Format,
};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::AddressEncoded;
use bitcoin::Address;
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

/// `anvil address encode <kind>`: one address from one input form. The
/// profile and format ride on each kind (clap refuses a required global
/// argument, so the shared args are flattened into every form).
pub fn encode(args: AddressEncodeArgs) -> Result<Output, CliError> {
    match args.kind {
        AddressEncodeKind::P2pkh { hash_hex, common } => {
            let hash: [u8; 20] = fixed_hex(hash_hex)?;
            encode_report(
                anvil_keys::address::p2pkh_from_pubkey_hash(hash, common.profile),
                common,
            )
        }
        AddressEncodeKind::P2sh { hash_hex, common } => {
            let hash: [u8; 20] = fixed_hex(hash_hex)?;
            encode_report(
                anvil_keys::address::p2sh_from_script_hash(hash, common.profile),
                common,
            )
        }
        AddressEncodeKind::P2shScript { script_hex, common } => {
            let script = script_from_hex(script_hex)?;
            let address = anvil_keys::address::p2sh_from_script(&script, common.profile)
                .map_err(CliError::data)?;
            encode_report(address, common)
        }
        AddressEncodeKind::P2wpkh { pubkey_hex, common } => {
            let pubkey = anvil_keys::pubkey::from_hex(&pubkey_hex).map_err(CliError::data)?;
            let address = anvil_keys::pubkey::p2wpkh_address(&pubkey, common.profile)
                .map_err(CliError::data)?;
            encode_report(address, common)
        }
        AddressEncodeKind::P2shP2wpkh { pubkey_hex, common } => {
            let pubkey = anvil_keys::pubkey::from_hex(&pubkey_hex).map_err(CliError::data)?;
            let address = anvil_keys::pubkey::p2sh_p2wpkh_address(&pubkey, common.profile)
                .map_err(CliError::data)?;
            encode_report(address, common)
        }
        AddressEncodeKind::P2wsh { script_hex, common } => {
            let script = script_from_hex(script_hex)?;
            encode_report(
                anvil_keys::address::p2wsh_from_script(&script, common.profile),
                common,
            )
        }
        AddressEncodeKind::P2tr { pubkey_hex, common } => {
            let pubkey = anvil_keys::pubkey::from_hex(&pubkey_hex).map_err(CliError::data)?;
            encode_report(
                anvil_keys::pubkey::p2tr_address(&pubkey, common.profile),
                common,
            )
        }
    }
}

/// Renders one encoded address in the form's requested format.
fn encode_report(address: Address, common: AddressEncodeCommon) -> Result<Output, CliError> {
    let report = AddressEncoded {
        profile: common.profile.to_string(),
        address: address.to_string(),
    };
    Ok(Output::stdout_only(match common.format {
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
