//! `anvil address ...`: decode against an explicit profile, encode from a
//! hash, script, or public key. All semantics come from anvil-keys; nothing
//! here guesses a profile from the string.

use crate::cli::{
    AddressCommand, AddressCompareArgs, AddressDecodeArgs, AddressEncodeArgs, AddressEncodeCommon,
    AddressEncodeKind, AddressSubcommand, Format,
};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{
    AddressCompareReport, AddressEncoded, AddressSideReport, AddressVerdictReport,
};
use bitcoin::Address;
use bitcoin::ScriptBuf;
use bitcoin::hex::{DisplayHex as _, FromHex};

/// Runs one `anvil address ...` invocation.
pub fn run(command: AddressCommand) -> Result<Output, CliError> {
    match command.subcommand {
        AddressSubcommand::Decode(args) => decode(args),
        AddressSubcommand::Encode(args) => encode(args),
        AddressSubcommand::Compare(args) => compare(args),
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

/// `anvil address compare`: do two addresses pay the same recipient, under
/// one explicit profile? The verdict is the UI bridge's comparison rule:
/// payload equality first (the same kind AND bytes), then kind equality.
/// Both verdicts and every refusal are facts about the pair; only a
/// failing decode is an error, naming the side that failed.
pub fn compare(args: AddressCompareArgs) -> Result<Output, CliError> {
    super::single_stdin_operand(&[&args.address_a, &args.address_b])?;
    let text_a = super::read_input(&args.address_a)?;
    let text_b = super::read_input(&args.address_b)?;
    let a = decode_side("a", &text_a, args.profile)?;
    let b = decode_side("b", &text_b, args.profile)?;
    let verdict = if a.payload == b.payload {
        AddressVerdictReport::SameRecipient {
            kind: a.address_kind(),
            payload_hex: payload_hex(&a),
        }
    } else if a.address_kind() == b.address_kind() {
        AddressVerdictReport::SameKindDifferentPayload {
            kind: a.address_kind(),
        }
    } else {
        AddressVerdictReport::DifferentKind {
            kind_a: a.address_kind(),
            kind_b: b.address_kind(),
        }
    };
    let report = AddressCompareReport {
        profile: args.profile.to_string(),
        address_a: AddressSideReport {
            original: a.original.clone(),
            kind: a.address_kind(),
        },
        address_b: AddressSideReport {
            original: b.original.clone(),
            kind: b.address_kind(),
        },
        verdict,
    };
    Ok(Output::stdout_only(match args.format {
        Format::Json => output::json(&report)?,
        Format::Human => crate::human::address_compare(&report),
    }))
}

/// Decodes one compared address; the refusal names the side, so a bad
/// operand is never mistaken for the other one's.
fn decode_side(
    side: &str,
    text: &str,
    profile: anvil_chain::ChainProfile,
) -> Result<anvil_keys::DecodedAddress, CliError> {
    anvil_keys::address::decode_address(text, profile)
        .map_err(|error| CliError::msg(format!("address {side} ({text:?}): {error}")))
}

/// The payload's bytes, hex, shown beside the same-recipient verdict (the
/// bridge's display rule: both legacy kinds are 20-byte hash160s, so the
/// hex form is the same display for each; the witness program's bytes are
/// its own).
fn payload_hex(decoded: &anvil_keys::DecodedAddress) -> String {
    match &decoded.payload {
        anvil_keys::AddressPayload::PubkeyHash(hash)
        | anvil_keys::AddressPayload::ScriptHash(hash) => hash.as_slice().as_hex().to_string(),
        anvil_keys::AddressPayload::Witness {
            version: _,
            program,
        } => program.as_slice().as_hex().to_string(),
    }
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
