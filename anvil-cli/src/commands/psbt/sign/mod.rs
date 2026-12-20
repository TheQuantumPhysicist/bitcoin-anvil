//! `anvil psbt sign`: partial signatures over named PSBT inputs.
//!
//! - Signing goes through anvil-sign's `sign_psbt_input` (the only signer
//!   seam; RFC 6979 deterministic nonces, engine strict-DER). The resulting
//!   BIP 174 partial signature (key + signature) is recorded through
//!   anvil-psbt's `set_partial_signature` workbench seam, which verifies
//!   fresh signatures against the recomputed digest before insertion (a
//!   non-verifying fresh signature is refused, never reported as added)
//!   and verifies kept ones (a non-verifying kept entry warns and stays);
//!   the PSBT is re-serialized to base64, the interchange format, on
//!   stdout.
//! - The per-input summary (type, signature added, warnings) goes to stderr
//!   as JSON on every run, the channel `psbt edit` reports on.
//! - Key material (WIF or xprv) enters through the shared stdin-only slot:
//!   the argument accepts `-` and rejects every other value, so a secret
//!   can never sit in argv (spec section 18).
//! - Signability is anvil-sign's decision, never a CLI guess: taproot,
//!   P2WSH, multisig, and other unsupported shapes come back as typed
//!   errors naming the input and its class, in the same refusal spirit as
//!   the finalizer (every blockage named, nothing passed through as
//!   success).

use crate::cli::{PsbtEncoding, PsbtSignArgs};
use crate::commands::psbt::parse_psbt;
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{PsbtSignInputReport, PsbtSignReport, PsbtSignWarning};
use anvil_core::SighashMode;
use bitcoin::psbt;

/// Runs one `anvil psbt sign <PSBT|-> ... -` invocation: signed PSBT base64
/// on stdout, the per-input JSON summary on stderr.
pub fn run(args: PsbtSignArgs) -> Result<Output, CliError> {
    // The key slot is `-` by construction, so a `-` PSBT would need the same
    // stream; standard input is readable once per process.
    crate::commands::single_stdin_operand(&[&args.psbt, &args.key])?;
    let key_material = crate::commands::read_input(&args.key)?;
    let key_material = key_material.trim();
    let path = match &args.path {
        Some(path) => Some(crate::commands::parse_derivation_path(path)?),
        None => None,
    };
    let signing_key = crate::commands::read_signing_key(key_material, args.profile, path.as_ref())?;
    let mut psbt = parse_psbt(&args.psbt, PsbtEncoding::Auto)?;
    // The input-type labels come from the inspector's public seam (its
    // report carries anvil_psbt::InputType per input); the signing decision
    // itself stays anvil-sign's.
    let inspection = anvil_psbt::inspect(&psbt, args.profile).map_err(CliError::data)?;
    let mut summary = PsbtSignReport { inputs: Vec::new() };
    let mut failures = Vec::new();
    for &index in &args.input {
        match sign_input(&mut psbt, index, &signing_key, &inspection) {
            Ok(row) => summary.inputs.push(row),
            Err(error) => failures.push(format!("input {index}: {error}")),
        }
    }
    // Every blockage is named, like the finalizer's refusal; a partial
    // result is never presented as success.
    if !failures.is_empty() {
        return Err(CliError::msg(failures.join("\n")));
    }
    Ok(Output::with_verdict(
        format!("{}\n", anvil_psbt::to_base64(&psbt)),
        output::json(&summary)?,
        output::EXIT_OK,
    ))
}

/// Signs one named input and returns its summary row. The mode is the
/// input's pinned sighash type (BIP 174: the stored type decides) or
/// SIGHASH_ALL when the input pins none -- Core's default.
fn sign_input(
    psbt: &mut psbt::Psbt,
    index: usize,
    signing_key: &crate::commands::SigningKey,
    inspection: &anvil_psbt::InspectReport,
) -> Result<PsbtSignInputReport, CliError> {
    // Bounds first: the type label and the signature both need a real
    // input, and the typed out-of-range error is the refusal either way.
    if index >= psbt.inputs.len() {
        return Err(CliError::data(anvil_sign::SignError::InputIndex {
            index,
            inputs: psbt.inputs.len(),
        }));
    }
    let input_type = inspection.missing.inputs[index].input_type;
    let mode = match psbt.inputs[index].sighash_type.as_ref() {
        Some(stored) => {
            anvil_core::SighashMode::from_consensus(stored.to_u32()).map_err(CliError::data)?
        }
        None => SighashMode::All,
    };
    let signed = anvil_sign::sign_psbt_input(
        psbt,
        index,
        mode,
        &signing_key.secret,
        signing_key.compressed,
    )
    .map_err(CliError::data)?;
    // Keep/verify/insert is the workbench seam's tested decision, never a
    // raw map write here: a fresh signature that does not verify against
    // the recomputed digest is refused (never reported as added), and a
    // kept entry is verified, with a loud typed warning when it does not.
    let recorded = anvil_psbt::set_partial_signature(psbt, index, signed.pubkey, signed.signature)
        .map_err(CliError::data)?;
    *psbt = recorded.psbt;
    let mut warnings = Vec::new();
    if !recorded.signature_added {
        warnings.push(PsbtSignWarning::ExistingSignatureKept);
    }
    for warning in recorded.warnings {
        warnings.push(match warning {
            anvil_psbt::PartialSignatureWarning::KeptSignatureNotVerifying => {
                PsbtSignWarning::KeptSignatureNotVerifying
            }
        });
    }
    Ok(PsbtSignInputReport {
        index,
        input_type,
        signature_added: recorded.signature_added,
        warnings,
    })
}

#[cfg(test)]
mod tests;
