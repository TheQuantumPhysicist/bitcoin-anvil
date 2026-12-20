//! `anvil psbt ...`: inspect, combine, finalize, extract, and edit dispatch.
//! Parsing, inspection, merging, finalization, and the edit operations
//! themselves come from anvil-psbt; this module adapts parsed arguments to
//! those seams and formats the results.

pub mod edit;
pub mod sign;

use crate::cli::{Format, PsbtCommand, PsbtEncoding, PsbtInspectArgs, PsbtSubcommand};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::PsbtInspectEnvelope;
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt;
use bitcoin::{Amount, Transaction, TxIn};

/// Runs one `anvil psbt ...` invocation.
pub fn run(command: PsbtCommand) -> Result<Output, CliError> {
    match command.subcommand {
        PsbtSubcommand::Inspect(args) => inspect(args),
        PsbtSubcommand::Combine(args) => combine(args),
        PsbtSubcommand::Finalize(args) => finalize(args),
        PsbtSubcommand::Extract(args) => extract(args),
        PsbtSubcommand::Edit(args) => edit::run(args),
        PsbtSubcommand::Sign(args) => sign::run(args),
    }
}

/// PSBT text argument to a parsed PSBT: `-` reads standard input; the text is
/// auto-detected as hex or base64 unless an explicit encoding was requested.
/// Auto-detection tries hex first: a base64 PSBT always begins with the fixed
/// prefix `cHNidP8` (the encoding of the PSBT magic), which is never valid
/// hex, while hex-only alphabets can collide with base64.
pub fn parse_psbt_text(text: &str, encoding: PsbtEncoding) -> Result<psbt::Psbt, CliError> {
    match encoding {
        PsbtEncoding::Base64 => anvil_psbt::parse_base64(text).map_err(CliError::data),
        PsbtEncoding::Hex => anvil_psbt::parse_hex(text).map_err(CliError::data),
        PsbtEncoding::Auto => match anvil_psbt::parse_hex(text) {
            Ok(parsed) => Ok(parsed),
            Err(hex_error) => match anvil_psbt::parse_base64(text) {
                Ok(parsed) => Ok(parsed),
                Err(base64_error) => Err(CliError::msg(format!(
                    "input is neither valid PSBT hex ({hex_error}) nor valid PSBT base64 ({base64_error})"
                ))),
            },
        },
    }
}

/// Resolves a PSBT argument (argument text or stdin) to a parsed PSBT.
pub fn parse_psbt(arg: &str, encoding: PsbtEncoding) -> Result<psbt::Psbt, CliError> {
    let text = super::read_input(arg)?;
    parse_psbt_text(&text, encoding)
}

/// `anvil psbt inspect`: full-field report with the per-input
/// missing-for-signing/finalization report, plus the fee view over the
/// PSBT's own UTXO values (same seam as `tx decode`: exact when every input's
/// value is known, unknown-with-missing-count otherwise).
pub fn inspect(args: PsbtInspectArgs) -> Result<Output, CliError> {
    let psbt = parse_psbt(&args.psbt, args.encoding)?;
    let report = anvil_psbt::inspect(&psbt, args.profile).map_err(CliError::data)?;
    let fee = fee_report(&psbt)?;
    let stdout = match args.format {
        Format::Json => output::json(&PsbtInspectEnvelope { psbt: &report, fee })?,
        Format::Human => crate::human::psbt_inspect(&report, &fee),
    };
    Ok(Output::stdout_only(stdout))
}

/// The fee view over a PSBT's own UTXO data: each input's value comes from
/// its witness UTXO or, for legacy inputs, the spent output inside the
/// non-witness UTXO. An input without either (or with a non-witness UTXO
/// that does not contain the spent output) counts as missing -- a number is
/// never fabricated from partial data.
fn fee_report(psbt: &psbt::Psbt) -> Result<crate::reports::FeeReport, CliError> {
    let prevouts: Vec<Option<Amount>> = psbt
        .inputs
        .iter()
        .zip(&psbt.unsigned_tx.input)
        .enumerate()
        .map(|(index, (input, txin))| input_value(index, input, txin))
        .collect::<Result<Vec<_>, _>>()?;
    super::fee_view(&psbt.unsigned_tx, &prevouts)
}

/// The value an input spends, when the PSBT carries it. A non-witness UTXO
/// whose transaction does not match the input's prevout is refused: its
/// value is untrusted (UTXO substitution, exit-3 policy refusal), never
/// fed into the fee view.
fn input_value(index: usize, input: &psbt::Input, txin: &TxIn) -> Result<Option<Amount>, CliError> {
    if let Some(witness_utxo) = &input.witness_utxo {
        return Ok(Some(witness_utxo.value));
    }
    let Some(previous_tx) = &input.non_witness_utxo else {
        return Ok(None);
    };
    let utxo_txid = previous_tx.compute_txid();
    if utxo_txid != txin.previous_output.txid {
        return Err(CliError::msg(format!(
            "input {index}: non-witness UTXO txid {utxo_txid} does not match the outpoint's txid {outpoint}: the embedded transaction is not the spent one",
            outpoint = txin.previous_output.txid,
        )));
    }
    let vout = usize::try_from(txin.previous_output.vout).ok();
    Ok(vout.and_then(|vout| previous_tx.output.get(vout).map(|spent| spent.value)))
}

/// `anvil psbt combine`: BIP 174 merge of compatible PSBTs. Different
/// unsigned transactions, misaligned shapes, and conflicting data are data
/// errors naming the conflict; a clean merge is the union of per-signer data.
pub fn combine(args: crate::cli::PsbtCombineArgs) -> Result<Output, CliError> {
    let operands: Vec<&str> = [&args.psbt_a[..], &args.psbt_b[..]]
        .into_iter()
        .chain(args.more.iter().map(|more| more.as_str()))
        .collect();
    super::single_stdin_operand(&operands)?;
    let mut merged = parse_psbt(operands[0], args.encoding)?;
    for operand in &operands[1..] {
        let next = parse_psbt(operand, args.encoding)?;
        merged = anvil_psbt::combine(&merged, &next).map_err(CliError::data)?;
    }
    Ok(Output::stdout_only(format!(
        "{}\n",
        anvil_psbt::to_base64(&merged)
    )))
}

/// `anvil psbt finalize`: finalize supported input types and print the
/// finalized PSBT base64. Blocked inputs (missing signatures, unsupported
/// types, wrong version) are data errors naming every blockage; unsupported
/// types never pass through as success.
pub fn finalize(args: crate::cli::PsbtFinalizeArgs) -> Result<Output, CliError> {
    let psbt = parse_psbt(&args.psbt, args.encoding)?;
    let outcome = anvil_psbt::finalize(&psbt).map_err(CliError::data)?;
    Ok(Output::stdout_only(format!(
        "{}\n",
        anvil_psbt::to_base64(&outcome.psbt)
    )))
}

/// `anvil psbt extract`: the finalized transaction hex. Goes through the
/// same finalization seam, so a not-finalizable PSBT is a typed data error
/// instead of the engine's generic extraction failure.
pub fn extract(args: crate::cli::PsbtExtractArgs) -> Result<Output, CliError> {
    let psbt = parse_psbt(&args.psbt, args.encoding)?;
    let outcome = anvil_psbt::finalize(&psbt).map_err(CliError::data)?;
    Ok(Output::stdout_only(format!(
        "{}\n",
        transaction_hex(&outcome.transaction)
    )))
}

/// The consensus-serialized transaction, hex: shared with tests.
fn transaction_hex(transaction: &Transaction) -> String {
    bitcoin::consensus::serialize(transaction)
        .as_hex()
        .to_string()
}
#[cfg(test)]
mod tests;
