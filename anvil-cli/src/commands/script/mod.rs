//! `anvil script ...`: assemble, disassemble, inspect. All script semantics
//! come from anvil-script; this module adapts parsed arguments and formats
//! the results.

use crate::cli::{
    AsmModeArg, Format, ScriptAssembleArgs, ScriptCommand, ScriptDisassembleArgs,
    ScriptInspectArgs, ScriptSubcommand,
};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{AssembleReport, DisassembleReport, ScriptInspectReport, ScriptItemReport};
use bitcoin::ScriptBuf;
use bitcoin::hex::DisplayHex;

/// Runs one `anvil script ...` invocation.
pub fn run(command: ScriptCommand) -> Result<Output, CliError> {
    match command.subcommand {
        ScriptSubcommand::Assemble(args) => assemble(args),
        ScriptSubcommand::Disassemble(args) => disassemble(args),
        ScriptSubcommand::Inspect(args) => inspect(args),
    }
}

/// Parses the script-hex argument: `-` reads standard input; malformed hex is
/// a data failure (exit code 3).
fn script_hex(arg: &str) -> Result<ScriptBuf, CliError> {
    let text = super::read_input(arg)?;
    ScriptBuf::from_hex(&text).map_err(CliError::data)
}

/// `anvil script assemble`: token string to script bytes.
pub fn assemble(args: ScriptAssembleArgs) -> Result<Output, CliError> {
    let mode = match args.mode {
        AsmModeArg::Minimal => anvil_script::AsmMode::Minimal,
        AsmModeArg::NonMinimal => anvil_script::AsmMode::NonMinimal,
    };
    let script = anvil_script::assemble(&args.tokens, mode).map_err(CliError::data)?;
    let report = AssembleReport {
        hex: script.as_bytes().as_hex().to_string(),
        asm: anvil_script::to_asm_string(&script),
        size: script.len(),
    };
    Ok(Output::stdout_only(format_report(
        &report,
        args.format,
        crate::human::script_assemble,
    )?))
}

/// `anvil script disassemble`: script hex to Core-compatible asm.
pub fn disassemble(args: ScriptDisassembleArgs) -> Result<Output, CliError> {
    let script = script_hex(&args.script_hex)?;
    let report = DisassembleReport {
        asm: anvil_script::to_asm_string(&script),
        size: script.len(),
    };
    Ok(Output::stdout_only(format_report(
        &report,
        args.format,
        crate::human::script_disassemble,
    )?))
}

/// `anvil script inspect`: items with byte offsets, push data, and
/// minimal-push flags; truncation is surfaced, never skipped.
pub fn inspect(args: ScriptInspectArgs) -> Result<Output, CliError> {
    let script = script_hex(&args.script_hex)?;
    let items = anvil_script::disassemble(&script)
        .iter()
        .map(item_report)
        .collect();
    let report = ScriptInspectReport {
        script_hex: script.as_bytes().as_hex().to_string(),
        size: script.len(),
        items,
    };
    Ok(Output::stdout_only(format_report(
        &report,
        args.format,
        crate::human::script_inspect,
    )?))
}

/// Flattens one borrowed instruction into its serializable report item. The
/// payload match is exhaustive so a new anvil-script instruction kind is a
/// compile error here.
fn item_report(item: &anvil_script::ScriptItem<'_>) -> ScriptItemReport {
    let opcode = format!("{:#04x}", item.opcode().to_u8());
    match item.payload {
        anvil_script::ItemPayload::Opcode(payload) => ScriptItemReport {
            offset: item.offset,
            opcode,
            name: opcode_name(payload.to_u8()),
            data_hex: None,
            minimal: None,
            truncated: false,
        },
        anvil_script::ItemPayload::Push {
            opcode: push_form,
            data,
        } => ScriptItemReport {
            offset: item.offset,
            opcode,
            name: opcode_name(push_form.to_u8()),
            data_hex: Some(data.as_hex().to_string()),
            minimal: item.is_minimal(),
            truncated: false,
        },
        anvil_script::ItemPayload::Truncated { opcode: push_form } => ScriptItemReport {
            offset: item.offset,
            opcode,
            name: opcode_name(push_form.to_u8()),
            data_hex: None,
            minimal: None,
            truncated: true,
        },
    }
}

/// Core opcode name when the byte has one; direct push bytes 0x00..=0x4e have
/// no name row and stay `None` (the push data column describes them).
fn opcode_name(byte: u8) -> Option<String> {
    anvil_script::display_name(byte).map(|name| name.into_owned())
}

/// Formats a report in the requested output format; both branches produce the
/// full document, so no format silently drops facts.
fn format_report<T>(report: &T, format: Format, human: fn(&T) -> String) -> Result<String, CliError>
where
    T: serde::Serialize,
{
    match format {
        Format::Json => output::json(report),
        Format::Human => Ok(human(report)),
    }
}

#[cfg(test)]
mod tests;
