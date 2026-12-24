//! Script laboratory surfaces over `anvil-script`: Core-compatible
//! assembly, structured disassembly, and the single-step execution
//! trace. Report formation is pure Rust here.

use crate::error::WasmError;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use crate::support::hex_bytes;
use anvil_script::{AsmMode, ItemPayload, StepError, Verdict as TraceVerdict};
use bitcoin::ScriptBuf;
use bitcoin::hex::{DisplayHex, FromHex};
use serde::{Deserialize, Serialize};

/// The assembler's push-form policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsmModeArg {
    Minimal,
    NonMinimal,
}

/// One disassembly item's view: opcode or push, with its byte span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptItemView {
    /// Byte offset in the script.
    pub offset: u64,
    /// Byte length, from this item's start to the next (the engine's
    /// disassembly walk is order-preserving).
    pub byte_len: u64,
    /// The item text: an opcode name or a `PUSHDATA(...)` form.
    pub text: String,
    /// Push payload bytes, hex, when the item is a push.
    pub data_hex: Option<String>,
}

/// The disassembly view: the whole script's asm plus per-item spans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptDisassembly {
    pub asm: String,
    pub items: Vec<ScriptItemView>,
}

/// The execution trace's step view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceStepView {
    pub pc: u64,
    pub opcode: String,
    pub stack_size: u64,
    pub altstack_size: u64,
}

/// The execution trace view: steps plus the typed verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceView {
    pub steps: Vec<TraceStepView>,
    /// "completed" | "failed" | "truncated".
    pub verdict: String,
    /// The failure's engine message when the verdict failed.
    pub failure: Option<String>,
}

// --- typed doors -----------------------------------------------------------

/// Assembles asm tokens into a script; returns its hex.
pub fn script_assemble_typed(asm: &str, mode: AsmModeArg) -> Result<String, WasmError> {
    let engine_mode = match mode {
        AsmModeArg::Minimal => AsmMode::Minimal,
        AsmModeArg::NonMinimal => AsmMode::NonMinimal,
    };
    let script = anvil_script::assemble(asm, engine_mode).map_err(WasmError::rejected)?;
    Ok(script.as_bytes().as_hex().to_string())
}

/// Disassembles script hex into asm plus per-item byte spans.
pub fn script_disassemble_typed(script_hex: &str) -> Result<ScriptDisassembly, WasmError> {
    let raw = hex_bytes(script_hex)?;
    let raw_len = crate::support::widen(raw.len());
    let script = ScriptBuf::from_bytes(raw);
    let items = anvil_script::disassemble(&script);
    // The byte span of each item runs to the next item's offset (the
    // walk visits them in order); the last one runs to the script end.
    let mut views: Vec<ScriptItemView> = items
        .iter()
        .map(|item| ScriptItemView {
            offset: crate::support::widen(item.offset),
            byte_len: 0,
            text: item_text(&item.payload),
            data_hex: payload_hex(&item.payload),
        })
        .collect();
    for index in 0..views.len().saturating_sub(1) {
        views[index].byte_len = views[index + 1].offset - views[index].offset;
    }
    if let Some(last) = views.last_mut() {
        last.byte_len = raw_len - last.offset;
    }
    Ok(ScriptDisassembly {
        asm: anvil_script::to_asm_string(&script),
        items: views,
    })
}

fn item_text(payload: &ItemPayload) -> String {
    match payload {
        ItemPayload::Opcode(opcode) => opcode.to_string(),
        ItemPayload::Push { opcode, data } => {
            format!("{opcode} push {} bytes", data.len())
        }
        ItemPayload::Truncated { opcode } => {
            format!("{opcode} TRUNCATED: the push data runs past the script end")
        }
    }
}

fn payload_hex(payload: &ItemPayload) -> Option<String> {
    match payload {
        ItemPayload::Push { data, opcode: _ } => Some(data.as_hex().to_string()),
        _ => None,
    }
}

/// The source of invalid trace input, before interpretation.
#[derive(Debug)]
pub enum TraceInputError {
    Script(WasmError),
    Stack(usize, WasmError),
}

/// Trace input errors at the export boundary.
pub fn script_trace_typed(
    script_hex: &str,
    initial_stack_hex: &[String],
) -> Result<anvil_script::TraceReport, WasmError> {
    trace_with_source(script_hex, initial_stack_hex).map_err(|error| match error {
        TraceInputError::Script(error) | TraceInputError::Stack(_, error) => error,
    })
}

/// Traces a standalone script, retaining the offending stack index.
pub fn trace_with_source(
    script_hex: &str,
    initial_stack_hex: &[String],
) -> Result<anvil_script::TraceReport, TraceInputError> {
    let raw = hex_bytes(script_hex).map_err(TraceInputError::Script)?;
    let script = ScriptBuf::from_bytes(raw);
    let stack: Result<Vec<Vec<u8>>, TraceInputError> = initial_stack_hex
        .iter()
        .enumerate()
        .map(|(index, item)| {
            Vec::from_hex(item).map_err(|error| {
                TraceInputError::Stack(
                    index,
                    WasmError::msg(format!(
                        "Stack row {} is not valid hex: {error}.",
                        index + 1
                    )),
                )
            })
        })
        .collect();
    Ok(anvil_script::trace(&script, stack?))
}

// --- report formation ------------------------------------------------------

/// The disassembly as an inspection report.
pub fn script_disassemble_report(disassembly: &ScriptDisassembly) -> InspectionReport {
    let mut evidence = Vec::new();
    for (index, item) in disassembly.items.iter().enumerate() {
        let mut rows = vec![
            Row::number("Offset (bytes)", item.offset),
            Row::text("Item", item.text.clone()),
        ];
        if let Some(data) = &item.data_hex {
            rows.push(Row::hex("Push data", data.clone()));
        }
        evidence.push(EvidenceGroup::new(format!("Item {index}"), rows));
    }
    InspectionReport {
        heading: "Script disassembly".into(),
        badge: Badge::new(BadgeKind::Decoded, "Disassembled"),
        rows: vec![Row::asm("Asm", disassembly.asm.clone())],
        evidence,
        verdict: Verdict {
            conclusion: "Every byte of the script is accounted for by a named item.".into(),
            reason: "The disassembly walks pushes and opcodes in order; a truncated push is named, never guessed.".into(),
            evidence: vec![format!("{} items", disassembly.items.len())],
            next_action: "Execute it step by step with the script trace before trusting it.".into(),
        },
    }
}

/// Where a trace ran: alone (the Script Trace page's interpreter, no
/// transaction supplied) or inside a transaction context. The next
/// action names what the result establishes per context (the
/// round-14 finding): a standalone trace cannot send the user to
/// "check this transaction in Analysis" -- no transaction was
/// supplied.
pub enum TraceContext {
    Standalone,
    Transaction,
}

/// Depths are sampled before each instruction; only completion supplies stack contents.
pub fn script_trace_report(
    report: &anvil_script::TraceReport,
    context: TraceContext,
) -> InspectionReport {
    let mut rows = Vec::new();
    let mut evidence = Vec::new();
    for step in &report.steps {
        rows.push(Row::text(
            format!("Byte offset {}", step.pc),
            format!(
                "{} (pre-execution depths: stack {}, altstack {})",
                step.opcode, step.stack_size, step.altstack_size
            ),
        ));
    }
    let (badge, conclusion, reason, next_action) = match &report.verdict {
        TraceVerdict::Completed { final_stack } => {
            let stack_text = final_stack
                .iter()
                .map(|item| {
                    if item.is_empty() {
                        "<empty vector>".to_owned()
                    } else {
                        item.as_hex().to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            evidence.push(EvidenceGroup::new(
                "Standalone result",
                vec![Row::text(
                    "Final stack (bottom first)",
                    format!("[{stack_text}]"),
                )],
            ));
            // The next action is contextual (the round-14 finding): a
            // standalone trace explains what the result establishes
            // and what full validation still needs; a transaction
            // context keeps the Analysis referral.
            let next_action = match context {
                TraceContext::Standalone => {
                    "This trace ran on the script alone. Full spend validation also needs the transaction and its previous outputs."
                }
                TraceContext::Transaction => {
                    "Review the instruction depths. Full spend validation needs the previous outputs: check this transaction in Analysis, and verify signatures after signing."
                }
            };
            (
                Badge::new(BadgeKind::Verified, "Standalone execution completed"),
                "The standalone interpreter completed; no transaction was verified.".into(),
                "The final stack has a true top element.",
                next_action,
            )
        }
        TraceVerdict::Failed { error } => {
            evidence.push(EvidenceGroup::new(
                "Interpreter stop",
                vec![Row::text("Reason", error.to_string())],
            ));
            match error {
                StepError::NeedsTransactionContext => (
                    Badge::new(BadgeKind::Unknown, "Unknown"),
                    "The instruction could not be evaluated.".into(),
                    "The standalone interpreter lacks the spending transaction. This is not a signature rejection.",
                    "Check the spend with the transaction, input index and previous output in a transaction-aware verifier.",
                ),
                StepError::NonMinimalNumber | StepError::NonMinimalPush => (
                    Badge::new(BadgeKind::Rejected, "Modeled policy failure"),
                    format!("Minimal-data policy stopped execution: {error}."),
                    "The interpreter enforces minimal encodings. This does not establish consensus failure.",
                    "Use a minimal push or number encoding and restart the trace.",
                ),
                other => (
                    Badge::new(BadgeKind::Rejected, "Execution failed"),
                    format!("Standalone execution failed: {other}."),
                    match other {
                        StepError::FinalStackEmpty => {
                            "The script left no result to test for truth."
                        }
                        StepError::FinalStackFalsy => {
                            "The final stack’s top item evaluates to false."
                        }
                        StepError::UnbalancedConditional => {
                            "The conditional structure is unmatched. Each IF or NOTIF needs an ENDIF, and ELSE needs an open branch."
                        }
                        _ => "The script or its operands violated a standalone interpreter rule.",
                    },
                    "Review the script and initial stack against the stopping reason, then restart the trace.",
                ),
            }
        }
        TraceVerdict::Truncated => (
            Badge::new(BadgeKind::Unknown, "Truncated"),
            format!(
                "The trace stopped at the {}-step bound before reaching a verdict.",
                anvil_script::MAX_STEPS
            ),
            "The remaining behavior is unknown.",
            "Trace a shorter section with its required initial stack.",
        ),
    };
    InspectionReport {
        heading: "Standalone script trace".into(),
        badge,
        rows,
        evidence,
        verdict: Verdict {
            conclusion,
            reason: reason.into(),
            evidence: vec![format!("Recorded instructions: {}.", report.steps.len())],
            next_action: next_action.into(),
        },
    }
}

/// Exposes a step error's message for the trace page's error panel.
pub fn step_error_message(error: &StepError) -> String {
    error.to_string()
}

/// The assembly result as an inspection report.
pub fn script_assemble_report(script_hex: &str) -> InspectionReport {
    InspectionReport {
        heading: "Script assembly".into(),
        badge: Badge::new(BadgeKind::Decoded, "Assembled"),
        rows: vec![Row::hex("Script (hex)", script_hex.to_string())],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The tokens assembled into a script, byte for byte.".into(),
            reason: "The assembler parses Core-compatible token spellings; the byte count matches the tokens.".into(),
            evidence: vec![format!("Assembled script: {} bytes.", script_hex.len() / 2)],
            next_action: "Disassemble it back to check, or spend to it as a raw script.".into(),
        },
    }
}
