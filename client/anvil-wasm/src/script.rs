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

/// Traces script execution one step at a time. Signature-checking
/// opcodes report their transaction-context need as a typed verdict,
/// never a fake pass.
pub fn script_trace_typed(
    script_hex: &str,
    initial_stack_hex: &[String],
) -> Result<anvil_script::TraceReport, WasmError> {
    let raw = hex_bytes(script_hex)?;
    let script = ScriptBuf::from_bytes(raw);
    let stack: Result<Vec<Vec<u8>>, WasmError> = initial_stack_hex
        .iter()
        .map(|item| Vec::from_hex(item).map_err(WasmError::rejected))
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

/// The trace as an inspection report. The verdict distinguishes
/// completed, failed (one named stop), and truncated at the step
/// bound; transaction-context needs are failures of the same honesty
/// class (unavailable information), never fake passes.
pub fn script_trace_report(report: &anvil_script::TraceReport) -> InspectionReport {
    let mut rows = Vec::new();
    let mut steps_evidence = Vec::new();
    for step in &report.steps {
        rows.push(Row::text(
            format!("Step {}", step.pc),
            format!(
                "{} (stack {}, altstack {})",
                step.opcode, step.stack_size, step.altstack_size
            ),
        ));
        steps_evidence.push(format!(
            "pc {}: {} -- stack {}, altstack {}",
            step.pc, step.opcode, step.stack_size, step.altstack_size
        ));
    }
    let (badge, conclusion, reason, failure, next_action) = match &report.verdict {
        TraceVerdict::Completed { final_stack } => {
            let stack_text = final_stack
                .iter()
                .map(|item| item.as_hex().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            (
                Badge::new(BadgeKind::Verified, "Completed"),
                "The script executed to completion with a satisfying result.".into(),
                "Execution ended with a non-empty stack whose top element is true.".into(),
                None,
                format!("Final stack (bottom first): [{stack_text}]."),
            )
        }
        TraceVerdict::Failed { error } => (
            Badge::new(BadgeKind::Rejected, "Failed"),
            format!("Execution stopped: {error}."),
            "The failing opcode's rule fired; the step list shows the exact machine state at the stop.".into(),
            Some(error.to_string()),
            "Inspect the failing step's stack state above; fix the script or the initial stack.".into(),
        ),
        TraceVerdict::Truncated => (
            Badge::new(BadgeKind::Unknown, "Truncated"),
            format!("The trace stopped at the {}-step bound before reaching a verdict.", anvil_script::MAX_STEPS),
            "A bounded trace refuses to run unbounded; the script's remaining behavior is unknown.".into(),
            None,
            "Shorten the script or raise the bound in the engine before re-tracing.".into(),
        ),
    };
    let evidence_rows = steps_evidence
        .iter()
        .map(|line| Row::text("Machine state", line.clone()))
        .collect();
    let failure_evidence = failure
        .as_ref()
        .map(|failure| {
            vec![EvidenceGroup::new(
                "Stopping error",
                vec![Row::text("Error", failure.clone())],
            )]
        })
        .unwrap_or_default();
    let mut evidence = failure_evidence;
    evidence.push(EvidenceGroup::new("Execution history", evidence_rows));
    InspectionReport {
        heading: "Complete script trace".into(),
        badge,
        rows,
        evidence,
        verdict: Verdict {
            conclusion,
            reason,
            evidence: vec![],
            next_action,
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
            evidence: vec![],
            next_action: "Disassemble it back to check, or spend to it as a raw script.".into(),
        },
    }
}
