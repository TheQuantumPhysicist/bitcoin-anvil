//! Card 9, Script Trace: render recorded pre-instruction depths and
//! the standalone outcome. There is no per-step stepping to drive, so the
//! button's only states are start and restart. The initial stack uses
//! the ONE shared row-group component (D-2-10), starting at zero rows
//! (D-2-8).

use super::{next_state, on_submit_and_click, text_of};
use crate::rows::{CellGate, FieldKind, GroupSpec, RowField};
use anvil_wasm::script::{TraceContext, TraceInputError, script_trace_report, trace_with_source};
use wasm_bindgen::JsCast;
use web_sys::Document;

/// The initial stack's row group (the spec is shared with the
/// persistence table, D-2-9). One column: one hexadecimal stack item.
const STACK_FIELDS: &[RowField] = &[RowField {
    name: "Stack item (hex)",
    hint: "Enter the hexadecimal stack item.",
    kind: FieldKind::Text,
}];

pub static STACK_GROUP: GroupSpec = GroupSpec {
    page: "trace",
    rows_id: "trace-stack-rows",
    add_id: "trace-add-stack-item",
    noun: "stack item",
    empty_text: "Initial stack is empty",
    fields: STACK_FIELDS,
    columns: "",
    hint_follows: None,
    // The stack's blank cell is an empty byte vector (the round-12
    // finding): the rows persist and restore, so a reloaded draft
    // runs the same trace.
    empty_cells_meaningful: true,
    tag_clearing_fields: &[],
    // The stack's cells are arbitrary byte vectors by design (the
    // trace's raw data), never key material: no cell gate (the scope
    // note at GroupSpec::cell_gate).
    cell_gate: CellGate::None,
    // The stack's order is the script's own: no move arrows.
    reorder: None,
};

pub fn wire(doc: &Document) {
    // Zero stack rows at wire time (D-2-8); the group teaches while
    // empty.
    crate::rows::wire_group(doc, &STACK_GROUP);
    on_submit_and_click(doc, "trace", start);
}

fn start(doc: &Document) {
    let script = text_of(doc, "trace-script");
    let stack: Vec<String> = crate::rows::values(doc, "trace-stack-rows")
        .iter()
        .filter_map(|row| row.first())
        .map(|item| item.trim().to_string())
        .collect();
    let panel = super::result_panel(doc, "trace");
    match trace_with_source(&script, &stack) {
        Ok(trace) => {
            panel.set_class_name("result");
            // The page's trace is standalone: script and initial
            // stack, no transaction. The next action says so (the
            // round-14 finding).
            super::render(
                &panel,
                &script_trace_report(&trace, TraceContext::Standalone),
            );
            next_state(doc, "trace", "finished", "Restart trace");
        }
        Err(TraceInputError::Script(error)) => super::fail(
            doc,
            "trace",
            "trace-script",
            "Enter the script as hexadecimal byte pairs.",
            &error,
        ),
        Err(TraceInputError::Stack(index, error)) => {
            super::render_error(
                &panel,
                &error.detail,
                "Enter hexadecimal byte pairs or leave the row blank for an empty vector.",
                None,
            );
            let fields = doc
                .query_selector_all("#trace-stack-rows input")
                .expect("stack inputs");
            if let Some(field) = crate::dom::nodes(&fields)
                .get(index)
                .and_then(|el| el.dyn_ref::<web_sys::HtmlElement>())
            {
                field.focus().ok();
            }
        }
    }
}
