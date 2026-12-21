//! Card 9, Script Trace: the complete trace is computed once in Rust
//! and rendered whole: every step, the stack after each, and the
//! stopping point. There is no per-step stepping to drive, so the
//! button's only states are start and restart.

use super::{next_state, on_submit_and_click, run, state_of, text_of};
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "trace", move |doc| {
        match state_of(doc, "trace").as_str() {
            "finished" => restart(doc),
            _ => start(doc),
        }
    });
}

fn start(doc: &Document) {
    let script = text_of(doc, "trace-script");
    let stack: Vec<String> = text_of(doc, "trace-stack")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    run(
        doc,
        "trace",
        "trace-script",
        "Inspect the failing step's stack state; fix the script or the initial stack.",
        move |doc| {
            let trace = anvil_wasm::script::script_trace_typed(&script, &stack)?;
            let report = anvil_wasm::script::script_trace_report(&trace);
            // The report IS the complete trace: every step is rendered
            // at once, so the only next action is a restart.
            next_state(doc, "trace", "finished", "Restart trace");
            Ok(report)
        },
    );
}

fn restart(doc: &Document) {
    start(doc);
}
