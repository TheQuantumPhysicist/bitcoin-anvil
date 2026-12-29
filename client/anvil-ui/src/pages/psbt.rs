//! Card 10, PSBT Workbench: inspect, combine, sign, finalize, extract.
//! The stages pass the ACTUAL typed artifacts: Combine keeps the
//! combined PSBT; Finalize consumes that artifact (or the field's PSBT
//! when no combine ran) and keeps the finalized outcome; Extract uses
//! that outcome's transaction. No stage re-reads a report's display
//! string or re-runs a stage the user already ran. Any source edit
//! clears the kept artifacts (the shared invalidation), so a stale
//! combine never finalizes. The operation list carries only what the
//! engine's doors earn (D-1-4): there is no Convert, because no CLI
//! command converts PSBT v0 to v2.

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of};
use crate::dom::element;
use std::cell::RefCell;
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlSelectElement};

thread_local! {
    /// The last Combine's product: the combined PSBT itself, the typed
    /// artifact Finalize consumes.
    static COMBINED: RefCell<Option<bitcoin::psbt::Psbt>> = const { RefCell::new(None) };
    /// The last Finalize's product: the typed outcome whose
    /// transaction Extract takes.
    static FINALIZED: RefCell<Option<anvil_wasm::psbt::FinalizeOutcome>> =
        const { RefCell::new(None) };
}

/// The page's kept typed artifacts are gone: the shared invalidation's
/// workbench arm (any source edit, operation change, or chain-profile
/// change lands here). A stage product never outlives its sources.
pub fn reset_artifacts() {
    COMBINED.with(|cell| cell.borrow_mut().take());
    FINALIZED.with(|cell| cell.borrow_mut().take());
}

/// The empty state's button label for one operation: the label names
/// the consequence of the click (D-2-7).
pub fn initial_label(operation: &str) -> &'static str {
    match operation {
        "Combine" => "Combine PSBTs",
        "Sign" => "Check signing readiness",
        "Finalize" => "Finalize PSBT",
        "Extract" => "Extract transaction",
        "Edit" => "Edit unsigned transaction",
        _ => "Inspect PSBT",
    }
}

pub fn clear_partner(doc: &Document) {
    element::<web_sys::HtmlTextAreaElement>(doc, "psbt-second").set_value("");
}

pub fn wire(doc: &Document) {
    let primary = element::<web_sys::HtmlTextAreaElement>(doc, "psbt-artifact");
    let handle = doc.clone();
    crate::dom::listen(&primary, "input", move |_: web_sys::Event| {
        clear_partner(&handle)
    });
    // The second-PSBT field is Combine's parameter and only Combine's:
    // it shows for that operation alone.
    sync_second_field(doc);
    let operation = element::<HtmlSelectElement>(doc, "psbt-operation");
    let doc_handle = doc.clone();
    crate::dom::listen(&operation, "change", move |_: web_sys::Event| {
        sync_second_field(&doc_handle);
        // The action-state reset itself is the shared invalidation's:
        // the operation is an input, and changing it resets the page.
    });
    on_submit_and_click(doc, "psbt", move |doc| {
        match state_of(doc, "psbt").as_str() {
            "inspected-incomplete" => {
                let psbt = COMBINED
                    .with(|cell| cell.borrow().as_ref().map(anvil_wasm::psbt::to_base64))
                    .unwrap_or_else(|| text_of(doc, "psbt-artifact"));
                super::carry_typed(doc, "sign", "sign-artifact", &psbt, None);
            }
            "inspected-complete" => finalize(doc),
            "finalized" => extract(doc),
            "extracted" => {
                let tx = text_of(doc, "psbt-result-artifact");
                super::carry_typed(doc, "verify", "verify-data", &tx, Some("Transaction"));
            }
            _ => run_operation(doc),
        }
    });
}

/// The second PSBT's field (label, control, hint) follows the
/// operation (D-2-3). The artifact hint names both accepted text
/// forms under Inspect — the only operation that parses hex — and
/// stays base64-only otherwise (Combine's conflict refusal and the
/// edit/finalize doors are base64 engines).
fn sync_second_field(doc: &Document) {
    let combine = text_of(doc, "psbt-operation") == "Combine";
    crate::dom::set_field_hidden(doc, "psbt-second", !combine);
    if let Some(hint) = doc.get_element_by_id("psbt-artifact-hint") {
        let text = if text_of(doc, "psbt-operation") == "Inspect" {
            "Enter a Base64-encoded PSBT v0 (BIP 174), or its wire encoding in hex."
        } else {
            "Enter a Base64-encoded PSBT v0 (BIP 174)."
        };
        hint.set_text_content(Some(text));
    }
}

fn show_unsupported_version(doc: &Document, field: &str, text: &str) -> bool {
    let Some(report) = anvil_wasm::psbt::unsupported_v2_report(text) else {
        return false;
    };
    let panel = super::result_panel(doc, "psbt");
    panel.set_class_name("result");
    super::render(&panel, &report);
    crate::dom::focus(doc, field);
    true
}

fn run_operation(doc: &Document) {
    let psbt = text_of(doc, "psbt-artifact");
    let second = text_of(doc, "psbt-second");
    let operation = text_of(doc, "psbt-operation");
    let profile_id = chain_profile_id(doc);
    if show_unsupported_version(doc, "psbt-artifact", &psbt) {
        return;
    }
    if operation == "Combine"
        && let Err(error) = anvil_wasm::psbt::psbt_finalizability_typed(&psbt)
    {
        return super::fail(
            doc,
            "psbt",
            "psbt-artifact",
            "Enter the first Base64 PSBT again.",
            &error,
        );
    }
    if operation == "Combine" && show_unsupported_version(doc, "psbt-second", &second) {
        return;
    }
    match operation.as_str() {
        "Combine" => super::run_two(
            doc,
            "psbt",
            "psbt-second",
            "Select matching unsigned transactions, then combine again.",
            move |doc| {
                let combined = anvil_wasm::psbt::psbt_combine_typed(&psbt, &second)?;
                let readiness = anvil_wasm::psbt::psbt_finalizability_typed(
                    &anvil_wasm::psbt::to_base64(&combined),
                )?;
                COMBINED.with(|cell| cell.borrow_mut().replace(combined.clone()));
                route(doc, &anvil_wasm::psbt::readiness(&readiness));
                Ok((
                    anvil_wasm::psbt::psbt_combine_report(&combined)?,
                    anvil_wasm::psbt::psbt_finalizability_report(&readiness),
                ))
            },
        ),
        "Finalize" => finalize(doc),
        "Extract" => extract(doc),
        "Edit" => match anvil_wasm::psbt::psbt_unsigned_tx_typed(&psbt) {
            Ok(tx_hex) => super::create_tx::load_psbt_transaction(doc, &tx_hex),
            Err(error) => super::fail(
                doc,
                "psbt",
                "psbt-artifact",
                "Review the PSBT text, then edit again.",
                &error,
            ),
        },
        _ => run(
            doc,
            "psbt",
            "psbt-artifact",
            "Review the PSBT text (base64 or hex), then inspect again.",
            move |doc| {
                let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
                let (report, view) = anvil_wasm::psbt::psbt_inspect_text_typed(&psbt, profile)?;
                let rendered = anvil_wasm::psbt::psbt_inspect_report(&report, &view);
                route(doc, &view.readiness);
                Ok(rendered)
            },
        ),
    }
}

fn route(doc: &Document, readiness: &anvil_wasm::psbt::Readiness) {
    use anvil_wasm::psbt::Readiness;
    match readiness {
        Readiness::Finalize => next_state(doc, "psbt", "inspected-complete", "Finalize PSBT"),
        Readiness::Sign(_) => next_state(doc, "psbt", "inspected-incomplete", "Sign PSBT"),
        Readiness::Blocked(_) => next_state(doc, "psbt", "blocked", "Recheck requirements"),
    }
}

fn finalize(doc: &Document) {
    // Finalize consumes the actual artifact: the combined PSBT when a
    // combine produced it, the field's PSBT otherwise; never a
    // report's display string.
    let psbt = COMBINED
        .with(|cell| cell.borrow().as_ref().map(anvil_wasm::psbt::to_base64))
        .unwrap_or_else(|| text_of(doc, "psbt-artifact"));
    run(
        doc,
        "psbt",
        "psbt-artifact",
        "Review the conflicts, then finalize again.",
        move |doc| {
            let outcome = anvil_wasm::psbt::psbt_finalize_typed(&psbt)?;
            let report = anvil_wasm::psbt::psbt_finalize_report(&outcome)?;
            FINALIZED.with(|cell| cell.borrow_mut().replace(outcome));
            next_state(doc, "psbt", "finalized", "Extract transaction");
            Ok(report)
        },
    );
}

fn extract(doc: &Document) {
    // Extract uses the finalized output itself: the transaction the
    // finalizer produced, not a re-run of the engine on the field.
    let Some(outcome) = FINALIZED.with(|cell| cell.borrow().clone()) else {
        // The state machine reaches Extract only through Finalize; a
        // lost artifact (an unshipped caller path) re-finalizes first.
        finalize(doc);
        return;
    };
    let hex = anvil_wasm::support::tx_to_hex(&outcome.transaction);
    if let Some(field) = doc.get_element_by_id("psbt-result-artifact") {
        field
            .dyn_ref::<web_sys::HtmlInputElement>()
            .expect("the artifact carry field is an input")
            .set_value(&hex);
    }
    next_state(doc, "psbt", "extracted", "Verify transaction");
    let panel = crate::dom::result_panel(doc, "psbt");
    panel.set_class_name("result");
    crate::report_view::render(&panel, &anvil_wasm::psbt::psbt_extract_report(hex));
}
