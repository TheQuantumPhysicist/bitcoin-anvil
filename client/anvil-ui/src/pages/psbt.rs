//! Card 10, PSBT Workbench: inspect, combine, sign, finalize, extract.
//! The operation list carries only what the engine's doors earn
//! (D-1-4): there is no Convert, because no CLI command converts PSBT
//! v0 to v2.

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of};
use crate::dom::element;
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlSelectElement};

/// The empty state's button label for one operation: the label names
/// the consequence of the click (D-2-7).
pub fn initial_label(operation: &str) -> &'static str {
    match operation {
        "Combine" => "Combine PSBTs",
        "Sign" => "Sign PSBT",
        "Finalize" => "Finalize PSBT",
        "Extract" => "Extract transaction",
        "Edit" => "Edit transaction",
        _ => "Inspect PSBT",
    }
}

pub fn wire(doc: &Document) {
    // The initial button follows the selected operation: before any
    // result exists, the click's consequence is the operation itself.
    let operation = element::<HtmlSelectElement>(doc, "psbt-operation");
    let doc_handle = doc.clone();
    crate::dom::listen(&operation, "change", move |_: web_sys::Event| {
        let doc = &doc_handle;
        if state_of(doc, "psbt") == "empty" {
            let label = initial_label(&text_of(doc, "psbt-operation"));
            next_state(doc, "psbt", "empty", label);
        }
    });
    on_submit_and_click(doc, "psbt", move |doc| {
        match state_of(doc, "psbt").as_str() {
            "inspected-incomplete" => {
                let psbt = text_of(doc, "psbt-artifact");
                super::carry_to(doc, "sign", "sign-artifact", &psbt);
            }
            "inspected-complete" => finalize(doc),
            "finalized" => extract(doc),
            "extracted" => {
                let tx = text_of(doc, "psbt-result-artifact");
                super::carry_to(doc, "verify", "verify-data", &tx);
            }
            _ => inspect(doc),
        }
    });
}

fn inspect(doc: &Document) {
    let psbt = text_of(doc, "psbt-artifact");
    let second = text_of(doc, "psbt-second");
    let operation = text_of(doc, "psbt-operation");
    let profile_id = chain_profile_id(doc);
    match operation.as_str() {
        "Combine" => run(
            doc,
            "psbt",
            "psbt-second",
            "Select matching unsigned transactions, then combine again.",
            move |doc| {
                let combined = anvil_wasm::psbt::psbt_combine_typed(&psbt, &second)?;
                next_state(doc, "psbt", "inspected-complete", "Finalize PSBT");
                anvil_wasm::psbt::psbt_combine_report(&combined)
            },
        ),
        "Sign" => {
            // Signing hands over to the Sign page with the PSBT in
            // tow (the cross-linked progression).
            super::carry_to(doc, "sign", "sign-artifact", &psbt);
        }
        "Finalize" => finalize(doc),
        "Extract" => extract(doc),
        _ => {
            // Inspect (and Edit's builder hand-off below).
            run(
                doc,
                "psbt",
                "psbt-artifact",
                "Review the PSBT text, then inspect again.",
                move |doc| {
                    let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
                    let (report, view) = anvil_wasm::psbt::psbt_inspect_view_typed(
                        &psbt,
                        anvil_wasm::psbt::PsbtEncoding::Base64,
                        profile,
                    )?;
                    let rendered = anvil_wasm::psbt::psbt_inspect_report(&report, &view);
                    // The readiness verdict decides the button: incomplete
                    // hands to Sign; complete hands to Finalize.
                    if rendered.badge.kind == anvil_wasm::report::BadgeKind::Verified {
                        next_state(doc, "psbt", "inspected-complete", "Finalize PSBT");
                    } else {
                        next_state(doc, "psbt", "inspected-incomplete", "Sign PSBT");
                    }
                    Ok(rendered)
                },
            );
            if operation == "Edit" {
                // Edit's transaction fields live in the transaction
                // builder (Card 4); the workbench hands the unsigned
                // transaction over when finalization produced one.
                let tx = doc
                    .get_element_by_id("psbt-result-artifact")
                    .and_then(|field| field.dyn_into::<web_sys::HtmlInputElement>().ok())
                    .map(|input| input.value())
                    .unwrap_or_default();
                if !tx.is_empty() {
                    super::carry_to(doc, "create-tx", "create-tx-result-hex", &tx);
                }
            }
        }
    }
}

fn finalize(doc: &Document) {
    let psbt = text_of(doc, "psbt-artifact");
    run(
        doc,
        "psbt",
        "psbt-artifact",
        "Review the conflicts, then finalize again.",
        move |doc| {
            let outcome = anvil_wasm::psbt::psbt_finalize_typed(&psbt)?;
            let report = anvil_wasm::psbt::psbt_finalize_report(&outcome)?;
            if let Some(field) = doc.get_element_by_id("psbt-result-artifact") {
                field
                    .dyn_ref::<web_sys::HtmlInputElement>()
                    .expect("the artifact carry field is an input")
                    .set_value(
                        &report
                            .rows
                            .last()
                            .map(|row| row.value.clone())
                            .unwrap_or_default(),
                    );
            }
            next_state(doc, "psbt", "finalized", "Extract transaction");
            Ok(report)
        },
    );
}

fn extract(doc: &Document) {
    let psbt = text_of(doc, "psbt-artifact");
    run(
        doc,
        "psbt",
        "psbt-artifact",
        "Review the PSBT, then extract again.",
        move |doc| {
            let hex = anvil_wasm::psbt::psbt_extract_typed(&psbt)?;
            if let Some(field) = doc.get_element_by_id("psbt-result-artifact") {
                field
                    .dyn_ref::<web_sys::HtmlInputElement>()
                    .expect("the artifact carry field is an input")
                    .set_value(&hex);
            }
            next_state(doc, "psbt", "extracted", "Verify transaction");
            Ok(anvil_wasm::psbt::psbt_extract_report(hex))
        },
    );
}
