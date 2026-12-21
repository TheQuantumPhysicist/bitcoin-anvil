//! Card 4, Create Transaction: build through the SAME pure edit ops
//! the CLI uses, from an empty base transaction. Inputs and outputs
//! are repeatable rows with add/remove controls.

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of, u64_of};
use crate::dom::{el, el_text, element, listen};
use wasm_bindgen::JsCast;
use web_sys::{Document, Element};

pub fn wire(doc: &Document) {
    add_row(doc, "tx-input-rows", true);
    add_row(doc, "tx-output-rows", false);
    listen(
        &element::<web_sys::HtmlButtonElement>(doc, "tx-add-input"),
        "click",
        move |_: web_sys::Event| {
            add_row(&crate::dom::document(), "tx-input-rows", true);
        },
    );
    listen(
        &element::<web_sys::HtmlButtonElement>(doc, "tx-add-output"),
        "click",
        move |_: web_sys::Event| {
            add_row(&crate::dom::document(), "tx-output-rows", false);
        },
    );
    on_submit_and_click(doc, "create-tx", move |doc| {
        if state_of(doc, "create-tx") == "built" {
            let tx_hex = text_of(doc, "create-tx-result-hex");
            super::carry_to(doc, "verify", "verify-data", &tx_hex);
        } else {
            build(doc);
        }
    });
}

fn add_row(doc: &Document, container_id: &str, input_row: bool) {
    let container = element::<Element>(doc, container_id);
    let row = el(doc, "div", "row-grid");
    if input_row {
        row.append_child(&labeled_input(
            doc,
            "Previous transaction ID",
            "Enter the transaction containing the coins.",
        ))
        .ok();
        row.append_child(&labeled_input(
            doc,
            "Output index",
            "Enter its zero-based output number.",
        ))
        .ok();
        row.append_child(&labeled_input(
            doc,
            "Input amount (sats)",
            "Enter the exact previous output value.",
        ))
        .ok();
        row.append_child(&labeled_input(
            doc,
            "Previous output script",
            "Enter its locking script in hex.",
        ))
        .ok();
        row.append_child(&labeled_input(
            doc,
            "Sequence",
            "Set this input's sequence for replacement or relative locks.",
        ))
        .ok();
    } else {
        row.append_child(&labeled_select(
            doc,
            "Output type",
            "Choose Address, Raw script, Multisig or OP_RETURN.",
            &["Address", "Raw script", "Multisig", "OP_RETURN"],
        ))
        .ok();
        row.append_child(&labeled_input(
            doc,
            "Destination",
            "Enter the address, script hex or OP_RETURN data hex; a Multisig destination is the required count then the hex keys, space separated (2 <key1> <key2>).",
        ))
        .ok();
        row.append_child(&labeled_input(
            doc,
            "Output amount (sats)",
            "Enter the exact amount to assign.",
        ))
        .ok();
    }
    let remove = el_text(doc, "button", "chip", "Remove row");
    remove
        .dyn_ref::<web_sys::HtmlElement>()
        .expect("buttons are elements")
        .set_attribute("type", "button")
        .ok();
    {
        let row = row.clone();
        listen(
            remove
                .dyn_ref::<web_sys::HtmlButtonElement>()
                .expect("buttons are buttons"),
            "click",
            move |_: web_sys::Event| {
                row.remove();
            },
        );
    }
    row.append_child(&remove).ok();
    container.append_child(&row).ok();
}

fn labeled_input(doc: &Document, name: &str, hint: &str) -> Element {
    let label = el(doc, "label", "field");
    label
        .append_child(&el_text(doc, "span", "field-name", name))
        .ok();
    let input = doc.create_element("input").expect("input creates");
    input.set_attribute("type", "text").ok();
    input.set_class_name("mono");
    input.set_attribute("spellcheck", "false").ok();
    label.append_child(&input).ok();
    label.append_child(&el_text(doc, "span", "hint", hint)).ok();
    label
}

fn labeled_select(doc: &Document, name: &str, hint: &str, options: &[&str]) -> Element {
    let label = el(doc, "label", "field");
    label
        .append_child(&el_text(doc, "span", "field-name", name))
        .ok();
    let select = doc.create_element("select").expect("select creates");
    for option in options {
        let node = doc.create_element("option").expect("option creates");
        node.set_text_content(Some(option));
        select.append_child(&node).ok();
    }
    label.append_child(&select).ok();
    label.append_child(&el_text(doc, "span", "hint", hint)).ok();
    label
}

/// Reads one row's fields, in the order they were created.
fn row_fields(row: &Element) -> Vec<String> {
    let list = row
        .query_selector_all("input, select")
        .expect("the row's controls query");
    crate::dom::nodes(&list)
        .iter()
        .filter_map(|node| {
            node.dyn_ref::<web_sys::HtmlInputElement>()
                .map(|input| input.value().trim().to_string())
                .or_else(|| {
                    node.dyn_ref::<web_sys::HtmlSelectElement>()
                        .map(|select| select.value().trim().to_string())
                })
        })
        .collect()
}

fn build(doc: &Document) {
    let version = text_of(doc, "tx-version");
    let locktime = u64_of(doc, "tx-locktime", "Lock time");
    let profile_id = chain_profile_id(doc);
    let input_list = element::<Element>(doc, "tx-input-rows")
        .query_selector_all(".row-grid")
        .expect("the input rows query");
    let inputs: Result<Vec<anvil_wasm::build::InputRow>, anvil_wasm::error::WasmError> =
        crate::dom::nodes(&input_list)
            .iter()
            .map(|node| {
                let fields = row_fields(node);
                match fields.as_slice() {
                    [txid, vout, sats, script, sequence] => {
                        let vout = vout.trim().parse::<u32>().map_err(|_| {
                            anvil_wasm::error::WasmError::msg(format!(
                                "Output index must be a whole number, not {vout:?}."
                            ))
                        })?;
                        let sequence = sequence.trim().parse::<u32>().map_err(|_| {
                            anvil_wasm::error::WasmError::msg(format!(
                                "Sequence must be a whole number, not {sequence:?}."
                            ))
                        })?;
                        let sats = sats.trim().parse::<u64>().map_err(|_| {
                            anvil_wasm::error::WasmError::msg(format!(
                                "Input amount must be a whole number of satoshis, not {sats:?}."
                            ))
                        })?;
                        Ok(anvil_wasm::build::InputRow {
                            previous_txid: txid.trim().to_string(),
                            previous_vout: vout,
                            value_sats: sats,
                            script_pubkey_hex: script.trim().to_string(),
                            sequence,
                        })
                    }
                    _ => Err(anvil_wasm::error::WasmError::msg(
                        "every input row needs all five fields filled in.",
                    )),
                }
            })
            .collect();

    let output_list = element::<Element>(doc, "tx-output-rows")
        .query_selector_all(".row-grid")
        .expect("the output rows query");
    let outputs: Result<Vec<anvil_wasm::build::OutputRow>, anvil_wasm::error::WasmError> =
        crate::dom::nodes(&output_list)
            .iter()
            .map(|node| {
                let fields = row_fields(node);
                match fields.as_slice() {
                    [kind, destination, sats] => {
                        let sats = sats.trim().parse::<u64>().map_err(|_| {
                            anvil_wasm::error::WasmError::msg(format!(
                                "Output amount must be a whole number of satoshis, not {sats:?}."
                            ))
                        })?;
                        let destination = match kind.as_str() {
                            "Raw script" => anvil_wasm::build::DestinationSpec::RawScript {
                                script_pubkey_hex: destination.trim().to_string(),
                            },
                            "Multisig" => {
                                let mut parts = destination.split_whitespace();
                                let required = parts.next().unwrap_or("");
                                let keys: Result<Vec<String>, anvil_wasm::error::WasmError> = parts
                                    .map(|key| Ok(key.trim().to_string()))
                                    .collect();
                                anvil_wasm::build::DestinationSpec::Multisig {
                                    required: required.parse().map_err(|_| {
                                        anvil_wasm::error::WasmError::msg(format!(
                                            "the multisig threshold must be a whole number, not {required:?}"
                                        ))
                                    })?,
                                    pubkey_hexes: keys?,
                                }
                            }
                            "OP_RETURN" => anvil_wasm::build::DestinationSpec::OpReturn {
                                data_hex: destination.trim().to_string(),
                            },
                            _ => anvil_wasm::build::DestinationSpec::Address {
                                address: destination.trim().to_string(),
                            },
                        };
                        Ok(anvil_wasm::build::OutputRow {
                            value_sats: sats,
                            destination,
                        })
                    }
                    _ => Err(anvil_wasm::error::WasmError::msg(
                        "every output row needs its type, destination, and amount.",
                    )),
                }
            })
            .collect();

    // The over-spend check runs page-side so the offending output row's
    // amount field gets the focus (D-2-6); the engine's door keeps its
    // own authoritative refusal. A rendered refusal ends the step.
    if let (Ok(inputs), Ok(outputs)) = (&inputs, &outputs)
        && check_over_spend(doc, inputs, outputs)
    {
        return;
    }

    run(
        doc,
        "create-tx",
        "tx-output-rows",
        "Review the amounts: outputs cannot exceed inputs.",
        move |doc| {
            let locktime = locktime?;
            let args = anvil_wasm::build::BuildArgs {
                inputs: inputs?,
                outputs: outputs?,
                version: version.trim().parse().unwrap_or(2),
                locktime: u32::try_from(locktime)
                    .map_err(|_| anvil_wasm::error::WasmError::msg("lock time must fit 32 bits"))?,
                profile_id: profile_id.clone(),
            };
            let view = anvil_wasm::build::build_tx_typed(&args)?;
            // The built hex lands in a hidden field for the Verify carry.
            if let Some(field) = doc.get_element_by_id("create-tx-result-hex") {
                field
                    .dyn_ref::<web_sys::HtmlInputElement>()
                    .expect("the hex carry field is an input")
                    .set_value(&view.unsigned_tx_hex);
            }
            next_state(doc, "create-tx", "built", "Verify transaction");
            Ok(anvil_wasm::build::build_report(&view))
        },
    );
}

/// The over-spend check, page-side: which output row pushed the total
/// past the inputs, focusing ITS amount field (D-2-6: the offender,
/// not the container). The engine's door keeps its own authoritative
/// refusal (tested in the export layer); this exists for the focus.
fn check_over_spend(
    doc: &Document,
    inputs: &[anvil_wasm::build::InputRow],
    outputs: &[anvil_wasm::build::OutputRow],
) -> bool {
    let total_in = inputs
        .iter()
        .fold(0u64, |sum, row| sum.saturating_add(row.value_sats));
    let total_out = outputs
        .iter()
        .fold(0u64, |sum, row| sum.saturating_add(row.value_sats));
    if total_out <= total_in {
        return false;
    }
    // The first row whose running total exceeds the inputs is the one
    // that pushed the spend over; its amount field gets the focus.
    let mut running = 0u64;
    let mut offending = None;
    for (index, row) in outputs.iter().enumerate() {
        running = running.saturating_add(row.value_sats);
        if running > total_in {
            offending = Some(index);
            break;
        }
    }
    let error = anvil_wasm::error::WasmError::msg(format!(
        "Outputs exceed inputs by {} sats. Reduce a payment or add funds.",
        total_out - total_in
    ));
    let panel = crate::dom::result_panel(doc, "create-tx");
    crate::report_view::render_error(
        &panel,
        &error.detail,
        "Reduce a payment or add funds, then create again.",
        None,
    );
    if let Some(index) = offending {
        let rows = element::<Element>(doc, "tx-output-rows")
            .query_selector_all(".row-grid")
            .expect("the output rows query");
        if let Some(row) = crate::dom::nodes(&rows).get(index) {
            let amount = row
                .query_selector_all("input")
                .expect("the row's inputs query");
            if let Some(field) = crate::dom::nodes(&amount).pop()
                && let Some(field) = field.dyn_ref::<web_sys::HtmlElement>()
            {
                field.focus().ok();
            }
        }
    }
    true
}
