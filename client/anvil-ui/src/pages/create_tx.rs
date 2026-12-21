//! Card 4, Create/Edit Transaction: build through the SAME pure edit
//! ops the CLI uses, from an empty base transaction -- from scratch,
//! or from a serialized transaction loaded into the rows. Inputs and
//! outputs use the ONE shared row-group component (D-2-10); the rows
//! start at zero (D-2-8); the non-secret form state persists across
//! reloads (D-2-9).

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of, u64_of};
use crate::dom::{element, focus};
use crate::rows::{FieldKind, GroupSpec, HintFollow, RowField};
use wasm_bindgen::JsCast;
use web_sys::{Document, Element, HtmlInputElement, HtmlSelectElement};

/// The input row's five columns (the card's field copy, D-2-3).
const INPUT_FIELDS: &[RowField] = &[
    RowField {
        name: "Previous transaction ID",
        hint: "Enter the transaction containing the coins.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Output index",
        hint: "Enter its zero-based output number.",
        kind: FieldKind::Number,
    },
    RowField {
        name: "Input amount (sats)",
        hint: "Enter the exact previous output value.",
        kind: FieldKind::Number,
    },
    RowField {
        name: "Previous output script",
        hint: "Enter its locking script in hex.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Sequence",
        hint: "Set this input's sequence for replacement or relative locks.",
        kind: FieldKind::Number,
    },
];

/// The Destination field's type-specific instructions: the row's
/// Output type selects which one shows (the followed-hint table,
/// rows.rs HintFollow; D-2-3: the omnibus sentence asked for four
/// things at once, the selection asks for one).
const DESTINATION_HINTS: &[(&str, &str)] = &[
    ("Address", "Enter the paying address."),
    ("Raw script", "Enter the raw scriptPubKey in hex."),
    (
        "Multisig",
        "Enter the required count then the hex keys, space separated (2 <key1> <key2>).",
    ),
    ("OP_RETURN", "Enter the OP_RETURN payload in hex."),
];

/// The output row's three columns. The Destination hint is the
/// default selection's (the type-specific table overrides it).
const OUTPUT_FIELDS: &[RowField] = &[
    RowField {
        name: "Output type",
        hint: "Choose Address, Raw script, Multisig or OP_RETURN.",
        kind: FieldKind::Choice(&["Address", "Raw script", "Multisig", "OP_RETURN"]),
    },
    RowField {
        name: "Destination",
        hint: "Enter the paying address.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Output amount (sats)",
        hint: "Enter the exact amount to assign.",
        kind: FieldKind::Number,
    },
];

/// The two groups' specs, shared with the persistence table (D-2-9):
/// the same const wires the group and names its rows' storage key.
pub static INPUT_GROUP: GroupSpec = GroupSpec {
    page: "create-tx",
    rows_id: "tx-input-rows",
    add_id: "tx-add-input",
    noun: "input",
    empty_text: "No inputs yet: add one row per previous output you spend.",
    fields: INPUT_FIELDS,
    columns: "",
    hint_follows: None,
};

pub static OUTPUT_GROUP: GroupSpec = GroupSpec {
    page: "create-tx",
    rows_id: "tx-output-rows",
    add_id: "tx-add-output",
    noun: "output",
    empty_text: "No outputs yet: add one row per payment or change destination.",
    fields: OUTPUT_FIELDS,
    // The Destination column is the wide one: addresses and raw
    // scripts live there; the type and amount columns stay compact.
    columns: "minmax(0, 10rem) minmax(0, 1fr) minmax(0, 12rem)",
    hint_follows: Some(HintFollow {
        source: 0,
        target: 1,
        hints: DESTINATION_HINTS,
    }),
};

pub fn wire(doc: &Document) {
    // Zero rows at wire time (D-2-8): the groups show their teaching
    // empty states until the user adds rows.
    crate::rows::wire_group(doc, &INPUT_GROUP);
    crate::rows::wire_group(doc, &OUTPUT_GROUP);
    let note = element::<web_sys::HtmlElement>(doc, "tx-load-note");
    crate::dom::listen(
        &element::<web_sys::HtmlTextAreaElement>(doc, "tx-load-hex"),
        "input",
        move |_: web_sys::Event| note.set_hidden(true),
    );
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, "tx-load-button"),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            let hex = text_of(&doc, "tx-load-hex");
            load_into_builder(&doc, &hex);
        },
    );
    on_submit_and_click(doc, "create-tx", move |doc| {
        if state_of(doc, "create-tx") == "built" {
            let tx_hex = text_of(doc, "create-tx-result-hex");
            super::carry_typed(doc, "verify", "verify-data", &tx_hex, Some("Transaction"));
        } else {
            build(doc);
        }
    });
}

/// "Load from transaction": a serialized transaction's structure
/// becomes the builder's fields and rows, through the SAME decode
/// door the Verify page drives (D-1-4). From load on, the fields are
/// the source of truth: editable, rebuildable.
///
/// A serialized transaction carries neither its inputs' amounts and
/// previous-output scripts nor any witness data: those fields are
/// left empty with their hints intact, the load note says so, and
/// the fee math names what is missing (D-2-5). Signatures are not
/// carried either: the builder assembles unsigned transactions.
///
/// Shared by the page's own load control and the cross-page Edit
/// hand-offs (Analysis's "Edit transaction", the workbench's Edit):
/// their artifacts load into EDITABLE rows, not hidden result fields.
pub fn load_into_builder(doc: &Document, hex: &str) {
    load(doc, hex, "");
}

pub fn load_psbt_transaction(doc: &Document, hex: &str) {
    load(
        doc,
        hex,
        "Imported only the unsigned transaction from the PSBT. Embedded UTXOs, signatures and derivations stay in the PSBT. ",
    );
}

fn load(doc: &Document, hex: &str, origin: &str) {
    crate::nav::show_page(doc, "create-tx");
    element::<web_sys::HtmlTextAreaElement>(doc, "tx-load-hex").set_value(hex);
    let note = element::<web_sys::HtmlElement>(doc, "tx-load-note");
    let refuse = || {
        note.set_hidden(false);
        element::<web_sys::HtmlElement>(doc, "tx-load-box")
            .set_attribute("open", "")
            .ok();
        focus(doc, "tx-load-hex");
    };
    let view = match anvil_wasm::build::tx_load_view_typed(hex) {
        Ok(view) => view,
        Err(error) => {
            note.set_class_name("load-note bad");
            note.set_text_content(Some(&format!(
                "{} Paste the transaction's complete hexadecimal encoding, then load again.",
                error.detail
            )));
            refuse();
            return;
        }
    };
    // The version must survive the round trip exactly: the builder's
    // select carries only versions 1-3, and a loaded version outside
    // them refuses the load rather than silently rebuilding as
    // another version.
    let version = view.version.to_string();
    if !select_has_option(doc, "tx-version", &version) {
        note.set_class_name("load-note bad");
        note.set_text_content(Some(&format!(
            "This transaction's version ({version}) is outside the builder's versions (1, 2, 3): the builder cannot edit it faithfully."
        )));
        refuse();
        return;
    }
    element::<HtmlSelectElement>(doc, "tx-version").set_value(&version);
    element::<HtmlInputElement>(doc, "tx-locktime").set_value(&view.locktime.to_string());
    // The loaded structure lands in the same rows the build path
    // reads (D-2-10's one component; the inputs' amount and prevout
    // script columns stay empty, as the serialization holds neither).
    let input_values: Vec<Vec<String>> = view
        .inputs
        .iter()
        .map(|input| {
            vec![
                input.previous_txid.clone(),
                input.previous_vout.to_string(),
                String::new(),
                String::new(),
                input.sequence.to_string(),
            ]
        })
        .collect();
    let output_values: Vec<Vec<String>> = view
        .outputs
        .iter()
        .map(|output| {
            vec![
                output.kind.to_string(),
                output.destination.clone(),
                output.value_sats.to_string(),
            ]
        })
        .collect();
    crate::rows::restore(doc, &INPUT_GROUP, &input_values);
    crate::rows::restore(doc, &OUTPUT_GROUP, &output_values);
    // A new draft invalidates the previous result (the shared
    // contract: source data changes invalidate dependent results).
    super::reset_page(doc, "create-tx");
    note.set_class_name("load-note");
    note.set_text_content(Some(&format!(
        "{origin}Loaded {} input(s) and {} output(s) from txid {}. A serialized transaction does not carry its inputs' amounts or their locking scripts, and signatures and witness data are not carried: supply each previous output's value and script in its row before building.",
        view.inputs.len(),
        view.outputs.len(),
        view.txid
    )));
    note.set_hidden(false);
    crate::persist::save_all(doc);
}

/// Whether the select carries an option with this value (the loaded
/// version's check; the value attributes are the options' ids).
fn select_has_option(doc: &Document, id: &str, value: &str) -> bool {
    let select = element::<HtmlSelectElement>(doc, id);
    let mut child = select.first_element_child();
    while let Some(option) = child {
        if option.get_attribute("value").as_deref() == Some(value) {
            return true;
        }
        child = option.next_element_sibling();
    }
    false
}

fn build(doc: &Document) {
    let version = text_of(doc, "tx-version");
    let locktime = match u64_of(
        doc,
        "tx-locktime",
        "Lock time (height or timestamp)",
        0..=u64::from(u32::MAX),
    ) {
        Ok(value) => value,
        Err(error) => {
            return super::fail(
                doc,
                "create-tx",
                "tx-locktime",
                "Enter a block height, timestamp or zero.",
                &error,
            );
        }
    };
    let profile_id = chain_profile_id(doc);
    let input_rows = crate::rows::values(doc, "tx-input-rows");
    let inputs: Result<Vec<anvil_wasm::build::InputRow>, anvil_wasm::error::WasmError> = input_rows
        .iter()
        .map(|fields| match fields.as_slice() {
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
        })
        .collect();

    let output_rows = crate::rows::values(doc, "tx-output-rows");
    let outputs: Result<Vec<anvil_wasm::build::OutputRow>, anvil_wasm::error::WasmError> =
        output_rows
            .iter()
            .map(|fields| {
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
                    .dyn_ref::<HtmlInputElement>()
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
            .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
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
