//! Card 3, MultiSig Address: combine participants' keys at a
//! threshold. The threshold's failures focus the threshold field
//! (D-2-6); the engine's door keeps its own authoritative refusal.

use super::{
    chain_profile_id, fail, next_state, on_submit_and_click, run, state_of, text_of, u64_of,
};
use crate::dom::{listen, result_panel};
use crate::report_view::render;
use crate::rows::{CellGate, FieldKind, GroupSpec, RowField};
use anvil_wasm::error::WasmError;
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use wasm_bindgen::JsCast;
use web_sys::{Document, Element};

/// The participant keys' row group (D-2-10's one component; the
/// spec is shared with the persistence table, D-2-9). One column:
/// a participant's hexadecimal public key.
const KEY_FIELDS: &[RowField] = &[RowField {
    name: "Participant public key",
    hint: "Enter the participant's hexadecimal public key.",
    kind: FieldKind::Text,
}];

pub static KEY_GROUP: GroupSpec = GroupSpec {
    page: "multisig",
    rows_id: "multisig-key-rows",
    add_id: "multisig-add-key",
    noun: "key",
    empty_text: "No participant keys yet",
    fields: KEY_FIELDS,
    columns: "",
    hint_follows: None,
    empty_cells_meaningful: false,
    tag_clearing_fields: &[],
    // The participants' cells are PUBLIC-key-shaped (the field's own
    // hint names it), so every cell passes the pubkey parse before it
    // stores: a WIF/xprv/mnemonic paste never persists (D-2-9's
    // row-cell gate, the round-20 fix).
    cell_gate: CellGate::PubkeyHex,
    // The quorum is order-independent: no move arrows.
    reorder: None,
};

pub fn wire(doc: &Document) {
    // Zero key rows at wire time (D-2-8); the group teaches while empty.
    crate::rows::wire_group(doc, &KEY_GROUP);
    on_submit_and_click(doc, "multisig", move |doc| {
        if state_of(doc, "multisig") == "generated" {
            // Verify script: carry the script into the Verify page.
            let script_hex = text_of(doc, "multisig-script-result");
            super::carry_typed(
                doc,
                "verify",
                "verify-data",
                &script_hex,
                Some("Redeem script"),
            );
        } else {
            create(doc);
        }
    });
}

/// The participant cells' live secret refusal (the round-20 fix),
/// wired after the shared invalidation (pages::wire_all's sync-pass
/// slot: the invalidation hides the stale report first, this
/// listener's verdict follows the edit). A cell holding secret-shaped
/// key material (a WIF, an xprv, a mnemonic -- the engine's own
/// parses classify, `anvil_wasm::key::is_secret_shaped_key`) renders
/// the helping refusal naming that cell, the text preserved for
/// correcting (D-2-6). The scan is the GROUP's standing state on
/// every edit: a later valid edit re-names the refusal while the
/// secret still sits in its cell (focus stays with the user), and
/// the correction dies with the last refused cell. Nothing is stored
/// regardless: the persistence gate (KEY_GROUP.cell_gate) refuses
/// the cell at every save. Valid participant keys and ordinary junk
/// stay silent; junk meets the engine's own refusal when Create
/// runs.
pub fn wire_secret_refusal(doc: &Document) {
    // Both edit events, like the shared invalidation: a dispatched
    // change follows every input, a real blur delivers it later, and
    // the verdict must survive the invalidation's hide on each.
    for event in ["input", "change"] {
        let doc_handle = doc.clone();
        let target: web_sys::EventTarget = doc.clone().into();
        listen(&target, event, move |event: web_sys::Event| {
            // The boot-time restore dispatches the same events a
            // user's typing does; it must not render verdicts.
            if crate::persist::restoring() {
                return;
            }
            let Some(node) = event.target() else {
                return;
            };
            let Some(edited) = node.dyn_ref::<Element>() else {
                return;
            };
            // Per-group scope: only this group's cells classify (the
            // one gated group; the other groups' cells are not
            // key-shaped).
            let Some(container) = edited
                .closest(&format!("#{}", KEY_GROUP.rows_id))
                .ok()
                .flatten()
            else {
                return;
            };
            let Some(cell) = first_secret_cell(&container) else {
                return;
            };
            // The edited cell's own paste refuses WITH focus; a later
            // edit re-names the standing refusal without stealing the
            // focus the user is using.
            let edited_is_the_secret =
                wasm_bindgen::JsValue::from(&cell) == wasm_bindgen::JsValue::from(edited);
            refuse_secret_cell(&doc_handle, &cell, edited_is_the_secret);
        });
    }
}

/// The group's first cell holding secret-shaped material. The
/// persistence gate already refused its value at save time; this
/// scan only decides whether the live verdict still has something to
/// name.
fn first_secret_cell(container: &Element) -> Option<Element> {
    let list = container
        .query_selector_all(&format!(".{} input", crate::rows::ROW_CLASS))
        .expect("the group's cells query");
    crate::dom::nodes(&list).into_iter().find(|cell| {
        let value = cell
            .dyn_ref::<web_sys::HtmlInputElement>()
            .map(|input| input.value())
            .unwrap_or_default();
        let value = value.trim().to_string();
        !value.is_empty() && anvil_wasm::key::is_secret_shaped_key(&value)
    })
}

/// Renders the private-key refusal for one participant cell (D-2-6:
/// what failed, the corrective action, the text kept in place, the
/// cell focused) and focuses the cell when `focus` says the refusal
/// IS the edit just made. The mandate's copy, sentence by sentence
/// across the Conclusion, Reason, and Next action layers.
fn refuse_secret_cell(doc: &Document, cell: &Element, focus: bool) {
    let row = cell
        .closest(&format!(".{}", crate::rows::ROW_CLASS))
        .ok()
        .flatten();
    let number = row_number(row.as_ref());
    let panel = result_panel(doc, "multisig");
    panel.set_class_name("result");
    render(
        &panel,
        &InspectionReport {
            heading: "The participant cell was refused".into(),
            badge: Badge::new(BadgeKind::Rejected, "Needs attention"),
            rows: vec![Row::text(
                "Refused field",
                format!("Participant key row {number}"),
            )],
            evidence: vec![],
            verdict: Verdict {
                conclusion:
                    "This looks like a PRIVATE key (WIF/xprv), not a participant public key."
                        .into(),
                reason: "Multisig participants are PUBLIC keys: your private key must never be entered or stored here."
                    .into(),
                evidence: vec![format!(
                    "The pasted text stays in row {number}'s cell so you can replace it; nothing from that cell was stored."
                )],
                next_action: "Get the participant's public key instead, paste it here, and create again."
                    .into(),
            },
        },
    );
    if focus && let Some(input) = cell.dyn_ref::<web_sys::HtmlInputElement>() {
        input.focus().ok();
    }
}

/// The row's zero-based position (the card stamp's number), for the
/// refusal's Refused-field row.
fn row_number(row: Option<&Element>) -> usize {
    let Some(row) = row else {
        return 0;
    };
    let Some(container) = row.parent_element() else {
        return 0;
    };
    let list = container
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the group's rows query");
    let wanted = wasm_bindgen::JsValue::from(row);
    crate::dom::nodes(&list)
        .iter()
        .position(|candidate| wasm_bindgen::JsValue::from(candidate) == wanted)
        .unwrap_or(0)
}

fn create(doc: &Document) {
    // The keys come from the shared row group's rows: the first (and
    // only) column of each row, in entered order.
    let keys: Vec<String> = crate::rows::values(doc, "multisig-key-rows")
        .iter()
        .filter_map(|row| row.first())
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect();
    let sort_keys = text_of(doc, "multisig-order") != "Keep entered order";
    let script_kind = match text_of(doc, "multisig-script-type").as_str() {
        "P2WSH" => anvil_wasm::build::MultisigScriptKind::P2wsh,
        _ => anvil_wasm::build::MultisigScriptKind::P2sh,
    };
    let profile_id = chain_profile_id(doc);

    // The threshold's checks run through the engine's pure refusal
    // (the typed verdict over the participant count); the page maps
    // each refusal to the control it corrects (D-2-6). The engine's
    // door repeats the checks for its own callers.
    let threshold = match u64_of(doc, "multisig-threshold", "Required signatures", 1..=16) {
        Ok(value) => value,
        Err(error) => {
            return fail(
                doc,
                "multisig",
                "multisig-threshold",
                "Enter how many participants must authorize a spend, then create again.",
                &error,
            );
        }
    };
    if let Some(refusal) = anvil_wasm::build::threshold_refusal_typed(threshold, keys.len()) {
        // The focus map: each refusal's control and corrective
        // sentence; the sentence itself is the refusal's own detail.
        let (offending_field, corrective) = match &refusal {
            anvil_wasm::build::ThresholdRefusal::NoKeys => (
                "multisig-add-key",
                "Add one key row per participant and enter each hexadecimal public key, then create again.",
            ),
            anvil_wasm::build::ThresholdRefusal::Impossible {
                required: _,
                key_count: _,
            } => (
                "multisig-threshold",
                "Lower the threshold or add a key, then create again.",
            ),
        };
        return fail(
            doc,
            "multisig",
            offending_field,
            corrective,
            &WasmError::msg(refusal.detail()),
        );
    }

    run(
        doc,
        "multisig",
        "multisig-key-rows",
        "Correct the participants' keys, then create again.",
        move |doc| {
            let args = anvil_wasm::build::MultisigArgs {
                required: threshold,
                pubkey_hexes: keys,
                sort_keys,
                script_kind,
                profile_id: profile_id.clone(),
            };
            let view = anvil_wasm::build::multisig_address_typed(&args)?;
            // The script hex lands in a hidden field so the Verify carry
            // reads it back without re-parsing the report.
            if let Some(field) = doc.get_element_by_id("multisig-script-result") {
                field
                    .dyn_into::<web_sys::HtmlInputElement>()
                    .expect("the script carry field is an input")
                    .set_value(&view.script_hex);
            }
            next_state(doc, "multisig", "generated", "Verify script");
            Ok(anvil_wasm::build::multisig_report(&view))
        },
    );
}
