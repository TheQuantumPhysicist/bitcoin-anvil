//! Card 3, MultiSig Address: combine participants' keys at a
//! threshold. The threshold's failures focus the threshold field
//! (D-2-6); the engine's door keeps its own authoritative refusal.

use super::{
    chain_profile_id, fail, next_state, on_submit_and_click, run, state_of, text_of, u64_of,
};
use crate::rows::{FieldKind, GroupSpec, RowField};
use anvil_wasm::error::WasmError;
use wasm_bindgen::JsCast;
use web_sys::Document;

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

    // The threshold's checks run here so their failures focus the
    // threshold field; the engine's door repeats them for its own
    // callers.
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
    let over = match usize::try_from(threshold) {
        Ok(count) => count > keys.len(),
        Err(_) => true,
    };
    if keys.is_empty() {
        // The add control IS the corrective action: it gets the focus
        // (D-2-6; a focusable control where the rows would be).
        return fail(
            doc,
            "multisig",
            "multisig-add-key",
            "Add one key row per participant and enter each hexadecimal public key, then create again.",
            &WasmError::msg("a multisig needs at least one participant key"),
        );
    }
    if threshold == 0 || over {
        let error = WasmError::msg(format!(
            "{threshold} signatures cannot be required from {} keys. Lower the threshold or add a key.",
            keys.len()
        ));
        return fail(
            doc,
            "multisig",
            "multisig-threshold",
            "Lower the threshold or add a key, then create again.",
            &error,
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
