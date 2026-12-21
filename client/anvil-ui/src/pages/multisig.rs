//! Card 3, MultiSig Address: combine participants' keys at a
//! threshold. The threshold's failures focus the threshold field
//! (D-2-6); the engine's door keeps its own authoritative refusal.

use super::{
    chain_profile_id, fail, next_state, on_submit_and_click, run, state_of, text_of, u64_of,
};
use anvil_wasm::error::WasmError;
use wasm_bindgen::JsCast;
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "multisig", move |doc| {
        if state_of(doc, "multisig") == "generated" {
            // Verify script: carry the script into the Verify page.
            let script_hex = text_of(doc, "multisig-script-result");
            super::carry_to(doc, "verify", "verify-data", &script_hex);
        } else {
            create(doc);
        }
    });
}

fn create(doc: &Document) {
    let keys_text = text_of(doc, "multisig-keys");
    let sort_keys = text_of(doc, "multisig-order") != "Keep entered order";
    let script_kind = match text_of(doc, "multisig-script-type").as_str() {
        "P2WSH" => anvil_wasm::build::MultisigScriptKind::P2wsh,
        _ => anvil_wasm::build::MultisigScriptKind::P2sh,
    };
    let profile_id = chain_profile_id(doc);
    let keys: Vec<String> = keys_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();

    // The threshold's checks run here so their failures focus the
    // threshold field; the engine's door repeats them for its own
    // callers.
    let threshold = match u64_of(doc, "multisig-threshold", "Required signatures") {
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
        return fail(
            doc,
            "multisig",
            "multisig-keys",
            "Enter at least one participant's public key per row, then create again.",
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
        "multisig-keys",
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
