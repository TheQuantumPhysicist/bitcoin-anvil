//! Card 2, New Address: derive the addresses of a supplied public
//! key. No key is generated: the engine has no key-generation seam
//! (documented-defer in the parity matrix: no command creates a key),
//! so this page derives from a SUPPLIED public key and says so. The
//! gap is flagged, not improvised.

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of};
use wasm_bindgen::JsCast;
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "new-address", move |doc| {
        if state_of(doc, "new-address") == "derived" {
            // The derived address travels to the Verify page: the
            // verification references what was derived, not the key.
            let address = text_of(doc, "new-address-derived");
            super::carry_typed(doc, "verify", "verify-data", &address, Some("Address"));
        } else {
            derive(doc);
        }
    });
}

fn derive(doc: &Document) {
    let pubkey_hex = text_of(doc, "new-pubkey");
    let profile_id = chain_profile_id(doc);
    run(
        doc,
        "new-address",
        "new-pubkey",
        "Correct the public key, then derive again.",
        move |doc| {
            let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
            let addresses = anvil_wasm::address::address_from_pubkey_typed(&pubkey_hex, profile)?;
            // The derived address lands in a hidden field so the Verify
            // carry references the derivation's product.
            if let Some(field) = doc.get_element_by_id("new-address-derived") {
                field
                    .dyn_ref::<web_sys::HtmlInputElement>()
                    .expect("the address carry field is an input")
                    .set_value(&addresses.p2pkh);
            }
            next_state(doc, "new-address", "derived", "Verify address");
            Ok(anvil_wasm::address::address_from_pubkey_report(&addresses))
        },
    );
}
