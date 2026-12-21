//! Card 1, Open Wallet: inspect a WIF's addresses locally. The WIF's
//! refusals classify themselves (D-2-5): a malformed encoding, a key
//! for another chain, and impossible key bytes get their own
//! corrective sentence.

use super::{
    ClassifiedRefusal, chain_profile_id, next_state, on_submit_and_click, run_classified, state_of,
    text_of, wif_refusal,
};
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "open-wallet", move |doc| {
        if state_of(doc, "open-wallet") == "opened" {
            // The opened state's consequence: continue into the
            // transaction builder with the opened addresses.
            crate::nav::show_page(doc, "create-tx");
        } else {
            let wif = text_of(doc, "open-wif");
            let profile_id = chain_profile_id(doc);
            run_classified(doc, "open-wallet", move |doc| {
                let profile = anvil_wasm::profile::parse_profile(&profile_id).map_err(|error| {
                    ClassifiedRefusal {
                        error,
                        field: "open-wif",
                        corrective: "Check the chain profile, then open the key again.",
                    }
                })?;
                let view = anvil_wasm::key::key_wif_inspect_typed(&wif, profile)
                    .map_err(|refusal| wif_refusal(refusal, "open-wif"))?;
                // Opened: the next click carries the user into the
                // builder; the report keeps the addresses on screen.
                next_state(doc, "open-wallet", "opened", "Create transaction");
                Ok(anvil_wasm::key::key_wif_report(&view))
            });
        }
    });
}
