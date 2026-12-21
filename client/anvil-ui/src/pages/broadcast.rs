//! Card 7, Broadcast: the page PREPARES the broadcast request and
//! nothing else. Nothing is submitted, and the node's acceptance is
//! not known until the request is run against a node -- the send
//! itself is the engine's explicit `anvil rpc broadcast --yes` path,
//! which the browser sandbox has no socket or credential for. The
//! report says exactly that.

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of};
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "broadcast", move |doc| {
        match state_of(doc, "broadcast").as_str() {
            "prepared" => {
                // The request is prepared; its only next action is
                // running it against a node elsewhere. Here the
                // transaction can be inspected on the Verify page.
                let tx = text_of(doc, "broadcast-tx");
                super::carry_typed(doc, "verify", "verify-data", &tx, Some("Transaction"));
            }
            _ => prepare(doc),
        }
    });
}

fn prepare(doc: &Document) {
    let tx = text_of(doc, "broadcast-tx");
    let node = text_of(doc, "broadcast-node");
    let profile_id = chain_profile_id(doc);
    run(
        doc,
        "broadcast",
        "broadcast-tx",
        "Review the transaction hex and node, then prepare again.",
        move |doc| {
            let request =
                anvil_wasm::network::rpc_broadcast_request_typed(&node, &tx, &profile_id)?;
            // Prepared: the button's consequence is the inspect flow.
            // No acceptance was checked, because nothing was sent.
            next_state(doc, "broadcast", "prepared", "Inspect transaction");
            anvil_wasm::network::rpc_broadcast_report(&request)
        },
    );
}
