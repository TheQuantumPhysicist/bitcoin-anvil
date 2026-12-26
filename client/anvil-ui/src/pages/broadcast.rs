//! Card 7, Broadcast: the page performs the broadcast itself, on the
//! user's explicit presses (the doctrine amendment: the program is
//! used online in the browser, and the page does the network actions).
//! The flow is destination-first:
//!
//! - The destination is the node's RPC URL; "Test connection" (beside
//!   the field) runs one getblockchaininfo request from this page and
//!   renders the node's chain facts against the current profile.
//! - The first press of the primary action renders the armed review:
//!   the destination, the txid, and the cannot-recall warning.
//! - The second press sends sendrawtransaction through the same
//!   credentials and renders the node's answer: the accepted txid, or
//!   the escaped, capped rejection.
//!
//! Nothing leaves the page until the explicit press, and everything
//! that leaves goes to the destination and nowhere else. The
//! credentials are session-only (D-1-6): never persisted, never
//! rendered, dropped when the tab closes.

use super::{chain_profile_id, fail, next_state, on_submit_and_click, run, state_of, text_of};
use crate::dom::{RoundGuard, element, result_panel};
use crate::report_view::{render, render_error};
use anvil_wasm::error::WasmError;
use anvil_wasm::network::NodeDestination;
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Verdict};
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlInputElement};

/// The two controls an in-flight round darkens: the primary action
/// and the connection test (a double press must not interleave two
/// rounds).
const ROUND_BUTTONS: [&str; 2] = ["broadcast-action", "broadcast-test"];

/// The page's revision: every invalidating edit bumps it (the shared
/// invalidation's reset path lands here through the broadcast arm);
/// stale probes are discarded, but sends retain their original outcome.
static REVISION: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The reset-path hook pages::reset_page runs for this page: the
/// revision bumps and the cleartext confirm's surface hides (an edit
/// disarms the page; the next review re-evaluates the destination).
pub fn on_page_reset() {
    REVISION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let doc = crate::dom::document();
    hide_cleartext_confirm(&doc);
}

/// The cleartext confirm's two elements (the warning strip and the
/// checkbox's field) hide, and the box unticks: every disarm path
/// (an edit, the round's end) lands here, so a stale tick can never
/// authorize a later send.
fn hide_cleartext_confirm(doc: &Document) {
    element::<web_sys::HtmlInputElement>(doc, "broadcast-cleartext-box").set_checked(false);
    element::<HtmlElement>(doc, "broadcast-cleartext-warning").set_hidden(true);
    element::<HtmlElement>(doc, "broadcast-cleartext-confirm").set_hidden(true);
}

/// Shows the cleartext confirm's surface for an unencrypted
/// destination, or hides it for an encrypted/loopback one.
fn show_cleartext_confirm(doc: &Document, cleartext: bool) {
    element::<HtmlElement>(doc, "broadcast-cleartext-warning").set_hidden(!cleartext);
    element::<HtmlElement>(doc, "broadcast-cleartext-confirm").set_hidden(!cleartext);
}

fn revision() -> u32 {
    REVISION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Wires the state machine (the form's submit: review, then the
/// armed send) and the connection test's click.
pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "broadcast", move |doc| {
        if state_of(doc, "broadcast") == "armed" {
            let doc = doc.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _round =
                    RoundGuard::start(|disabled| set_round_buttons_disabled(&doc, disabled));
                send_broadcast(&doc).await;
            });
        } else {
            review(doc);
        }
    });
    let test_button = element::<HtmlButtonElement>(doc, "broadcast-test");
    crate::dom::listen(&test_button, "click", move |_: web_sys::Event| {
        let doc = crate::dom::document();
        wasm_bindgen_futures::spawn_local(async move {
            let _round = RoundGuard::start(|disabled| set_round_buttons_disabled(&doc, disabled));
            test_connection(&doc).await;
        });
    });
}

fn set_round_buttons_disabled(doc: &Document, disabled: bool) {
    for id in ROUND_BUTTONS {
        element::<HtmlButtonElement>(doc, id).set_disabled(disabled);
    }
}

/// The destination from the page's three fields, refused with the
/// field focused when the URL cannot name a destination (D-2-6). The
/// shape check is the engine door's own predicate (one rule, one
/// home); the credentials ride only inside the request.
fn read_destination(doc: &Document) -> Result<NodeDestination, WasmError> {
    let url = text_of(doc, "broadcast-node");
    if url.is_empty() {
        return Err(WasmError::msg(
            "No destination is set: the request has nowhere to go.",
        ));
    }
    anvil_wasm::network::parse_destination_url(&url)
        .map_err(|failure| WasmError::msg(failure.line(&url)))?;
    Ok(NodeDestination {
        url,
        username: super::raw_input(doc, "broadcast-user"),
        password: super::raw_input(doc, "broadcast-password"),
    })
}

fn refuse_destination(problem: &WasmError, doc: &Document) {
    fail(
        doc,
        "broadcast",
        "broadcast-node",
        "Enter the node's RPC URL, like http://192.168.1.46:8332.",
        problem,
    );
}

/// The test: one getblockchaininfo POST to the destination. The verdict
/// is the node's chain against the current profile (a mismatch warns)
/// plus the initial-block-download state. Nothing else is sent.
async fn test_connection(doc: &Document) {
    let destination = match read_destination(doc) {
        Ok(destination) => destination,
        Err(problem) => {
            refuse_destination(&problem, doc);
            return;
        }
    };
    // A probe replaces any armed review and consumes its own consent.
    next_state(doc, "broadcast", "empty", "Review broadcast");
    if anvil_wasm::network::destination_is_cleartext_remote(&destination.url)
        && !element::<HtmlInputElement>(doc, "broadcast-cleartext-box").checked()
    {
        show_cleartext_confirm(doc, true);
        render_error(
            &result_panel(doc, "broadcast"),
            "This connection is not encrypted: the probe sends the credentials in the clear.",
            "Tick the unencrypted-connection confirm and test again, or switch the destination to https://.",
            Some("broadcast-cleartext-box"),
        );
        return;
    }
    hide_cleartext_confirm(doc);
    let profile_id = chain_profile_id(doc);
    let before = revision();
    let outcome =
        match anvil_wasm::network::node_connection_probe_typed(&destination, &profile_id).await {
            Ok(outcome) => outcome,
            Err(error) => {
                render_error(
                    &result_panel(doc, "broadcast"),
                    &error.detail,
                    "Select the chain profile the draft is written for, then test again.",
                    Some("broadcast-node"),
                );
                return;
            }
        };
    if before != revision() {
        render_discarded(doc);
        return;
    }
    let report = anvil_wasm::network::probe_report(&destination.url, &profile_id, &outcome);
    render(&result_panel(doc, "broadcast"), &report);
}

/// The first press: the armed review. The report states the
/// destination, the txid, and the cannot-recall warning; the button's
/// next consequence becomes the send itself.
fn review(doc: &Document) {
    let destination = match read_destination(doc) {
        Ok(destination) => destination,
        Err(problem) => {
            refuse_destination(&problem, doc);
            return;
        }
    };
    // The unencrypted destination's confirm gate: the warning strip
    // and the checkbox show beside the armed review (the engine's
    // report names the risk in its verdict too).
    show_cleartext_confirm(
        doc,
        anvil_wasm::network::destination_is_cleartext_remote(&destination.url),
    );
    let tx_hex = text_of(doc, "broadcast-tx");
    let profile_id = chain_profile_id(doc);
    run(
        doc,
        "broadcast",
        "broadcast-tx",
        "Review the transaction hex, the destination and the credentials, then review again.",
        move |doc| {
            let report = anvil_wasm::network::broadcast_review_report(
                &destination.url,
                &tx_hex,
                &profile_id,
            )?;
            next_state(doc, "broadcast", "armed", "Broadcast transaction");
            Ok(report)
        },
    );
}

/// The armed press: one sendrawtransaction POST to the SAME
/// destination through the SAME credentials, then the node's answer
/// as the outcome verdict. An edit between review and send resets the
/// page to the empty state, so this path only ever runs on the
/// reviewed values.
async fn send_broadcast(doc: &Document) {
    let destination = match read_destination(doc) {
        Ok(destination) => destination,
        Err(problem) => {
            // Unreachable while armed (the review validated the same
            // fields, and any edit resets the page): if it ever fires,
            // the armed guarantee is broken, so the page disarms and
            // refuses instead of sending.
            next_state(doc, "broadcast", "empty", "Review broadcast");
            hide_cleartext_confirm(doc);
            refuse_destination(&problem, doc);
            return;
        }
    };
    // The unencrypted destination's confirm: the send refuses while
    // the box is unticked (the review's warning named the risk), and
    // the page STAYS armed - the tick, then the send.
    if anvil_wasm::network::destination_is_cleartext_remote(&destination.url)
        && !element::<HtmlInputElement>(doc, "broadcast-cleartext-box").checked()
    {
        render_error(
            &result_panel(doc, "broadcast"),
            "This connection is not encrypted: the credentials and the transaction travel in the clear.",
            "Tick the unencrypted-connection confirm to allow the send, or switch the destination to https://, then broadcast again.",
            Some("broadcast-cleartext-box"),
        );
        return;
    }
    let tx_hex = text_of(doc, "broadcast-tx");
    let profile_id = chain_profile_id(doc);
    let before = revision();
    let outcome =
        match anvil_wasm::network::node_broadcast_typed(&destination, &tx_hex, &profile_id).await {
            Ok(outcome) => outcome,
            Err(error) => {
                // The send never left: the refusal names the problem and
                // the entered data stays.
                render_error(
                    &result_panel(doc, "broadcast"),
                    &error.detail,
                    "Review the transaction hex, then broadcast again.",
                    Some("broadcast-tx"),
                );
                return;
            }
        };
    let panel = result_panel(doc, "broadcast");
    match anvil_wasm::network::broadcast_outcome_report(
        &destination.url,
        &tx_hex,
        &profile_id,
        &outcome,
    ) {
        Ok(report) => render(
            &panel,
            &anvil_wasm::network::send_report_for_revision(report, before, revision()),
        ),
        Err(error) => render_error(
            &panel,
            &error.detail,
            "Review the transaction hex, then broadcast again.",
            Some("broadcast-tx"),
        ),
    }
    // The round is over: the next press reviews again (a second send
    // needs a fresh armed review), and the cleartext confirm's tick
    // dies with the round.
    hide_cleartext_confirm(doc);
    next_state(doc, "broadcast", "empty", "Review broadcast");
}

/// The discard verdict for a round whose page moved under it: the
/// stale verdict is never rendered, and the discard itself is named
/// (no silent absorption).
fn render_discarded(doc: &Document) {
    let report = InspectionReport {
        heading: "Round discarded".into(),
        badge: Badge::new(BadgeKind::Info, "Discarded"),
        rows: vec![],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The page changed while the request ran; its verdict was discarded.".into(),
            reason: "A verdict naming the old destination or the old draft would mislead: the fields moved under the round.".into(),
            evidence: vec![],
            next_action: "Press the button again to run the round on the current values.".into(),
        },
    };
    render(&result_panel(doc, "broadcast"), &report);
}
