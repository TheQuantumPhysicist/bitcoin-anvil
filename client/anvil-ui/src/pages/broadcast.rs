//! Card 7, Broadcast: the page performs the broadcast itself, on the
//! user's explicit presses (the doctrine amendment: the program is
//! used online in the browser, and the page does the network actions).
//! The flow is destination-first:
//!
//! - The destination is a Bitcoin node's RPC URL (the credentials)
//!   or a mempool.space instance's REST URL (no credentials); the
//!   kind select switches the interface. "Test connection" (beside
//!   the field) runs one probe request from this page and renders
//!   the verdict against the current profile (the node's chain
//!   facts; the instance's tip height).
//! - The first press of the primary action renders the armed review:
//!   the destination, the txid, and the cannot-recall warning.
//! - The second press sends (the node's sendrawtransaction with the
//!   credentials, or the instance's POST /api/tx with the raw hex)
//!   and renders the answer: the accepted txid, or the escaped,
//!   capped rejection.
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
    // The kind switch re-shapes the destination surface: the mempool
    // instance takes no credentials (none exist to send), and the
    // labels name the interface the URL must speak.
    let doc_handle = doc.clone();
    crate::dom::listen(
        &element::<web_sys::HtmlSelectElement>(doc, "broadcast-dest-kind"),
        "input",
        move |_: web_sys::Event| sync_destination_kind(&doc_handle),
    );
    sync_destination_kind(doc);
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

/// The destination surface follows the kind: the mempool instance
/// hides the credentials pair (nothing to send), and the labels and
/// hints name the interface.
fn sync_destination_kind(doc: &Document) {
    let kind = text_of(doc, "broadcast-dest-kind");
    let mempool = kind == "mempool";
    element::<HtmlElement>(doc, "broadcast-user-field").set_hidden(mempool);
    element::<HtmlElement>(doc, "broadcast-password-field").set_hidden(mempool);
    element::<HtmlElement>(doc, "broadcast-node-label").set_text_content(Some(if mempool {
        "Destination instance (REST URL)"
    } else {
        "Destination node (RPC URL)"
    }));
    element::<HtmlInputElement>(doc, "broadcast-node").set_placeholder(if mempool {
        "https://mempool.space"
    } else {
        "http://localhost:8332"
    });
    element::<HtmlElement>(doc, "broadcast-node-hint").set_text_content(Some(if mempool {
        "This instance is the destination: the transaction goes there and nowhere else. Enter the instance's base URL, like https://mempool.space (no /api path; Anvil appends it)."
    } else {
        "This node is the destination: the transaction goes there and nowhere else. Enter the node's RPC URL, like http://localhost:8332."
    }));
    element::<HtmlElement>(doc, "broadcast-test-hint").set_text_content(Some(if mempool {
        "The test asks the instance for its tip height (one request, only when you press it). A mempool REST instance reports no chain name, so the chain profile is not verified."
    } else {
        "The test asks the destination for its chain facts from this page (one request, only when you press it) and compares the node's chain with the selected chain profile."
    }));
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
    let kind =
        anvil_wasm::network::DestinationKind::from_kind_value(&text_of(doc, "broadcast-dest-kind"))
            .ok_or_else(|| WasmError::msg("The destination kind is not a known interface."))?;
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
        kind,
    })
}

/// The unencrypted-connection warning for the SEND: the node path
/// sends the credentials (the Basic auth header), the mempool path
/// sends none (none exist), so the warning names only what travels.
/// An exhaustive match: a new kind must decide its sentence.
fn unencrypted_send_warning(kind: anvil_wasm::network::DestinationKind) -> &'static str {
    match kind {
        anvil_wasm::network::DestinationKind::Node => {
            "This connection is not encrypted: the credentials and the transaction travel in the clear."
        }
        anvil_wasm::network::DestinationKind::Mempool => {
            "This connection is not encrypted: the transaction travels in the clear."
        }
    }
}

/// The unencrypted-connection warning for the PROBE: the node probe
/// sends the credentials, the mempool probe (a tip-height GET) sends
/// neither credentials nor transaction.
fn unencrypted_probe_warning(kind: anvil_wasm::network::DestinationKind) -> &'static str {
    match kind {
        anvil_wasm::network::DestinationKind::Node => {
            "This connection is not encrypted: the probe sends the credentials in the clear."
        }
        anvil_wasm::network::DestinationKind::Mempool => {
            "This connection is not encrypted: the probe sends nothing but the request itself."
        }
    }
}

fn refuse_destination(problem: &WasmError, doc: &Document) {
    fail(
        doc,
        "broadcast",
        "broadcast-node",
        if text_of(doc, "broadcast-dest-kind") == "mempool" {
            "Enter the instance's base URL, like https://mempool.space (no /api path)."
        } else {
            "Enter the node's RPC URL, like http://localhost:8332."
        },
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
        // The strip names the probe's own cargo (the kind decides).
        element::<HtmlElement>(doc, "broadcast-cleartext-warning")
            .set_text_content(Some(unencrypted_probe_warning(destination.kind)));
        show_cleartext_confirm(doc, true);
        render_error(
            &result_panel(doc, "broadcast"),
            unencrypted_probe_warning(destination.kind),
            "Tick the unencrypted-connection confirm and test again, or switch the destination to https://.",
            Some("broadcast-cleartext-box"),
        );
        return;
    }
    hide_cleartext_confirm(doc);
    let profile_id = chain_profile_id(doc);
    let before = revision();
    let probe = match destination.kind {
        anvil_wasm::network::DestinationKind::Node => {
            anvil_wasm::network::node_connection_probe_typed(&destination, &profile_id).await
        }
        anvil_wasm::network::DestinationKind::Mempool => {
            anvil_wasm::network::mempool_tip_probe_typed(&destination, &profile_id).await
        }
    };
    let outcome = match probe {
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
    // report names the risk in its verdict too). The strip's sentence
    // names what the SEND will carry (the kind decides).
    let cleartext = anvil_wasm::network::destination_is_cleartext_remote(&destination.url);
    if cleartext {
        element::<HtmlElement>(doc, "broadcast-cleartext-warning")
            .set_text_content(Some(unencrypted_send_warning(destination.kind)));
    }
    show_cleartext_confirm(doc, cleartext);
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
                destination.kind,
            )?;
            next_state(doc, "broadcast", "armed", "Broadcast transaction");
            Ok(report)
        },
    );
}

/// The armed press: one send POST to the SAME destination through
/// the SAME interface (the node's JSON-RPC with the credentials, or
/// the instance's /api/tx with the raw hex), then the answer as the
/// outcome verdict. An edit between review and send resets the page
/// to the empty state, so this path only ever runs on the reviewed
/// values.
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
            unencrypted_send_warning(destination.kind),
            "Tick the unencrypted-connection confirm to allow the send, or switch the destination to https://, then broadcast again.",
            Some("broadcast-cleartext-box"),
        );
        return;
    }
    let tx_hex = text_of(doc, "broadcast-tx");
    let profile_id = chain_profile_id(doc);
    let before = revision();
    let send = match destination.kind {
        anvil_wasm::network::DestinationKind::Node => {
            anvil_wasm::network::node_broadcast_typed(&destination, &tx_hex, &profile_id).await
        }
        anvil_wasm::network::DestinationKind::Mempool => {
            anvil_wasm::network::mempool_broadcast_typed(&destination, &tx_hex, &profile_id).await
        }
    };
    let outcome = match send {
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
        destination.kind,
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
