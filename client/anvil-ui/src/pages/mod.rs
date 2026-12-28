//! The twelve pages' DOM wiring (DESIGN.md cards 1-12). Each page is a
//! state machine whose state lives in the DOM itself: the primary
//! button's `data-state` attribute names the state, and its label is
//! the consequence the next click produces (D-2-7). Clicking a state's
//! button runs that state's action; errors focus the offending field
//! and preserve the entered data (D-2-6).

mod analysis;
mod broadcast;
mod create_tx;
mod multisig;
mod new_address;
mod open_wallet;
mod psbt;
mod saved_data;
mod seed_gen;
mod sign;
mod trace;
mod verify;

use crate::dom::{element, result_panel};
use crate::report_view::{render, render_append, render_error};
use anvil_wasm::error::WasmError;
use anvil_wasm::key::WifRefusal;
use anvil_wasm::report::InspectionReport;
use wasm_bindgen::JsCast;
use web_sys::{
    Document, HtmlButtonElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement,
};
// The row groups' specs, shared with the persistence table (the same
// const wires the group and names its storage surface, D-2-9).
pub use create_tx::reset_rate_selection as rewind_rate_draft_pref;
pub use create_tx::{INPUT_GROUP, OUTPUT_GROUP};
pub use multisig::KEY_GROUP;
pub use psbt::initial_label;
pub use saved_data::{disarm_saved_clear, refresh_status};
pub use seed_gen::re_mask_secrets as seed_gen_re_mask_secrets;
pub use seed_gen::reset_all as seed_gen_reset_all;
pub use sign::carry_derived_key;
pub use sign::clear_session_carry as sign_clear_session_carry;
pub use trace::STACK_GROUP;

/// Wires all twelve pages, then the shared form-level invalidation (so
/// every page's edits land on it), then the seed workbench's sync pass,
/// which must observe each event AFTER the invalidation has hidden the
/// stale results: the sync re-derives the stage visibilities and the
/// primary button from the DOM facts the edit left behind.
pub fn wire_all(doc: &Document) {
    wire_secret_reveals(doc);
    open_wallet::wire(doc);
    seed_gen::wire(doc);
    new_address::wire(doc);
    multisig::wire(doc);
    create_tx::wire(doc);
    verify::wire(doc);
    sign::wire(doc);
    broadcast::wire(doc);
    analysis::wire(doc);
    trace::wire(doc);
    psbt::wire(doc);
    saved_data::wire(doc);
    wire_invalidation(doc);
    seed_gen::wire_sync(doc);
    // The multisig participant cells' live secret refusal observes
    // each event after the invalidation has hidden the stale results
    // (the same ordering the sync passes above follow): the refusal's
    // verdict lands on the edit that caused it, never hidden behind
    // it.
    multisig::wire_secret_refusal(doc);
    // The Verify page's kind-swap refusal (the round-21 fix): the
    // same ordering -- the verdict must survive the invalidation's
    // hide on the kind change that caused it.
    verify::wire_kind_refusal(doc);
    // The Create/Edit Transaction loader's live secret refusal (the
    // round-23 fix): the same ordering -- the refusal lands on the
    // paste that caused it, after the invalidation's hide.
    create_tx::wire_loader_secret_refusal(doc);
    // The New Address page's own sync pass (the seed workbench's
    // pattern): the entry mode's block swap, the live parse's derive
    // stage, and the primary button's state follow the DOM facts once
    // the invalidation has done its hiding.
    new_address::wire_sync(doc);
}

/// The per-page hook `nav::show_page` runs after the section's
/// hidden/active bookkeeping: a page whose rendered content depends
/// on facts that can change while it is hidden re-reads them on every
/// show. Pages without such content ignore the hook; the hook itself
/// stays generic, so the next page that needs it adds an arm here.
pub fn on_page_shown(doc: &Document, page: &str) {
    if page == "saved-data" {
        saved_data::refresh_status(doc);
    } else {
        // Showing any OTHER page outdates the Saved Data clear's
        // armed claim (the round-11 finding: the arm survived a
        // navigation, and one click then erased a draft typed in
        // between): leaving the page disarms it.
        saved_data::disarm_saved_clear(doc);
    }
    // Leaving the seed page re-masks its revealed secrets (the
    // round-17 finding): a reveal never survives the navigation.
    // Returning re-masks too, since the away-show already dropped it;
    // the working session (words, stages, derived results) survives.
    if page != "seed-gen" {
        seed_gen_re_mask_secrets(doc);
    }
    // The New Address page runs the same rule for its derived child
    // xprv (round-18): a revealed secret never survives a navigation.
    if page != "new-address" {
        new_address::re_mask_secrets(doc);
    }
    // The global sweep: every data-reveal-for field re-masks on any
    // navigation (the entry fields' reveals are not session state).
    re_mask_all_reveals(doc);
    if page == "create-tx" {
        // The boot-time restore lays the rows down while the page is
        // hidden and the shared invalidation is held off, so the
        // fill availability + method visibility re-read on show.
        create_tx::on_page_shown(doc);
    }
}

/// The shared form-level invalidation (D-2-2, D-2-7): editing ANY
/// input of a page (its fields, its choices, its row groups, whose
/// add, remove, and programmatic replacement signal the same way)
/// resets that page before anything else can act on it: the derived
/// artifacts clear, the obsolete report hides, and the primary button
/// returns to the page's initial action. No stale result is ever
/// actionable; signing or broadcasting changed data requires a fresh
/// review. The chain profile lives outside every page section; its
/// own listener invalidates all pages at once (D-2-2).
pub fn wire_invalidation(doc: &Document) {
    let target: web_sys::EventTarget = doc.clone().into();
    for event in ["input", "change"] {
        let doc_handle = doc.clone();
        crate::dom::listen(&target, event, move |raw: web_sys::Event| {
            invalidated(&doc_handle, &raw);
        });
    }
}

/// The invalidation for one edit event: the edited node's page, by
/// structure (the nearest page section), resets itself. The boot-time
/// restore dispatches the same events a user's typing would; a fresh
/// page has nothing to invalidate.
fn invalidated(doc: &Document, event: &web_sys::Event) {
    if crate::persist::restoring() {
        return;
    }
    let Some(target) = event.target() else {
        return;
    };
    let Some(node) = target.dyn_ref::<web_sys::Element>() else {
        return;
    };
    // An authorization control's tick is not a draft edit: it
    // changes no data the review described, so it does not stale the
    // armed verdict and does not reset the page (the send's confirm
    // gate reads it at the press). The marker names the exemption;
    // ordinary inputs never carry it.
    if node.get_attribute("data-authorization").as_deref() == Some("true") {
        return;
    }
    let Some(section) = node.closest("section.page").ok().flatten() else {
        return;
    };
    let Some(page) = section
        .get_attribute("id")
        .as_deref()
        .and_then(|id| id.strip_prefix("page-"))
        .map(str::to_string)
    else {
        return;
    };
    reset_page(doc, &page);
    // A tagged row's identifying field edited: the tag dies with the
    // edit, on this same event path (the round-14 finding).
    crate::rows::clear_edited_row_tag(node);
    // The edit's storage write (the save rides the same event)
    // outdates the Saved Data clear's armed claim about the
    // inventory: any page's edit disarms it.
    disarm_saved_clear(doc);
}

/// The selected chain profile id (the header selector's value).
pub fn chain_profile_id(doc: &Document) -> String {
    element::<HtmlSelectElement>(doc, "chain-profile").value()
}

/// Whitespace is part of a credential, including an all-space passphrase.
fn raw_input(doc: &Document, id: &str) -> String {
    element::<HtmlInputElement>(doc, id).value()
}

/// A trimmed text value of an input or textarea.
pub fn text_of(doc: &Document, id: &str) -> String {
    let node = element::<web_sys::Element>(doc, id);
    if let Some(area) = node.dyn_ref::<HtmlTextAreaElement>() {
        return area.value().trim().to_string();
    }
    if let Some(input) = node.dyn_ref::<HtmlInputElement>() {
        return input.value().trim().to_string();
    }
    node.dyn_ref::<HtmlSelectElement>()
        .map(|select| select.value())
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Parses a whole-number field; a failure names the field in a
/// sentence (the error path focuses it, D-2-6).
pub fn u64_of(
    doc: &Document,
    id: &str,
    field_name: &str,
    bounds: std::ops::RangeInclusive<u64>,
) -> Result<u64, WasmError> {
    text_of(doc, id)
        .parse::<u64>()
        .ok()
        .filter(|n| bounds.contains(n))
        .ok_or_else(|| {
            WasmError::msg(format!(
                "{field_name} must be a whole number from {} to {}.",
                bounds.start(),
                bounds.end()
            ))
        })
}

/// Every password field's reveal, ONE wiring: each
/// `button[data-reveal-for]` toggles its field's mask and its own
/// label (the button sits attached on the field's right, the
/// field-with-button layout). The re-mask sweep below is the other
/// half: a revealed secret never survives a navigation, a tab
/// switch, or a visibility loss (the round-17/18 rule, extended
/// app-wide; the seed and New Address pages' own labeled lists keep
/// running beside it).
pub fn wire_secret_reveals(doc: &Document) {
    let buttons = doc
        .query_selector_all("button[data-reveal-for]")
        .expect("the reveal buttons query");
    for node in crate::dom::nodes(&buttons) {
        let Some(button) = node.dyn_ref::<HtmlButtonElement>() else {
            continue;
        };
        let Some(field_id) = button.get_attribute("data-reveal-for") else {
            continue;
        };
        let doc_handle = doc.clone();
        crate::dom::listen(button, "click", move |_: web_sys::Event| {
            toggle_secret_reveal(&doc_handle, &field_id);
        });
    }
}

/// One field's mask toggle: the type flips, the button's label
/// follows, and the revealed state is marked for the re-mask sweep.
fn toggle_secret_reveal(doc: &Document, field_id: &str) {
    let field = element::<HtmlInputElement>(doc, field_id);
    let reveal = field.type_() == "password";
    field.set_type(if reveal { "text" } else { "password" });
    if let Some(button) = doc
        .query_selector(&format!("button[data-reveal-for=\"{field_id}\"]"))
        .ok()
        .flatten()
        .and_then(|node| node.dyn_into::<HtmlButtonElement>().ok())
    {
        button.set_text_content(Some(if reveal { "Hide" } else { "Reveal" }));
    }
}

/// The GLOBAL re-mask: every revealed secret behind a
/// `data-reveal-for` button re-masks (the label back to Reveal). One
/// sweep covers every page's fields; the seed and New Address
/// pages' own lists keep running beside it (their labels differ).
pub fn re_mask_all_reveals(doc: &Document) {
    let buttons = doc
        .query_selector_all("button[data-reveal-for]")
        .expect("the reveal buttons query");
    for node in crate::dom::nodes(&buttons) {
        let Some(button) = node.dyn_ref::<HtmlButtonElement>() else {
            continue;
        };
        let Some(field_id) = button.get_attribute("data-reveal-for") else {
            continue;
        };
        let field = element::<HtmlInputElement>(doc, &field_id);
        field.set_type("password");
        button.set_text_content(Some("Reveal"));
    }
}

/// Parses a `TXID:VOUT:SATS` spec line for the analysis page.
pub fn prevout_line(line: &str) -> Result<u64, WasmError> {
    let parts: Vec<&str> = line.split(':').collect();
    let sats = match parts.as_slice() {
        [sats] => *sats,
        [_txid, _vout, sats] => *sats,
        _ => {
            return Err(WasmError::msg(format!(
                "each previous output value line must be the sats (optionally TXID:VOUT:SATS), not {line:?}"
            )));
        }
    };
    sats.trim()
        .parse::<u64>()
        .map_err(|_| WasmError::msg(format!("{sats:?} is not a whole number of satoshis.")))
}

/// Runs one capability call and renders its report or its error into
/// the page's result panel.
pub fn run(
    doc: &Document,
    page: &str,
    offending_field: &str,
    corrective: &str,
    action: impl FnOnce(&Document) -> Result<InspectionReport, WasmError>,
) {
    let panel = result_panel(doc, page);
    match action(doc) {
        Ok(report) => {
            panel.set_class_name("result");
            render(&panel, &report);
            // A fresh result on the current profile satisfies the
            // cleared-results notice's demand (the round-15 finding).
            crate::nav::dismiss_profile_notice(doc);
        }
        Err(error) => {
            render_error(&panel, &error.detail, corrective, Some(offending_field));
        }
    }
}

/// A two-report render for capabilities that compose two engine
/// reports (decode + validity on the Verify page).
pub fn run_two(
    doc: &Document,
    page: &str,
    offending_field: &str,
    corrective: &str,
    action: impl FnOnce(&Document) -> Result<(InspectionReport, InspectionReport), WasmError>,
) {
    let panel = result_panel(doc, page);
    match action(doc) {
        Ok((first, second)) => {
            panel.set_class_name("result");
            render(&panel, &first);
            render_append(&panel, &second);
            // A fresh result on the current profile satisfies the
            // cleared-results notice's demand (the round-15 finding).
            crate::nav::dismiss_profile_notice(doc);
        }
        Err(error) => {
            render_error(&panel, &error.detail, corrective, Some(offending_field));
        }
    }
}

/// Renders an already-formed refusal, focusing the field the page
/// named (D-2-6). For the page-side checks that pre-empt the engine
/// call to focus the exact offender; the engine's own refusal stays
/// authoritative for its typed doors.
pub fn fail(
    doc: &Document,
    page: &str,
    offending_field: &str,
    corrective: &str,
    error: &WasmError,
) {
    let panel = result_panel(doc, page);
    render_error(&panel, &error.detail, corrective, Some(offending_field));
}

/// A refusal the page has already classified: the error plus the
/// field and corrective sentence its cause names (D-2-6). For the
/// calls whose corrective differs by failure class, like a WIF that
/// is malformed versus one for another chain.
pub struct ClassifiedRefusal {
    pub error: WasmError,
    pub field: &'static str,
    pub corrective: &'static str,
}

/// Runs one capability call whose failures classify themselves
/// (D-2-5): the action maps each refusal to its field and corrective
/// sentence, and this renders whichever half came back.
pub fn run_classified(
    doc: &Document,
    page: &str,
    action: impl FnOnce(&Document) -> Result<InspectionReport, ClassifiedRefusal>,
) {
    let panel = result_panel(doc, page);
    match action(doc) {
        Ok(report) => {
            panel.set_class_name("result");
            render(&panel, &report);
            // A fresh result on the current profile satisfies the
            // cleared-results notice's demand (the round-15 finding).
            crate::nav::dismiss_profile_notice(doc);
        }
        Err(refusal) => {
            render_error(
                &panel,
                &refusal.error.detail,
                refusal.corrective,
                Some(refusal.field),
            );
        }
    }
}

/// Maps a WIF refusal to its field and corrective sentence: the
/// failure classes have different fixes (D-2-6). Shared by the two
/// pages that inspect WIFs (Open Wallet, Verify).
fn wif_refusal(refusal: WifRefusal, field: &'static str) -> ClassifiedRefusal {
    let corrective = match &refusal {
        WifRefusal::MalformedEncoding { detail: _ } => "Enter the WIF key in base58check text.",
        WifRefusal::NetworkPrefixMismatch { detail: _ } => {
            "This key's network prefix names another chain: select that chain's profile, or supply a key for the selected chain."
        }
        WifRefusal::BadKeyMaterial { detail: _ } => {
            "Re-enter the WIF key: its bytes are impossible for any chain."
        }
    };
    ClassifiedRefusal {
        error: WasmError::msg(refusal.detail()),
        field,
        corrective,
    }
}

/// Hands an artifact to another page (the cross-linked
/// verify-sign-broadcast progression, D-2-7). The hand-off is
/// context-aware: the destination's artifact-type select follows the
/// artifact (when the page has one; the select's own listener syncs
/// the visible controls), the destination's state resets (no stale
/// result survives a hand-off), the field populates, and the page
/// opens with the populated field focused (D-2-6). The carry is a
/// form change too: it persists (D-2-9).
pub fn carry_typed(
    doc: &Document,
    target_page: &str,
    field_id: &str,
    value: &str,
    artifact_kind: Option<&str>,
) {
    if let Some(kind) = artifact_kind
        && let Some(select) = doc
            .get_element_by_id(&format!("{target_page}-kind"))
            .and_then(|node| node.dyn_into::<HtmlSelectElement>().ok())
    {
        select.set_value(kind);
        let init = web_sys::EventInit::new();
        init.set_bubbles(true);
        let change = web_sys::Event::new_with_event_init_dict("change", &init)
            .expect("a bubbling change event builds");
        select.dispatch_event(&change).ok();
    }
    reset_page(doc, target_page);
    let node = element::<web_sys::Element>(doc, field_id);
    if let Some(area) = node.dyn_ref::<HtmlTextAreaElement>() {
        area.set_value(value);
    } else if let Some(input) = node.dyn_ref::<HtmlInputElement>() {
        input.set_value(value);
    }
    if target_page == "sign" {
        sign::replace_artifact(doc);
    } else if field_id == "psbt-artifact" {
        psbt::clear_partner(doc);
    }
    crate::persist::save_all(doc);
    crate::nav::show_page(doc, target_page);
    crate::dom::focus(doc, field_id);
}

/// Records the page's next button state: the label names the
/// consequence, the data-state attr names the state (D-2-7).
pub fn next_state(doc: &Document, page: &str, state: &str, label: &str) {
    let button = element::<web_sys::HtmlButtonElement>(doc, &format!("{page}-action"));
    button.set_text_content(Some(label));
    button.set_attribute("data-state", state).ok();
}

/// Reads the page's current button state.
pub fn state_of(doc: &Document, page: &str) -> String {
    element::<web_sys::HtmlButtonElement>(doc, &format!("{page}-action"))
        .get_attribute("data-state")
        .unwrap_or_else(|| "empty".into())
}

/// A page's initial primary action: the empty state's label, named by
/// its consequence (D-2-7). The reset paths (an edit, a chain-profile
/// change, a hand-off) all restore it; the workbench's label follows
/// its selected operation.
pub fn initial_action(doc: &Document, page: &str) -> String {
    let label = match page {
        "open-wallet" => "Open wallet",
        "seed-gen" => "Generate mnemonic",
        "new-address" => "Derive addresses",
        "multisig" => "Create multisig address",
        "create-tx" => "Build transaction",
        "verify" => "Verify",
        "sign" => "Review authorization",
        "broadcast" => "Review broadcast",
        "analysis" => "Analyze",
        "trace" => "Start trace",
        "psbt" => return initial_label(&text_of(doc, "psbt-operation")).to_string(),
        _ => "Continue",
    };
    label.to_string()
}

/// Resets one page to its empty state: the report panel hides, the
/// primary button returns to the page's initial action, and the
/// form's hidden carry fields (the derived artifacts a hand-off or a
/// next step reads) clear. What the user typed stays, so the data can
/// be re-run against the fresh result (D-2-2, D-2-6); what the page
/// DERIVED from it never survives the change.
pub fn reset_page(doc: &Document, page: &str) {
    // A page without a result panel runs no state machine (Saved Data
    // renders its own status instead); there is nothing to reset.
    let Some(panel) = doc
        .get_element_by_id(&format!("{page}-result"))
        .and_then(|node| node.dyn_into::<web_sys::Element>().ok())
    else {
        return;
    };
    panel
        .dyn_ref::<web_sys::HtmlElement>()
        .expect("panels are elements")
        .set_hidden(true);
    next_state(doc, page, "empty", &initial_action(doc, page));
    if let Some(form) = doc.get_element_by_id(&format!("{page}-form")) {
        // The load-state inputs are NOT carry fields: the evidence
        // (the loaded transaction's own hex) and the export's PSBT
        // source must survive the ordinary-edit resets -- only a form
        // reset (a profile change, which owns the invalidation)
        // clears them.
        let list = form
            .query_selector_all("input[type=hidden]:not([data-load-evidence])")
            .expect("the carry-fields query");
        for node in crate::dom::nodes(&list) {
            if let Some(input) = node.dyn_ref::<HtmlInputElement>() {
                // The Sign page's session carry (the derived-key
                // handoff, round-21) survives the reset: it is the
                // INPUT the next signing reads, not a derived
                // outcome. It dies with the form reset (a profile
                // change, which lands here through the per-page
                // loop below too) and with the refresh.
                if input.get_attribute("data-session-carry").as_deref() == Some("true") {
                    continue;
                }
                input.set_value("");
            }
        }
    }
    if page == "psbt" {
        psbt::reset_artifacts();
    }
    if page == "create-tx" {
        create_tx::reset_artifacts();
    }
    if page == "sign" {
        // The key-entry mode's panel and field visibilities re-derive
        // from the DOM facts (the profile change's form reset restores
        // the select's default without firing change events; the sync
        // settles the visibilities the reset cannot touch).
        sign::sync_key_mode(doc);
    }
    if page == "broadcast" {
        // The reset bumps the page's revision: an async round in
        // flight (the connection test, the armed send) discards its
        // verdict instead of naming data the page no longer shows.
        broadcast::on_page_reset();
    }
}

/// The form's submit event runs the page's state-machine step: every
/// primary button is `type="submit"` inside its form, so one user
/// action fires exactly one submit. Listening on the button's click
/// too would run the step twice (click, then the submit the click
/// triggers), advancing two states per press. The listener lives for
/// the page's lifetime.
pub fn on_submit_and_click(doc: &Document, page: &str, handler: impl FnMut(&Document) + 'static) {
    let handler = std::rc::Rc::new(std::cell::RefCell::new(handler));
    let target: web_sys::EventTarget = element::<web_sys::Element>(doc, &format!("{page}-form"))
        .clone()
        .into();
    let handler = handler.clone();
    let doc_handle = doc.clone();
    let closure = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::Event)>::new(
        move |event: web_sys::Event| {
            if event.type_() == "submit" {
                event.prevent_default();
            }
            (handler.borrow_mut())(&doc_handle);
        },
    );
    target
        .add_event_listener_with_callback("submit", closure.as_ref().unchecked_ref())
        .expect("listener attaches");
    closure.forget();
}
