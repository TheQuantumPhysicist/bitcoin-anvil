//! The ten pages' DOM wiring (DESIGN.md cards 1-10). Each page is a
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
mod sign;
mod trace;
mod verify;

use crate::dom::{element, result_panel};
use crate::report_view::{render, render_append, render_error};
use anvil_wasm::error::WasmError;
use anvil_wasm::key::WifRefusal;
use anvil_wasm::report::InspectionReport;
pub use psbt::initial_label;
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement};

/// Wires all ten pages.
pub fn wire_all(doc: &Document) {
    open_wallet::wire(doc);
    new_address::wire(doc);
    multisig::wire(doc);
    create_tx::wire(doc);
    verify::wire(doc);
    sign::wire(doc);
    broadcast::wire(doc);
    analysis::wire(doc);
    trace::wire(doc);
    psbt::wire(doc);
}

/// The selected chain profile id (the header selector's value).
pub fn chain_profile_id(doc: &Document) -> String {
    element::<HtmlSelectElement>(doc, "chain-profile").value()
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
pub fn u64_of(doc: &Document, id: &str, field_name: &str) -> Result<u64, WasmError> {
    let raw = text_of(doc, id);
    raw.parse::<u64>().map_err(|_| {
        WasmError::msg(format!(
            "{field_name} must be a whole number of satoshis, not {raw:?}."
        ))
    })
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

/// Copies an artifact into another page's field and navigates there
/// (the cross-linked verify-sign-broadcast progression, D-2-7).
pub fn carry_to(doc: &Document, target_page: &str, field_id: &str, value: &str) {
    let node = element::<web_sys::Element>(doc, field_id);
    if let Some(area) = node.dyn_ref::<HtmlTextAreaElement>() {
        area.set_value(value);
    } else if let Some(input) = node.dyn_ref::<HtmlInputElement>() {
        input.set_value(value);
    }
    crate::nav::show_page(doc, target_page);
}

/// Hides a page's result panel and resets its button to the empty
/// state (the chain-profile invalidation path, D-2-2).
pub fn reset_page(doc: &Document, page: &str, label: &str) {
    result_panel(doc, page)
        .dyn_ref::<web_sys::HtmlElement>()
        .expect("panels are elements")
        .set_hidden(true);
    next_state(doc, page, "empty", label);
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
