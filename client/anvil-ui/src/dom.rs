//! DOM helpers, the sam-qr-tool pattern: element handles, event
//! listeners, and small builders. No logic lands in JavaScript
//! (DESIGN.md D-1-2) -- this module IS the wasm side of the DOM.

use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{Document, Element, HtmlElement};

/// The boot lock's subject: the application element. The static page
/// ships it inert and aria-busy, and both the wasm's ready flip and
/// the failed state's Retry path account for it.
const BOOT_APP_ELEMENT: &str = "app";

/// The document handle for the page's lifetime.
pub fn document() -> Document {
    web_sys::window()
        .expect("a browser window exists")
        .document()
        .expect("the page has a document")
}

/// Fetches one control by id; a missing control is a boot bug and
/// fails loudly.
pub fn element<T: JsCast>(doc: &Document, id: &str) -> T {
    doc.get_element_by_id(id)
        .unwrap_or_else(|| panic!("missing control: {id}"))
        .dyn_into::<T>()
        .unwrap_or_else(|_| panic!("control {id} has the wrong element type"))
}

/// Listens for an event; the closure lives for the page's lifetime.
pub fn listen<E: JsCast + wasm_bindgen::convert::FromWasmAbi>(
    target: &web_sys::EventTarget,
    event: &str,
    mut callback: impl FnMut(E) + 'static,
) {
    let closure = Closure::<dyn FnMut(web_sys::Event)>::new(move |raw: web_sys::Event| {
        callback(
            raw.dyn_into::<E>()
                .expect("event type matches the listener"),
        );
    });
    target
        .add_event_listener_with_callback(event, closure.as_ref().unchecked_ref())
        .expect("listener attaches");
    closure.forget();
}

/// Creates one element with a class.
pub fn el(doc: &Document, tag: &str, class: &str) -> Element {
    let node = doc
        .create_element(tag)
        .expect("the tag name is a valid element name");
    node.set_class_name(class);
    node
}

/// Iterates a NodeList as elements (wasm-bindgen's NodeList has no
/// iterator; the length/get pair is the contract).
pub fn nodes(list: &web_sys::NodeList) -> Vec<Element> {
    (0..list.length())
        .filter_map(|index| list.get(index))
        .filter_map(|node| node.dyn_into::<Element>().ok())
        .collect()
}

/// Creates one element with a class and text.
pub fn el_text(doc: &Document, tag: &str, class: &str, text: &str) -> Element {
    let node = el(doc, tag, class);
    node.set_text_content(Some(text));
    node
}

/// The result panel of one page.
pub fn result_panel(doc: &Document, page: &str) -> web_sys::Element {
    element::<Element>(doc, &format!("{page}-result"))
}

/// Shows (un-hides) an element.
pub fn show(node: &Element) {
    node.dyn_ref::<HtmlElement>()
        .expect("result panels are HtmlElements")
        .set_hidden(false);
}

/// Hides an element.
pub fn hide(node: &Element) {
    node.dyn_ref::<HtmlElement>()
        .expect("result panels are HtmlElements")
        .set_hidden(true);
}

/// Sets the primary button's label for one page.
pub fn set_button(doc: &Document, page: &str, label: &str) {
    element::<web_sys::HtmlButtonElement>(doc, &format!("{page}-action"))
        .set_text_content(Some(label));
}

/// Focuses one field by id (D-2-6: the error focuses the offending
/// field).
pub fn focus(doc: &Document, id: &str) {
    element::<web_sys::HtmlElement>(doc, id).focus().ok();
}

/// Marks the boot complete: the body's data-boot attribute leaves
/// "pending", which hides the full-screen boot curtain (the
/// index.html head's critical CSS contract), and the application
/// element leaves its inert + aria-busy lock (the static page ships
/// it, so the pending boot blocks pointer, keyboard, and assistive
/// access to the unwired controls). A panic earlier in the boot
/// leaves "pending", which the page's 30s timeout flips to "failed":
/// the curtain stays and focus moves to its Retry control. The
/// curtain hides with no fade and no layout shift (a fixed overlay;
/// the page beneath is already laid out).
pub fn boot_ready(doc: &Document) {
    // The attribute removals cannot fail on the shipped markup's
    // element (the same DOM-op convention the wiring uses: .ok()).
    let app = element::<Element>(doc, BOOT_APP_ELEMENT);
    app.remove_attribute("inert").ok();
    app.remove_attribute("aria-busy").ok();
    doc.body()
        .expect("the page has a body")
        .set_attribute("data-boot", "ready")
        .expect("the body accepts a data attribute");
}

/// Hides one field: the whole `.field` label around the named
/// control, so the label and its teaching hint go with it (a hidden
/// control whose label stays would teach about nothing).
pub fn set_field_hidden(doc: &Document, control_id: &str, hidden: bool) {
    let control = element::<HtmlElement>(doc, control_id);
    if let Ok(Some(field)) = control.closest(".field")
        && let Some(field) = field.dyn_ref::<HtmlElement>()
    {
        field.set_hidden(hidden);
    }
}

/// The in-flight guard for an async round's controls: darkens them at
/// construction and re-enables them at drop. The drop is the ONLY
/// re-enable and runs on every completion the round can take
/// (success, an error reply, a transport failure, a malformed reply,
/// any refusal return, an unwind), so a new exit path cannot leave
/// the controls stuck disabled. create_tx's fill round and the
/// Broadcast page's two actions share it.
pub struct RoundGuard<F: FnMut(bool)> {
    set_disabled: F,
}

impl<F: FnMut(bool)> RoundGuard<F> {
    /// Starts the guard: the controls go dark here, light up at
    /// drop.
    pub fn start(mut set_disabled: F) -> Self {
        set_disabled(true);
        Self { set_disabled }
    }
}

impl<F: FnMut(bool)> Drop for RoundGuard<F> {
    fn drop(&mut self) {
        (self.set_disabled)(false);
    }
}
