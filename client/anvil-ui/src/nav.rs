//! Permanent navigation (D-2-1) and the always-visible chain profile
//! (D-2-2). The profile selector's change invalidates every page's
//! dependent results.

use crate::dom::{element, listen, result_panel};
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlButtonElement, HtmlSelectElement};

const PAGE_IDS: [&str; 10] = [
    "open-wallet",
    "new-address",
    "multisig",
    "create-tx",
    "verify",
    "sign",
    "broadcast",
    "analysis",
    "trace",
    "psbt",
];

/// The display labels for the profile ids (the card's selector copy).
const PROFILE_LABELS: [(&str, &str); 6] = [
    ("Mainnet", "BTC mainnet"),
    ("Testnet3", "testnet3"),
    ("Testnet4", "testnet4"),
    ("Signet", "signet"),
    ("Regtest", "regtest"),
    ("Xbt", "XBT"),
];

/// Wires the nav, the profile selector, and the profile list.
pub fn wire(doc: &Document) {
    let select = element::<HtmlSelectElement>(doc, "chain-profile");
    let profiles = anvil_wasm::profile::chain_profiles_typed();
    let doc_handle = doc.clone();
    for profile in profiles {
        let label = PROFILE_LABELS
            .iter()
            .find(|(id, _)| *id == profile.id)
            .map(|(_, label)| *label)
            .unwrap_or(&profile.id);
        let option = doc.create_element("option").expect("option creates");
        option.set_text_content(Some(label));
        option.set_attribute("value", &profile.id).ok();
        select.append_child(&option).ok();
    }
    select.set_value("Mainnet");

    listen(&select, "change", move |_: web_sys::Event| {
        let doc = doc_handle.clone();
        let select = element::<HtmlSelectElement>(&doc, "chain-profile");
        let fresh = select.owner_document().expect("the select has a document");
        invalidate_all(&fresh);
    });

    for page in PAGE_IDS {
        let link = element::<HtmlButtonElement>(doc, &nav_id(page));
        let doc_handle = doc.clone();
        let page_name = page;
        listen(&link, "click", move |_: web_sys::Event| {
            show_page(&doc_handle, page_name);
        });
    }
    show_page(doc, "open-wallet");
}

fn nav_id(page: &str) -> String {
    // The nav buttons carry data-page; find by attribute through the
    // query helpers web-sys exposes on the document.
    format!("nav-{page}")
}

/// Shows one page and marks its nav link active.
pub fn show_page(doc: &Document, page: &str) {
    for candidate in PAGE_IDS {
        let section = element::<web_sys::HtmlElement>(doc, &format!("page-{candidate}"));
        section.set_hidden(candidate != page);
        let link = element::<HtmlButtonElement>(doc, &nav_id(candidate));
        let class = if candidate == page {
            "navlink active"
        } else {
            "navlink"
        };
        link.set_class_name(class);
    }
}

/// The profile changed: dependent results are invalidated (D-2-2).
/// Every page's report panel clears and its button returns to the
/// empty state; the entered data stays.
fn invalidate_all(doc: &Document) {
    let note = element::<web_sys::HtmlElement>(doc, "profile-note");
    note.set_text_content(Some(
        "Results cleared: the chain profile changed. Re-run any check before using it.",
    ));
    note.set_hidden(false);
    crate::pages::reset_page(doc, "open-wallet", "Open wallet");
    crate::pages::reset_page(doc, "new-address", "Derive addresses");
    crate::pages::reset_page(doc, "multisig", "Create multisig address");
    crate::pages::reset_page(doc, "create-tx", "Create transaction");
    crate::pages::reset_page(doc, "verify", "Verify");
    crate::pages::reset_page(doc, "sign", "Review authorization");
    crate::pages::reset_page(doc, "broadcast", "Prepare broadcast request");
    crate::pages::reset_page(doc, "analysis", "Analyze");
    crate::pages::reset_page(doc, "trace", "Start trace");
    // The workbench's empty-state label follows its selected operation.
    let operation = element::<HtmlSelectElement>(doc, "psbt-operation").value();
    crate::pages::reset_page(doc, "psbt", crate::pages::initial_label(&operation));
    hide_all_reports(doc);
}

fn hide_all_reports(doc: &Document) {
    for page in PAGE_IDS {
        result_panel(doc, page)
            .dyn_into::<web_sys::HtmlElement>()
            .expect("panels are elements")
            .set_hidden(true);
    }
}
