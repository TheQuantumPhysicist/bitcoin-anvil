//! Permanent navigation (D-2-1) and the always-visible chain profile
//! (D-2-2). The profile selector's change invalidates every page's
//! dependent results.

use crate::dom::{element, listen};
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
    // The persisted profile choice stands (D-2-9): restored without a
    // change event, so no invalidation fires for it.
    crate::persist::restore_profile(&select);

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
        // Assistive tech needs the current-page cue the class cannot carry.
        if candidate == page {
            link.set_attribute("aria-current", "page").ok();
        } else {
            link.remove_attribute("aria-current").ok();
        }
    }
}

/// The profile changed: dependent results are invalidated (D-2-2).
/// Every page resets through the shared reset (report hidden, button
/// back to its initial action, derived artifacts cleared); the
/// entered data stays on screen so the user can re-verify it, while
/// the persisted form state is cleared around the freshly stored
/// profile (D-2-9's invalidation clause).
fn invalidate_all(doc: &Document) {
    for page in PAGE_IDS {
        element::<web_sys::HtmlFormElement>(doc, &format!("{page}-form")).reset();
    }
    crate::persist::on_profile_changed(doc);
    let note = element::<web_sys::HtmlElement>(doc, "profile-note");
    note.set_text_content(Some(
        "Results cleared: the chain profile changed. Re-run any check before using it.",
    ));
    note.set_hidden(false);
    for page in PAGE_IDS {
        crate::pages::reset_page(doc, page);
    }
}
