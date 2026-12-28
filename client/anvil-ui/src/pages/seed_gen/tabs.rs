//! The workbench's tab bar: four sections over one seed context. The
//! bar is a real ARIA tablist (role=tab on the buttons, role=tabpanel
//! on the panels); the arrow keys move between the tabs and Home/End
//! jump to the ends, per the tab pattern. The chosen tab is a
//! preference: it persists under its own storage key (one of the four
//! shipped panel ids, gated at the restore), never a secret.

use crate::dom::{element, listen};
use crate::persist;
use web_sys::{Document, HtmlButtonElement, HtmlElement, KeyboardEvent};

/// The four panels in bar order; the arrow cycling, the restore gate,
/// and the submit guard all read this one list.
pub const PANEL_IDS: [&str; 4] = [
    "seed-panel-seed",
    "seed-panel-root-keys",
    "seed-panel-derivation",
    "seed-panel-bip85",
];

pub fn wire(doc: &Document) {
    for panel in PANEL_IDS {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlButtonElement>(doc, &tab_id(panel)),
            "click",
            move |_: web_sys::Event| show(&doc_handle, panel),
        );
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlButtonElement>(doc, &tab_id(panel)),
            "keydown",
            move |raw: KeyboardEvent| handle_key(&doc_handle, panel, &raw.key()),
        );
    }
    // The persisted choice stands (a known panel id); anything else
    // restores the Seed tab.
    show(
        doc,
        persist::restore_seed_tab()
            .as_deref()
            .unwrap_or(PANEL_IDS[0]),
    );
}

/// Shows one panel and settles the bar's state around it: the
/// aria-selected flag, the roving tabindex, the re-mask (a reveal
/// never survives a section change, the same rule the page navigation
/// runs), and the session context's re-render (the Root Keys cards
/// and the BIP-85 gate follow the session's facts).
pub fn show(doc: &Document, panel: &str) {
    for candidate in PANEL_IDS {
        let active = candidate == panel;
        element::<HtmlElement>(doc, candidate).set_hidden(!active);
        let tab = element::<HtmlButtonElement>(doc, &tab_id(candidate));
        tab.set_attribute("aria-selected", if active { "true" } else { "false" })
            .ok();
        tab.set_tab_index(if active { 0 } else { -1 });
    }
    super::re_mask_secrets(doc);
    crate::pages::re_mask_all_reveals(doc);
    super::refresh_session(doc);
    persist::save_seed_tab(panel);
}

/// The tablist's keyboard movement: an arrow steps one tab (wrapping),
/// Home and End jump; the moved-to tab takes the focus.
fn handle_key(doc: &Document, panel: &str, key: &str) {
    let position = PANEL_IDS
        .iter()
        .position(|candidate| *candidate == panel)
        .expect("the key listener sits on a shipped tab");
    let target = match key {
        "ArrowRight" | "ArrowDown" => PANEL_IDS[(position + 1) % PANEL_IDS.len()],
        "ArrowLeft" | "ArrowUp" => PANEL_IDS[(position + PANEL_IDS.len() - 1) % PANEL_IDS.len()],
        "Home" => PANEL_IDS[0],
        "End" => PANEL_IDS[PANEL_IDS.len() - 1],
        _ => return,
    };
    show(doc, target);
    let tab = element::<HtmlButtonElement>(doc, &tab_id(target));
    tab.focus().ok();
}

/// The tab's id is the panel's with the one word swapped; the callers
/// pass only the shipped panel ids (the storage gate validated the
/// stored one).
fn tab_id(panel: &str) -> String {
    panel.replacen("panel", "tab", 1)
}
