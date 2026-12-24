//! Card 11, Saved Data: the saved-state surface (D-2-9's disclosure
//! made visible and actionable). The status is computed in Rust from
//! the storage the app owns (D-1-2): it counts the drafts and lists
//! them human-readably, grouped by page under each control's visible
//! label, so the clear control's consequence is knowable before it is
//! clicked and no raw storage key is ever the headline. The armed
//! two-click clear keeps the whole app's promise: every key is erased
//! and every page resets in place through the same machinery a live
//! chain-profile switch uses. The armed state is a claim about the
//! inventory the user just read, so every fact that can outdate it
//! disarms (see `disarm_saved_clear` and `refresh_status`'s compare):
//! two clicks must both land against the inventory the user read.

use crate::dom::{element, listen};
use crate::persist::DraftItem;
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlSelectElement};

/// The one empty-state sentence, rendered everywhere the storage
/// holds no drafts: a fresh boot, a chain-profile change, and the
/// clear all land here, so every path's empty state reads the same
/// and names the one key that survives (the chain profile's own,
/// D-2-2).
const EMPTY_STATUS: &str = "No saved drafts. The chain profile setting is kept.";

/// The clear control's two labels: the calm consequence, and the
/// armed confirm.
const CLEAR_LABEL: &str = "Clear saved drafts and settings";
const ARMED_LABEL: &str = "Really clear everything saved? Click again";

/// The armed two-click claim: true between the arm click and the
/// confirm click. A claim about the inventory the status last
/// rendered, so it dies on every fact that can outdate it -- a show
/// of another page, a chain-profile change, an edit's storage write
/// on any page, an inventory change seen on the page's return.
static ARMED: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// The storage keys as the status last rendered them: the armed
    /// claim's subject. A different inventory on the next render
    /// means the claim is stale and dies (`refresh_status`).
    static RENDERED_KEYS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Disarms the two-click clear and restores its calm label. Called
/// from the shared hooks that can outdate the armed claim: the nav's
/// per-page show hook, the shared invalidation (an edit's storage
/// write), and the chain-profile change. Idempotent: a calm button
/// stays calm.
pub fn disarm_saved_clear(doc: &Document) {
    if !ARMED.swap(false, Ordering::Relaxed) {
        return;
    }
    let clear = element::<HtmlButtonElement>(doc, "clear-saved");
    clear.set_text_content(Some(CLEAR_LABEL));
    clear.set_class_name("");
}

/// Wires the clear control and renders the first status.
pub fn wire(doc: &Document) {
    let clear = element::<HtmlButtonElement>(doc, "clear-saved");
    {
        let button = clear.clone();
        let doc_handle = doc.clone();
        listen(&clear, "click", move |_: web_sys::Event| {
            if ARMED.load(Ordering::Relaxed) {
                // The confirm click: the claim is spent, the storage
                // is erased, and the profile's own invalidation runs
                // the same machinery a live chain-profile switch uses.
                ARMED.store(false, Ordering::Relaxed);
                crate::persist::clear_saved();
                let select = element::<HtmlSelectElement>(&doc_handle, "chain-profile");
                select.set_value("Mainnet");
                let init = web_sys::EventInit::new();
                init.set_bubbles(true);
                let change = web_sys::Event::new_with_event_init_dict("change", &init)
                    .expect("a change event builds");
                select.dispatch_event(&change).ok();
                button.set_text_content(Some(CLEAR_LABEL));
                button.set_class_name("");
            } else {
                // The arm click: the claim is about the inventory the
                // status just rendered. Every fact that can outdate it
                // disarms elsewhere (the nav hook, the shared
                // invalidation, the profile change, this page's
                // on-show compare), so a later click re-arms against
                // the inventory then on screen.
                ARMED.store(true, Ordering::Relaxed);
                button.set_text_content(Some(ARMED_LABEL));
                button.set_class_name("danger-armed");
            }
        });
    }
    refresh_status(doc);
}

/// The status, recomputed in Rust (D-1-2) from the app's own storage:
/// the empty state is the one shared sentence; the counted state
/// groups the drafts by page under each control's label. Runs at
/// boot, on every show of the page (nav::show_page's hook), and on
/// every chain-profile change (nav::invalidate_all), so the page is
/// correct whether it is visible when the storage changes or only
/// when it returns.
pub fn refresh_status(doc: &Document) {
    let items = crate::persist::draft_items(doc);
    // The armed claim's subject, compared on every render: an
    // inventory that moved since the last render the user could see
    // kills the claim (a stale arm must never spend a different
    // inventory in one click).
    let current: Vec<String> = items.iter().map(|item| item.key.clone()).collect();
    let changed = RENDERED_KEYS.with(|rendered| {
        let mut rendered = rendered.borrow_mut();
        let changed = *rendered != current;
        *rendered = current;
        changed
    });
    if changed {
        disarm_saved_clear(doc);
    }
    let status = element::<HtmlElement>(doc, "saved-data-status");
    let empty_hint = element::<HtmlElement>(doc, "saved-data-empty-hint");
    let list = element::<HtmlElement>(doc, "saved-data-keys");
    if items.is_empty() {
        status.set_text_content(Some(EMPTY_STATUS));
        empty_hint.set_hidden(false);
        list.set_hidden(true);
        set_items(&list, &[]);
    } else {
        status.set_text_content(Some(&draft_count_text(items.len())));
        empty_hint.set_hidden(true);
        list.set_hidden(false);
        set_items(&list, &items);
    }
}

/// The counted headline: one draft is one stored key holding user
/// content (the profile's own key is not a draft), so the count names
/// exactly what the clear control erases for good.
fn draft_count_text(count: usize) -> String {
    let noun = if count == 1 { "draft" } else { "drafts" };
    format!("{count} saved {noun} in this browser:")
}

/// Fills the key list grouped by page: one entry per page, and under
/// it one item per draft -- the control's visible label as the item's
/// text, the raw storage key as small evidence detail (a `code`, not
/// the headline).
fn set_items(list: &HtmlElement, items: &[DraftItem]) {
    list.set_text_content(None);
    let doc = list.owner_document().expect("the list has a document");
    let mut pages: Vec<String> = Vec::new();
    for item in items {
        if !pages.contains(&item.page) {
            pages.push(item.page.clone());
        }
    }
    for page in &pages {
        let group = doc.create_element("li").expect("li creates");
        group.set_class_name("saved-page");
        group.set_text_content(Some(page));
        let entries = doc.create_element("ul").expect("ul creates");
        for item in items.iter().filter(|item| &item.page == page) {
            let entry = doc.create_element("li").expect("li creates");
            entry.set_text_content(Some(item.label.as_str()));
            let detail = doc.create_element("code").expect("code creates");
            detail.set_text_content(Some(item.key.as_str()));
            entry.append_child(&detail).ok();
            entries.append_child(&entry).ok();
        }
        group.append_child(&entries).ok();
        list.append_child(&group).ok();
    }
}

#[cfg(test)]
mod tests {
    /// The counted headline speaks drafts, not raw storage keys: the
    /// inventory's granularity is what the user entered.
    #[test]
    fn the_count_names_drafts_not_raw_keys() {
        assert_eq!(super::draft_count_text(1), "1 saved draft in this browser:");
        assert_eq!(
            super::draft_count_text(2),
            "2 saved drafts in this browser:"
        );
    }
}
