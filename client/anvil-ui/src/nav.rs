//! Permanent navigation (D-2-1) and the always-visible chain profile
//! (D-2-2). The profile selector's change invalidates every page's
//! dependent results.

use crate::dom::{element, listen};
use crate::severity::Severity;
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlButtonElement, HtmlSelectElement};

const PAGE_IDS: [&str; 12] = [
    "open-wallet",
    "seed-gen",
    "new-address",
    "multisig",
    "create-tx",
    "verify",
    "sign",
    "broadcast",
    "analysis",
    "trace",
    "psbt",
    "saved-data",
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

/// The selector groups its profiles by currency (BTC's networks, then
/// XBT's), so a testnet is chosen under the currency it belongs to;
/// native optgroups give the sections and their separators for free,
/// with keyboard and assistive-tech behavior intact.
const PROFILE_GROUPS: [(&str, &[&str]); 2] = [
    (
        "BTC",
        &["Mainnet", "Testnet3", "Testnet4", "Signet", "Regtest"],
    ),
    ("XBT", &["Xbt"]),
];

/// The display label for one profile id (the context strip's mirror
/// of the selector copy). Unknown ids fall back to the raw id.
pub fn profile_label(id: &str) -> String {
    PROFILE_LABELS
        .iter()
        .find(|(gid, _)| *gid == id)
        .map(|(_, label)| (*label).to_owned())
        .unwrap_or_else(|| id.to_owned())
}

/// Wires the nav, the profile selector, and the profile list.
pub fn wire(doc: &Document) {
    let select = element::<HtmlSelectElement>(doc, "chain-profile");
    // The options ship in index.html (first-paint menu); this build is
    // only the fallback for markup without them.
    if select.length() == 0 {
        for (group_label, ids) in PROFILE_GROUPS {
            let group = doc.create_element("optgroup").expect("optgroup creates");
            group.set_attribute("label", group_label).ok();
            for id in ids {
                let label = PROFILE_LABELS
                    .iter()
                    .find(|(gid, _)| gid == id)
                    .map(|(_, label)| *label)
                    .unwrap_or(id);
                let option = doc.create_element("option").expect("option creates");
                option.set_text_content(Some(label));
                option.set_attribute("value", id).ok();
                group.append_child(&option).ok();
            }
            select.append_child(&group).ok();
        }
    }
    // A pick made while the wasm was still downloading beats the
    // persisted one: the user just clicked it. Pages have not restored
    // drafts yet, so storing + invalidating here starts them clean.
    // The browser's own default (the first option) is not a pick:
    // treating it as one would clobber the persisted profile on every
    // reload; an explicit pre-boot Mainnet pick is the accepted loss.
    let pre_boot_pick = select.value();
    let doc_handle = doc.clone();
    select.set_value("Mainnet");
    // The persisted profile choice stands (D-2-9): restored without a
    // change event, so no invalidation fires for it.
    crate::persist::restore_profile(&select);
    if pre_boot_pick != PROFILE_GROUPS[0].1[0] && pre_boot_pick != select.value() {
        select.set_value(&pre_boot_pick);
        crate::persist::on_profile_changed(doc);
    }

    // The saved-state control lives on the Saved Data page
    // (pages::saved_data), not here: its status and its armed clear
    // are that page's own surface.
    listen(&select, "change", move |_: web_sys::Event| {
        let doc = doc_handle.clone();
        let select = element::<HtmlSelectElement>(&doc, "chain-profile");
        let fresh = select.owner_document().expect("the select has a document");
        profile_change_requested(&fresh);
    });

    // The populated-draft gate's two answers (the round-14 finding):
    // confirming applies the held-aside profile; keeping changes
    // nothing. The gate lives in the header strip area (index.html).
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "profile-gate-switch"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let pending = take_pending_profile();
            hide_profile_gate(&doc);
            if let Some(id) = pending {
                apply_profile(&doc, &id);
            }
        },
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "profile-gate-keep"),
        "click",
        move |_: web_sys::Event| {
            // Keep: nothing changes. The pending choice dies with the
            // gate; the applied profile and every draft stay as they
            // were.
            hide_profile_gate(&doc_handle.clone());
        },
    );

    for page in PAGE_IDS {
        let link = element::<HtmlButtonElement>(doc, &nav_id(page));
        let doc_handle = doc.clone();
        let page_name = page;
        listen(&link, "click", move |_: web_sys::Event| {
            show_page(&doc_handle, page_name);
        });
    }
    // The boot page is the nav's FIRST entry (the header's order is
    // the user-facing one; deriving it here keeps one source of
    // truth), falling back to the section list's first on a markup
    // slip.
    let boot_page = doc
        .get_element_by_id("nav")
        .and_then(|nav| {
            nav.query_selector("button[data-page]")
                .ok()
                .flatten()
                .and_then(|button| button.get_attribute("data-page"))
        })
        .unwrap_or_else(|| PAGE_IDS[0].to_string());
    show_page(doc, &boot_page);
    // The gate's baseline: the profile the boot settled on (the
    // persisted one, or the pre-boot pick above) is what a later
    // change is measured against.
    set_applied_profile(&element::<HtmlSelectElement>(doc, "chain-profile").value());
}

thread_local! {
    /// The profile currently APPLIED: every change event is measured
    /// against it, and it is the revert target while a gate is open.
    /// One mutation point (apply_profile); the select's own value
    /// always mirrors it while no gate is open.
    static APPLIED_PROFILE: std::cell::RefCell<String> =
        const { std::cell::RefCell::new(String::new()) };
    /// The profile a visible gate offers to apply. Some only while
    /// the gate shows.
    static PENDING_PROFILE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

fn set_applied_profile(id: &str) {
    APPLIED_PROFILE.with(|applied| applied.borrow_mut().replace_range(.., id));
}

fn applied_profile() -> String {
    APPLIED_PROFILE.with(|applied| applied.borrow().clone())
}

fn take_pending_profile() -> Option<String> {
    PENDING_PROFILE.with(|pending| pending.borrow_mut().take())
}

/// The profile change's single path (the header select's listener; a
/// test-dispatched change rides the same event). A change that would
/// destroy a populated draft is NOT applied: the select reverts and
/// the header strip asks, naming the consequence exactly (the
/// round-14 finding). An empty draft applies immediately -- there is
/// nothing to confirm.
fn profile_change_requested(doc: &Document) {
    let wanted = element::<HtmlSelectElement>(doc, "chain-profile").value();
    decide_profile_change(doc, &wanted);
}

/// The profile-change decision as ONE re-runnable function of the
/// wanted id and the CURRENT draft inventory: equal to the applied
/// profile means moot; an empty inventory applies immediately
/// (nothing to confirm); a populated one gates, naming the count the
/// clear would destroy. Re-running it IS the live gate (the round-15
/// finding): a draft change while the gate shows re-runs this
/// decision with the fresh inventory, so the gate's count can never
/// go stale -- and an inventory that emptied dissolves the gate and
/// applies the held choice, the same verdict an empty draft earns on
/// a fresh attempt.
fn decide_profile_change(doc: &Document, wanted: &str) {
    let applied = applied_profile();
    if wanted == applied {
        // A re-pick of the applied profile: nothing to apply, and an
        // open gate's pending choice is moot.
        hide_profile_gate(doc);
        return;
    }
    let count = crate::persist::draft_items(doc).len();
    if count == 0 {
        hide_profile_gate(doc);
        apply_profile(doc, wanted);
        return;
    }
    // The gate: revert first (the change is not applied until
    // confirmed), then ask, naming the target profile and the
    // saved-field count the clear would destroy.
    element::<HtmlSelectElement>(doc, "chain-profile").set_value(&applied);
    let label = PROFILE_LABELS
        .iter()
        .find(|(id, _)| *id == wanted)
        .map(|(_, label)| *label)
        .unwrap_or(wanted);
    let noun = if count == 1 { "field" } else { "fields" };
    element::<web_sys::HtmlElement>(doc, "profile-gate-text").set_text_content(Some(&format!(
        "Switching to {label} clears the current draft on every page: {count} saved {noun}."
    )));
    PENDING_PROFILE.with(|pending| pending.borrow_mut().replace(wanted.to_string()));
    element::<web_sys::HtmlElement>(doc, "profile-gate").set_hidden(false);
}

/// A draft changed while a gate is pending (the round-15 finding):
/// the gate's count is the live draft inventory, never the snapshot
/// from the moment the gate opened. The SAME decision the opening
/// change ran re-runs against the storage the Saved Data page counts
/// (one source of truth, `persist::draft_items`), so the gate copy
/// updates with the new count. Called from `persist::save_all` after
/// its write: every draft-changing path (the save listener, the row
/// mutations, the programmatic carries and loads) persists through
/// it, so no second hook exists to forget.
pub fn refresh_pending_gate(doc: &Document) {
    let Some(wanted) = PENDING_PROFILE.with(|pending| pending.borrow().clone()) else {
        return;
    };
    decide_profile_change(doc, &wanted);
}

/// Applies the chosen profile: the select takes the value and the
/// shared invalidation runs (results cleared, drafts reset, the
/// persisted state cleared around the new profile, D-2-2/D-2-9). The
/// one mutation point: the gate's confirm and the immediate path
/// both land here.
fn apply_profile(doc: &Document, id: &str) {
    element::<HtmlSelectElement>(doc, "chain-profile").set_value(id);
    set_applied_profile(id);
    invalidate_all(doc);
}

fn hide_profile_gate(doc: &Document) {
    take_pending_profile();
    element::<web_sys::HtmlElement>(doc, "profile-gate").set_hidden(true);
}

/// The "Results cleared" notice's dismissal (the round-15 finding):
/// the notice demands a fresh check before the cleared results are
/// used; the moment a check re-computes successfully on the current
/// profile -- a result report renders into a page's panel -- the
/// demand is satisfied and the strip dismisses. Errors keep it (no
/// result was computed), and so does every other event: the notice
/// stays until a report renders.
pub fn dismiss_profile_notice(doc: &Document) {
    element::<web_sys::HtmlElement>(doc, "profile-note").set_hidden(true);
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
    // The per-page hook: a page whose rendered content depends on
    // facts that can change while it was hidden re-reads them on
    // every show (Saved Data's status re-counts the storage).
    crate::pages::on_page_shown(doc, page);
}

/// The profile changed: dependent results are invalidated (D-2-2).
/// Every page resets through the shared reset (report hidden, button
/// back to its initial action, derived artifacts cleared); the
/// entered data stays on screen so the user can re-verify it, while
/// the persisted form state is cleared around the freshly stored
/// profile (D-2-9's invalidation clause).
fn invalidate_all(doc: &Document) {
    reset_all_pages(doc);
    let note = element::<web_sys::HtmlElement>(doc, "profile-note");
    note.set_class_name(&format!(
        "profile-note {}",
        Severity::Warning.strip_classes()
    ));
    note.set_text_content(Some(
        "Results cleared: the chain profile changed. Re-run any check before using it.",
    ));
    note.set_hidden(false);
}

/// The ONE shared reset every full-wipe path runs: the forms back to
/// their markup defaults, the persisted-field state cleared, the
/// Saved Data's armed claim and status re-rendered, every page's
/// result state machine back to boot, the seed workbench's generated
/// content and the rate pref rewound. The profile change runs it
/// with the change notice; the Saved Data clear runs it WITHOUT that
/// notice (a clear is not a profile change -- the notice's words
/// would be false).
pub fn reset_all_pages(doc: &Document) {
    for page in PAGE_IDS {
        // A page without a form (Saved Data keeps no form) resets
        // nothing here; its own reset still runs below.
        if let Some(form) = doc
            .get_element_by_id(&format!("{page}-form"))
            .and_then(|node| node.dyn_into::<web_sys::HtmlFormElement>().ok())
        {
            form.reset();
        }
    }
    crate::persist::on_profile_changed(doc);
    // The profile change outdates the Saved Data clear's armed claim
    // too: the invalidation just emptied the storage around the new
    // profile, so the arm dies with it.
    crate::pages::disarm_saved_clear(doc);
    // The Saved Data status is a fact about the storage this just
    // emptied: re-render it in place NOW, visible or hidden -- a
    // profile change while that page is shown must not leave a stale
    // count on it (its show hook re-reads on return regardless).
    crate::pages::refresh_status(doc);
    for page in PAGE_IDS {
        crate::pages::reset_page(doc, page);
    }
    // The seed workbench's words, stages, and derived artifacts are not
    // form controls a reset() reaches: the profile change resets them
    // here, in the one path a profile change takes (D-2-2).
    crate::pages::seed_gen_reset_all(doc);
    // The rate choice is a draft pref that follows the PROFILE, not
    // every edit: the rewind lives HERE (the one path a profile
    // change takes), never in the per-edit reset_artifacts -- a typed
    // rate must survive its own keystrokes' invalidations (D-2-2).
    crate::pages::rewind_rate_draft_pref(doc);
}

/// The Saved Data clear's landing: the storage is already erased; the
/// applied profile rewinds to the boot default and the ONE shared
/// reset clears every page's live state. NOT a profile change: the
/// fake change event the old clear dispatched was a no-op whenever
/// the applied profile already was the boot default (the select's
/// own listener sees a re-pick and applies nothing), so the pages'
/// drafts survived the clear and the next edit re-persisted them --
/// the clear "took effect only after a reload".
pub fn reset_after_storage_clear(doc: &Document) {
    element::<HtmlSelectElement>(doc, "chain-profile").set_value("Mainnet");
    set_applied_profile("Mainnet");
    // A pending profile gate (opened before the clear) describes a
    // switch the cleared storage no longer motivates: it dissolves
    // here, not at the next edit's re-decision.
    take_pending_profile();
    hide_profile_gate(doc);
    reset_all_pages(doc);
}
