//! Card 3, New Address: two entry modes over the engine's key doors,
//! both deriving from SUPPLIED material (generation is the Seed
//! Generation page's job; this page derives and says so).
//!
//! - "Public key (hex)": the address forms of one supplied public key
//!   (the page's original flow).
//! - "Extended key": an xprv (password-style, D-1-6) or an xpub (plain)
//!   parsed live into an honest scope verdict -- kind, depth, the key's
//!   own fingerprint, the master's only when the key IS the master, and
//!   the provenance sentence (BIP 32 does not encode the path) -- then
//!   relative child derivation: any path from an xprv, non-hardened
//!   only from an xpub (the hardened refusal IS the security boundary's
//!   sentence). A leaf page renders with the seed workbench's address
//!   row and pagination patterns (D-2-10); an account node renders its
//!   keys and a note, like the seed page's account-level paths.
//!
//! The page's state lives in the DOM itself; one primary button follows
//! the entry mode's frontier (D-2-7), and the derived child xprv is the
//! one SECRET field: rendered masked, re-masked on navigation and on
//! the tab hiding (the round-17 rule), and structurally absent from
//! persistence (D-2-9).

use super::{
    ClassifiedRefusal, chain_profile_id, next_state, on_submit_and_click, run_classified, state_of,
    text_of, u64_of,
};
use crate::dom::{element, listen, result_panel};
use crate::report_view::{render, render_error};
use anvil_wasm::error::WasmError;
use anvil_wasm::key::{XkeyAddressKind, XkeyKind, XkeyRefusal, XkeyView};
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlInputElement};

/// One "Show more addresses" click: the door's page cap (the seed
/// workbench's rule).
const PAGE_COUNT: u32 = 20;

/// The largest non-hardened index BIP 32 allows.
const INDEX_MAX: u64 = 2_147_483_647;

pub fn wire(doc: &Document) {
    // Entry mode: a switch resets the page's state machine (the shared
    // invalidation rides the change event); the sync pass re-derives
    // the visibilities and the primary button from the mode.
    for id in ["new-address-mode-pubkey", "new-address-mode-xkey"] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "change",
            move |_: web_sys::Event| {
                let doc = doc_handle.clone();
                sync_entry(&doc);
            },
        );
    }
    // The extended key parses live as it is typed (the seed import's
    // pattern): the verdict lives in the block's own slot, so the
    // shared invalidation's panel hiding cannot eat it. An edit also
    // clears everything derived from the previous key.
    for id in ["new-xprv", "new-xpub"] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "input",
            move |_: web_sys::Event| {
                let doc = doc_handle.clone();
                clear_derive_artifacts(&doc);
                render_parse_verdict(&doc);
            },
        );
    }
    // Path, kind, and index edits invalidate the derived child.
    for id in ["xkey-path", "xkey-start-index"] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "input",
            move |_: web_sys::Event| clear_derive_artifacts(&doc_handle),
        );
    }
    let doc_handle = doc.clone();
    listen(
        &element::<web_sys::HtmlSelectElement>(doc, "xkey-kind"),
        "change",
        move |_: web_sys::Event| clear_derive_artifacts(&doc_handle),
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "xkey-more"),
        "click",
        move |_: web_sys::Event| paginate(&doc_handle),
    );
    wire_reveal_child_xprv(doc);
    // The tab losing visibility re-masks the revealed child xprv (the
    // seed page's rule: the mask is the safe default).
    let doc_handle = doc.clone();
    let target: web_sys::EventTarget = doc.clone().into();
    listen(&target, "visibilitychange", move |_: web_sys::Event| {
        let doc = doc_handle.clone();
        if doc.hidden() {
            re_mask_secrets(&doc);
            super::re_mask_all_reveals(&doc);
        }
    });
    on_submit_and_click(doc, "new-address", move |doc| {
        match state_of(doc, "new-address").as_str() {
            "derived" => {
                // The derived address travels to the Verify page: the
                // verification references what was derived, not the key.
                let address = text_of(doc, "new-address-derived");
                if !address.is_empty() {
                    super::carry_typed(doc, "verify", "verify-data", &address, Some("Address"));
                }
            }
            _ => {
                if xkey_mode(doc) {
                    derive_child(doc);
                } else {
                    derive_pubkey(doc);
                }
            }
        }
    });
}

/// Registers the sync pass; super::wire_all calls this AFTER the
/// shared invalidation, so every edit event re-derives the entry
/// visibilities and the primary button from the DOM facts once the
/// invalidation has done its hiding.
pub fn wire_sync(doc: &Document) {
    let target: web_sys::EventTarget = doc.clone().into();
    for event in ["input", "change"] {
        let doc_handle = doc.clone();
        listen(&target, event, move |_: web_sys::Event| {
            sync_entry(&doc_handle);
        });
    }
    sync_entry(doc);
}

// --- the entry mode and the live parse ---------------------------------------

/// Whether the extended-key entry mode is active.
fn xkey_mode(doc: &Document) -> bool {
    element::<HtmlInputElement>(doc, "new-address-mode-xkey").checked()
}

/// The entry's shape: which key field holds text, and its parse. The
/// xprv and xpub fields are separate (one secret, one public), so the
/// page derives from exactly one; both filled is a refusal, not a
/// guess.
enum Entry {
    /// Neither field holds text.
    Empty,
    /// Both fields hold text: the page derives from one key.
    Both,
    /// The xprv field's parse (private material expected).
    Xprv(Result<XkeyView, XkeyRefusal>),
    /// The xpub field's parse (public material expected).
    Xpub(Result<XkeyView, XkeyRefusal>),
}

/// Reads the entry block's current shape.
fn entry_of(doc: &Document) -> Entry {
    let profile = match anvil_wasm::profile::parse_profile(&chain_profile_id(doc)) {
        Ok(profile) => profile,
        // The profile select's own refusal is the header's business; an
        // unreadable profile leaves nothing to parse against.
        Err(_) => return Entry::Empty,
    };
    let xprv = text_of(doc, "new-xprv");
    let xpub = text_of(doc, "new-xpub");
    match (!xprv.is_empty(), !xpub.is_empty()) {
        (false, false) => Entry::Empty,
        (true, true) => Entry::Both,
        (true, false) => Entry::Xprv(anvil_wasm::key::key_xkey_inspect_typed(&xprv, profile)),
        (false, true) => Entry::Xpub(anvil_wasm::key::key_xkey_inspect_typed(&xpub, profile)),
    }
}

/// Whether the entry parses into a usable key, and whether that key is
/// public (watch-only). The xpub field accepts PUBLIC material only:
/// an extended PRIVATE key pasted there (the published pair's common
/// mistake) parses but is not a usable entry, and the verdict names
/// the mistake (the round-19 secret-persistence finding).
fn entry_state(doc: &Document) -> (bool, bool) {
    match entry_of(doc) {
        Entry::Empty => (false, false),
        Entry::Both => (false, false),
        Entry::Xprv(Ok(_)) => (true, false),
        Entry::Xpub(Ok(view)) => match view.key {
            XkeyKind::Public { pubkey_hex: _ } => (true, true),
            XkeyKind::Private => (false, false),
        },
        Entry::Xprv(Err(_)) | Entry::Xpub(Err(_)) => (false, false),
    }
}

/// Re-derives the entry visibilities and the primary button from the
/// DOM facts: the mode's block swap, the live parse's derive stage and
/// watch-only note, and the button's state, label, and gate.
fn sync_entry(doc: &Document) {
    let extended = xkey_mode(doc);
    element::<HtmlElement>(doc, "new-pubkey-field").set_hidden(extended);
    element::<HtmlElement>(doc, "xkey-entry").set_hidden(!extended);
    let (state, label, disabled) = if !extended {
        ("empty", "Derive addresses", false)
    } else {
        let (parsed, watch_only) = entry_state(doc);
        element::<HtmlElement>(doc, "xkey-derive-stage").set_hidden(!parsed);
        element::<HtmlElement>(doc, "xkey-watch-note").set_hidden(!watch_only);
        if parsed {
            ("derive", "Derive child keys", false)
        } else {
            ("empty", "Derive child keys", true)
        }
    };
    let button = element::<HtmlButtonElement>(doc, "new-address-action");
    button.set_disabled(disabled);
    button.set_text_content(Some(label));
    button.set_attribute("data-state", state).ok();
}

/// The live parse verdict (D-2-5): the key's honest scope, or the
/// refusal named by its class. The verdict never echoes the key.
fn render_parse_verdict(doc: &Document) {
    let slot = element::<HtmlElement>(doc, "new-xkey-verdict");
    match entry_of(doc) {
        Entry::Empty => {
            slot.set_text_content(None);
            slot.set_hidden(true);
        }
        Entry::Both => {
            slot.set_class_name("fill-report");
            render(&slot, &both_filled_report());
        }
        Entry::Xprv(Ok(view)) => {
            slot.set_class_name("fill-report");
            render(&slot, &anvil_wasm::key::key_xkey_report(&view));
        }
        Entry::Xpub(Ok(view)) => {
            slot.set_class_name("fill-report");
            render(
                &slot,
                &match view.key {
                    XkeyKind::Public { pubkey_hex: _ } => anvil_wasm::key::key_xkey_report(&view),
                    XkeyKind::Private => private_in_xpub_report(),
                },
            );
        }
        Entry::Xprv(Err(refusal)) | Entry::Xpub(Err(refusal)) => {
            slot.set_class_name("fill-report");
            render(&slot, &parse_refusal_report(&refusal));
        }
    }
}

/// The both-filled refusal: the page derives from one key.
fn both_filled_report() -> InspectionReport {
    InspectionReport {
        heading: "Extended key".into(),
        badge: Badge::new(BadgeKind::Rejected, "Two keys entered"),
        rows: vec![Row::text(
            "Fields",
            "the xprv and the xpub field both hold text",
        )],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "Enter one key: the page derives from either an xprv or an xpub, never both."
                .into(),
            reason: "The two fields are two different entries; deriving would have to pick one, and the page does not guess.".into(),
            evidence: vec![],
            next_action: "Clear the field you do not want to derive from.".into(),
        },
    }
}

/// The parse refusal as the slot's report: the class names the fix
/// (D-2-6), and nothing echoes the key.
fn parse_refusal_report(refusal: &XkeyRefusal) -> InspectionReport {
    let (conclusion, next_action) = match refusal {
        XkeyRefusal::NetworkMismatch { detail: _ } => (
            "The extended key belongs to another chain.".to_string(),
            "Select the chain the key's version bytes name, or supply a key for the selected chain.".to_string(),
        ),
        XkeyRefusal::KeyUnreadable { detail: _ }
        | XkeyRefusal::PathShape { path: _, detail: _ }
        | XkeyRefusal::DepthBeyondLimit { detail: _ }
        | XkeyRefusal::DerivationFailed { detail: _ }
        | XkeyRefusal::PaginationCount { count: _ }
        | XkeyRefusal::PageIndexRange {
            start_index: _,
            detail: _,
        }
        | XkeyRefusal::HardenedFromPublic { path: _ } => (
            "The text is not a valid extended key.".to_string(),
            "Re-enter the key: the base58check encoding, the 78-byte payload, or the key bytes failed.".to_string(),
        ),
    };
    InspectionReport {
        heading: "Extended key".into(),
        badge: Badge::new(BadgeKind::Rejected, "Not a valid extended key"),
        rows: vec![Row::text("Refusal", refusal.to_string())],
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason: refusal.detail(),
            evidence: vec![],
            next_action,
        },
    }
}

/// The xprv-into-xpub refusal (the round-19 secret-persistence
/// finding): the xpub field holds an extended PRIVATE key. The
/// verdict names the mistake and the two right doors for it; the key
/// is never echoed, and the parse boundary in crate::persist prunes
/// the field's storage key, so the paste never saves.
fn private_in_xpub_report() -> InspectionReport {
    InspectionReport {
        heading: "Extended key".into(),
        badge: Badge::new(
            BadgeKind::Rejected,
            "Extended private key in the xpub field",
        ),
        rows: vec![Row::text(
            "Fields",
            "the xpub field holds an xprv: the text parsed as an extended PRIVATE key",
        )],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "This is an extended PRIVATE key, not an xpub.".into(),
            reason: "The key's version bytes name the private form, and the xpub field accepts public material only: nothing pasted here is ever saved.".into(),
            evidence: vec![],
            next_action: "Paste it in the private field above, or use Seed tools to make a fresh wallet.".into(),
        },
    }
}

// --- the derivation -----------------------------------------------------------

/// The pubkey entry's derive: the address forms of one supplied public
/// key (the page's original flow).
fn derive_pubkey(doc: &Document) {
    let pubkey_hex = text_of(doc, "new-pubkey");
    let profile_id = chain_profile_id(doc);
    super::run(
        doc,
        "new-address",
        "new-pubkey",
        "Correct the public key, then derive again.",
        move |doc| {
            let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
            let addresses = anvil_wasm::address::address_from_pubkey_typed(&pubkey_hex, profile)?;
            // The derived address lands in a hidden field so the Verify
            // carry references the derivation's product.
            if let Some(field) = doc.get_element_by_id("new-address-derived") {
                field
                    .dyn_ref::<web_sys::HtmlInputElement>()
                    .expect("the address carry field is an input")
                    .set_value(&addresses.p2pkh);
            }
            next_state(doc, "new-address", "derived", "Verify address");
            Ok(anvil_wasm::address::address_from_pubkey_report(&addresses))
        },
    );
}

/// The extended-key entry's derive: the child at the requested path,
/// the child keys into the masked block, and the first address page
/// when the path ends at a leaf chain.
fn derive_child(doc: &Document) {
    run_classified(doc, "new-address", xkey_derive_view);
}

fn xkey_derive_view(doc: &Document) -> Result<InspectionReport, ClassifiedRefusal> {
    let profile_id = chain_profile_id(doc);
    let profile =
        anvil_wasm::profile::parse_profile(&profile_id).map_err(|error| ClassifiedRefusal {
            error,
            field: "chain-profile",
            corrective: "Check the chain profile, then derive again.",
        })?;
    // The xprv and xpub fields are two entries: exactly one may hold
    // the key to derive from.
    let xprv = text_of(doc, "new-xprv");
    let xpub = text_of(doc, "new-xpub");
    let (xkey, field) = match (!xprv.is_empty(), !xpub.is_empty()) {
        (true, false) => (xprv, "new-xprv"),
        (false, true) => {
            // The xpub field derives from PUBLIC material only: an
            // xprv pasted here (the published pair's common mistake,
            // the round-19 finding) is refused with the mistake's own
            // sentence. The live verdict already shows it; the submit
            // path must not derive around a disabled button.
            let private = match anvil_wasm::key::key_xkey_inspect_typed(&xpub, profile) {
                Ok(view) => match view.key {
                    XkeyKind::Public { pubkey_hex: _ } => false,
                    XkeyKind::Private => true,
                },
                // Unreadable text is the derive seam's own refusal,
                // unchanged; this parse only intercepts the private
                // kind.
                Err(_) => false,
            };
            if private {
                return Err(ClassifiedRefusal {
                    error: WasmError::msg(
                        "The xpub field holds an extended PRIVATE key: the page derives from public material only.",
                    ),
                    field: "new-xpub",
                    corrective: "Paste it in the private field above, or use Seed tools to make a fresh wallet.",
                });
            }
            (xpub, "new-xpub")
        }
        (true, true) => {
            return Err(ClassifiedRefusal {
                error: WasmError::msg(
                    "Both key fields hold text: the page derives from one extended key, not two.",
                ),
                field: "new-xprv",
                corrective: "Clear the field you do not want to derive from, then derive again.",
            });
        }
        (false, false) => {
            return Err(ClassifiedRefusal {
                error: WasmError::msg("No extended key is entered."),
                field: "new-xprv",
                corrective: "Enter an extended key (an xprv or an xpub) first; the verdict opens the derivation stage.",
            });
        }
    };
    let path = text_of(doc, "xkey-path");
    if path.is_empty() {
        return Err(ClassifiedRefusal {
            error: WasmError::msg("No child derivation path was entered."),
            field: "xkey-path",
            corrective: "Enter the path relative to the key, for example 84'/0'/0'/0 or 0/1, then derive again.",
        });
    }
    let kind = xkey_kind_of(doc);
    let start = u64_of(
        doc,
        "xkey-start-index",
        "First address index",
        0..=INDEX_MAX,
    )
    .map_err(|error| ClassifiedRefusal {
        error,
        field: "xkey-start-index",
        corrective: "Enter the first address index as a whole number, then derive again.",
    })?;
    let start = u32::try_from(start).expect("the bounds hold the index below 2^31");
    let derived = anvil_wasm::key::xkey_derive_typed(&xkey, &path, profile, kind, start, 1)
        .map_err(|refusal| xkey_refusal(refusal, field))?;
    render_child_keys(doc, &derived, &path);
    let first = derived.leaves.first();
    if let Some(address) = first.map(|leaf| leaf.address.clone())
        && let Some(carry) = doc
            .get_element_by_id("new-address-derived")
            .and_then(|node| node.dyn_into::<web_sys::HtmlInputElement>().ok())
    {
        carry.set_value(&address);
    }
    next_state(
        doc,
        "new-address",
        "derived",
        if derived.leaves.is_empty() {
            "Done"
        } else {
            "Verify first address"
        },
    );
    Ok(anvil_wasm::key::xkey_derive_report(&derived))
}

/// The select's address kind (the key carries no purpose; the kind is
/// the stated wallet convention).
fn xkey_kind_of(doc: &Document) -> XkeyAddressKind {
    match text_of(doc, "xkey-kind").as_str() {
        "p2pkh" => XkeyAddressKind::P2pkh,
        "p2sh_p2wpkh" => XkeyAddressKind::P2shP2wpkh,
        "p2tr" => XkeyAddressKind::P2tr,
        // The select's own options are the closed set; the default is
        // the native segwit preset the markup ships.
        _ => XkeyAddressKind::P2wpkh,
    }
}

/// Maps the engine's extended-key refusals to their field and
/// corrective sentence (D-2-6): each failure class names its own fix.
fn xkey_refusal(refusal: XkeyRefusal, key_field: &'static str) -> ClassifiedRefusal {
    let (field, corrective) = match &refusal {
        XkeyRefusal::KeyUnreadable { detail: _ } => (
            key_field,
            "Re-enter the extended key: the text is not a valid xprv/xpub (bad base58check, wrong length, or impossible key bytes).",
        ),
        XkeyRefusal::NetworkMismatch { detail: _ } => (
            key_field,
            "This key's version bytes name another chain: select that chain's profile, or supply a key for the selected chain.",
        ),
        XkeyRefusal::PathShape { path: _, detail: _ } => (
            "xkey-path",
            "Enter the path as valid BIP 32 syntax relative to the key (for example 84'/0'/0'/0 or 0/1), then derive again.",
        ),
        XkeyRefusal::HardenedFromPublic { path: _ } => (
            "xkey-path",
            "Derive from the corresponding xprv, or request a path of non-hardened components only (no apostrophes).",
        ),
        XkeyRefusal::DepthBeyondLimit { detail: _ } => (
            "xkey-path",
            "Shorten the path: BIP 32's depth is one byte, 255 steps from the master.",
        ),
        XkeyRefusal::DerivationFailed { detail: _ } => (
            "xkey-path",
            "Check the key and the path; the engine refused the derivation step.",
        ),
        XkeyRefusal::PaginationCount { count: _ } => {
            ("xkey-path", "Show fewer addresses; a page is 1 to 20.")
        }
        XkeyRefusal::PageIndexRange {
            start_index: _,
            detail: _,
        } => (
            "xkey-start-index",
            "Choose a first address index that leaves the page below the 2^31 index limit.",
        ),
    };
    ClassifiedRefusal {
        error: WasmError::from(refusal),
        field,
        corrective,
    }
}

// --- the derived keys' block (the seed workbench's pattern) -------------------

/// Fills the derived child keys: the child xprv masked (fresh results
/// render masked; SECRET, D-1-6), the child xpub visible, each labeled
/// with its exact scope.
fn render_child_keys(doc: &Document, derived: &anvil_wasm::key::XkeyDerive, path: &str) {
    element::<HtmlElement>(doc, "xkey-account-note").set_hidden(!derived.path_ends_hardened);
    let child_xprv = element::<HtmlInputElement>(doc, "xkey-child-xprv");
    child_xprv.set_type("password");
    child_xprv.set_value(derived.child_xprv.as_deref().unwrap_or(""));
    element::<HtmlButtonElement>(doc, "xkey-child-xprv-reveal")
        .set_text_content(Some("Reveal xprv"));
    let private_row = element::<HtmlElement>(doc, "xkey-child-xprv-name");
    private_row.set_text_content(Some(&format!(
        "Child extended private key (xprv), derived along {path}"
    )));
    // An xpub parent has no child xprv: the row is absent, not empty.
    element::<HtmlElement>(doc, "xkey-child-xprv-field").set_hidden(derived.child_xprv.is_none());
    element::<HtmlInputElement>(doc, "xkey-child-xpub").set_value(&derived.child_xpub);
    element::<HtmlElement>(doc, "xkey-child-xpub-name").set_text_content(Some(&format!(
        "Child extended public key (xpub), derived along {path}"
    )));
    element::<HtmlElement>(doc, "xkey-child-xpub-hint")
        .set_text_content(Some(&xpub_scope(derived)));
    element::<HtmlElement>(doc, "xkey-keys").set_hidden(false);
    // The address rows: the one-address page the derive lists.
    let list = element::<HtmlElement>(doc, "xkey-addresses");
    list.set_text_content(None);
    for (position, leaf) in derived.leaves.iter().enumerate() {
        append_leaf(doc, &list, leaf, position + 1);
    }
    element::<HtmlButtonElement>(doc, "xkey-more")
        .set_hidden(derived.path_ends_hardened || derived.leaves.is_empty());
}

/// The child xpub's exposure scope, the seed page's two-scope wording
/// adapted to the relative path: an account node's xpub exposes every
/// chain under it; a chain node's xpub exposes that chain's leaves.
fn xpub_scope(derived: &anvil_wasm::key::XkeyDerive) -> String {
    if derived.path_ends_hardened {
        format!(
            "This xpub exposes every address in every chain under {} (and only those).",
            derived.path
        )
    } else {
        format!(
            "This xpub exposes every address in the chain under {} (and only those).",
            derived.path
        )
    }
}

/// One leaf row: the visible 1-based label, the address, and the
/// protocol index and public key in collapsed evidence (the seed
/// workbench's row pattern, D-2-10).
fn append_leaf(
    doc: &Document,
    list: &HtmlElement,
    leaf: &anvil_wasm::key::XkeyLeaf,
    position: usize,
) {
    let row = crate::dom::el(doc, "div", "seed-address-row");
    row.set_attribute("data-index", &leaf.index.to_string())
        .ok();
    row.append_child(&crate::dom::el_text(
        doc,
        "span",
        "seed-address-label",
        &format!("Address {position}"),
    ))
    .ok();
    row.append_child(&crate::dom::el_text(doc, "code", "mono", &leaf.address))
        .ok();
    let details = crate::dom::el(doc, "details", "seed-address-evidence");
    details
        .append_child(&crate::dom::el_text(doc, "summary", "", "Evidence"))
        .ok();
    details
        .append_child(&crate::dom::el_text(
            doc,
            "p",
            "",
            &format!(
                "Protocol index {} along the chain (protocol indexes count from zero).",
                leaf.index
            ),
        ))
        .ok();
    details
        .append_child(&crate::dom::el_text(
            doc,
            "p",
            "",
            &format!("Public key: {}", leaf.pubkey_hex),
        ))
        .ok();
    row.append_child(&details).ok();
    list.append_child(&row).ok();
}

/// "Show more addresses": the next page of leaves along the same path,
/// read from the same DOM state the derive used (any edit that could
/// stale it already cleared the list and hid this button).
fn paginate(doc: &Document) {
    let panel = result_panel(doc, "new-address");
    let list = element::<HtmlElement>(doc, "xkey-addresses");
    let rows = list
        .query_selector_all(".seed-address-row")
        .expect("the leaf rows query");
    let row_count = rows.length();
    if row_count == 0 {
        return;
    }
    let Some(last_index) = rows
        .get(row_count - 1)
        .and_then(|node| node.dyn_into::<HtmlElement>().ok())
        .and_then(|row| row.get_attribute("data-index"))
        .and_then(|index| index.parse::<u64>().ok())
    else {
        return;
    };
    let (parsed, _) = entry_state(doc);
    if !parsed {
        return;
    }
    let xkey = match entry_of(doc) {
        Entry::Xprv(Ok(_)) => text_of(doc, "new-xprv"),
        Entry::Xpub(Ok(_)) => text_of(doc, "new-xpub"),
        // The parse state above gates this call; these arms cannot
        // fire on the live page.
        Entry::Empty | Entry::Both => return,
        Entry::Xprv(Err(_)) | Entry::Xpub(Err(_)) => return,
    };
    let profile_id = chain_profile_id(doc);
    let Ok(profile) = anvil_wasm::profile::parse_profile(&profile_id) else {
        return;
    };
    let kind = xkey_kind_of(doc);
    let start = last_index + 1;
    match anvil_wasm::key::xkey_derive_typed(
        &xkey,
        &text_of(doc, "xkey-path"),
        profile,
        kind,
        u32::try_from(start).expect("the last index came from the door's own range"),
        PAGE_COUNT,
    ) {
        Ok(page) => {
            let base = usize::try_from(row_count).expect("a NodeList length fits usize");
            for (offset, leaf) in page.leaves.iter().enumerate() {
                append_leaf(doc, &list, leaf, base + offset + 1);
            }
        }
        Err(error) => render_error(
            &panel,
            &WasmError::from(error).detail,
            "Show fewer addresses, or choose a lower first address index.",
            None,
        ),
    }
}

// --- reveals, re-masking, and resets -------------------------------------------

fn wire_reveal_child_xprv(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "xkey-child-xprv-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let field = element::<HtmlInputElement>(&doc, "xkey-child-xprv");
            let reveal = field.type_() == "password";
            field.set_type(if reveal { "text" } else { "password" });
            element::<HtmlButtonElement>(&doc, "xkey-child-xprv-reveal")
                .set_text_content(Some(if reveal { "Hide xprv" } else { "Reveal xprv" }));
        },
    );
}

/// Re-masks the derived child xprv: a revealed secret never survives
/// the navigation or the tab hiding (the round-17 rule). The working
/// session survives: no value or derived result changes, only the
/// reveal drops.
pub fn re_mask_secrets(doc: &Document) {
    let field = element::<HtmlInputElement>(doc, "xkey-child-xprv");
    field.set_type("password");
    element::<HtmlButtonElement>(doc, "xkey-child-xprv-reveal")
        .set_text_content(Some("Reveal xprv"));
}

/// Everything derived from the extended key clears: the child keys'
/// block, the rows, the pagination, the account note, and the verdict
/// slot's stale scope. The entered text stays (D-2-6).
fn clear_derive_artifacts(doc: &Document) {
    element::<HtmlElement>(doc, "xkey-keys").set_hidden(true);
    let child_xprv = element::<HtmlInputElement>(doc, "xkey-child-xprv");
    child_xprv.set_type("password");
    child_xprv.set_value("");
    element::<HtmlButtonElement>(doc, "xkey-child-xprv-reveal")
        .set_text_content(Some("Reveal xprv"));
    element::<HtmlInputElement>(doc, "xkey-child-xpub").set_value("");
    element::<HtmlElement>(doc, "xkey-account-note").set_hidden(true);
    element::<HtmlElement>(doc, "xkey-addresses").set_text_content(None);
    element::<HtmlButtonElement>(doc, "xkey-more").set_hidden(true);
    if let Some(carry) = doc
        .get_element_by_id("new-address-derived")
        .and_then(|node| node.dyn_into::<web_sys::HtmlInputElement>().ok())
    {
        carry.set_value("");
    }
}
