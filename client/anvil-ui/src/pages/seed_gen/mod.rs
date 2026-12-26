//! Card 2, Seed Generation: a four-tab workbench over the engine's
//! seed doors. THE TABS ARE VIEWS OF ONE SEED CONTEXT, NOT STEPS: the
//! moment a valid mnemonic exists (generated or imported) every tab
//! derives from it at the APPLIED passphrase (empty by default) and
//! the chain profile -- no tab waits on a confirmation. The Seed tab
//! keeps the progressive entry stages -- entropy, mnemonic words,
//! passphrase -- and the passphrase applies EXPLICITLY: the editor's
//! draft pair never re-derives per keystroke; the Apply commit swaps
//! the applied value, re-derives every rendered artifact (the
//! parameters stay, the values replace), and raises the amber notice
//! beneath the strip until dismissed. The context strip beneath the
//! tabs carries the non-secret facts (count, passphrase Empty/Set,
//! network, master fingerprint) on every view, and one shared empty
//! state renders while no valid mnemonic is loaded. The page's state
//! lives in the DOM itself; every outcome renders as a layered
//! verdict (D-2-5).
//!
//! Entry has two modes: generate (the workbench) and import an
//! existing mnemonic. The imported words and the generated grid render
//! password-style (D-1-6) and are absent from the persistence table --
//! a refresh lands back at the empty state, with the observation
//! transcript restored: it records coin faces and dice throws, no key
//! material, so it is not a secret (D-2-9). The strip's facts are
//! likewise non-secret and re-rendered from the live DOM state, never
//! persisted; the applied passphrase rides a data-session-carry hidden
//! input that the persistence layer structurally excludes.

mod bip85;
mod derivation;
mod entry;
mod qr;
mod root_keys;
mod tabs;

use super::{ClassifiedRefusal, chain_profile_id, fail, on_submit_and_click, state_of, text_of};
use crate::dom::{element, listen};
use anvil_wasm::error::WasmError;
use anvil_wasm::seed::{SeedRefusal, SeedView};
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlInputElement};

/// The clear-session control's two labels: the resting control and
/// the armed confirmation (the destructive-action rule).
const CLEAR_LABEL: &str = "Clear session";
const ARMED_LABEL: &str = "Really clear? Words, keys and children drop. Click again";

/// The armed state of the clear-session control.
static CLEAR_ARMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The passphrase apply's two labels: the resting control and the
/// armed confirmation (the same destructive-action rule: the apply
/// replaces every key derived so far).
const APPLY_LABEL: &str = "Apply passphrase";
const APPLY_ARMED_LABEL: &str =
    "Really apply? Everything derived so far will be replaced. Click again";

/// The armed state of the passphrase apply.
static APPLY_ARMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The pre-apply warning's arm: the warning strip shows and the
/// primary carries the armed label until the second press. Any
/// passphrase edit disarms (the sync pass).
fn arm_passphrase_apply(doc: &Document) {
    APPLY_ARMED.store(true, std::sync::atomic::Ordering::Relaxed);
    element::<HtmlElement>(doc, "seed-passphrase-apply-warning").set_hidden(false);
    let button = element::<HtmlButtonElement>(doc, "seed-gen-action");
    button.set_text_content(Some(APPLY_ARMED_LABEL));
    button.set_class_name("primary danger-armed");
}

/// The apply arm's restore: the warning strip hides, the resting
/// label returns. Returns whether the control WAS armed; idempotent
/// (the DOM writes only run on a real disarm).
fn disarm_passphrase_apply(doc: &Document) -> bool {
    let was_armed = APPLY_ARMED.swap(false, std::sync::atomic::Ordering::Relaxed);
    if was_armed {
        element::<HtmlElement>(doc, "seed-passphrase-apply-warning").set_hidden(true);
        let button = element::<HtmlButtonElement>(doc, "seed-gen-action");
        button.set_text_content(Some(APPLY_LABEL));
        button.set_class_name("primary");
    }
    was_armed
}

pub fn wire(doc: &Document) {
    // Password inputs strip line breaks before the input event fires.
    for id in [
        "seed-passphrase",
        "seed-passphrase-confirm",
        "seed-qr-import-payload",
    ] {
        let field = element::<HtmlInputElement>(doc, id);
        let doc = doc.clone();
        listen(&field, "paste", move |event: web_sys::Event| {
            // An image-only paste can leave the field unchanged and fire no input event.
            if id == "seed-qr-import-payload" {
                qr::advance_import();
            }
            let text = event
                .dyn_ref::<web_sys::ClipboardEvent>()
                .and_then(web_sys::ClipboardEvent::clipboard_data)
                .and_then(|data| data.get_data("text/plain").ok());
            if id == "seed-qr-import-payload" {
                if text.is_some_and(|payload| {
                    payload.len() <= anvil_wasm::seed::qr::MAX_PASTE_BYTES
                        && !payload.contains(['\r', '\n'])
                }) {
                    return;
                }
                event.prevent_default();
                qr::render_import_refusal(
                    &doc,
                    &format!(
                        "Nothing was pasted. Paste one single-line Seed QR payload of at most {} bytes.",
                        anvil_wasm::seed::qr::MAX_PASTE_BYTES
                    ),
                );
                return;
            }
            let warning = match text {
                Some(text) if !text.contains(['\r', '\n']) => return,
                Some(_) => "Passphrases with line breaks cannot be entered here.",
                None => "The clipboard text could not be checked. Nothing was pasted.",
            };
            event.prevent_default();
            disarm_passphrase_apply(&doc);
            fail(
                &doc,
                "seed-gen",
                id,
                "Enter a single-line passphrase only if that is your exact passphrase.",
                &WasmError::msg(warning),
            );
        });
    }

    // The four tabs' own controls.
    entry::wire(doc);
    root_keys::wire(doc);
    derivation::wire(doc);
    bip85::wire(doc);
    qr::wire(doc);
    // The bar last: its restore re-masks and re-renders the session
    // context over the freshly wired panels.
    tabs::wire(doc);
    // The tab losing visibility re-masks every revealed secret: the
    // mask is the safe default, and a return to a revealed secret
    // invites a shoulder-surfer (the same rule the navigation runs).
    let doc_handle = doc.clone();
    let target: web_sys::EventTarget = doc.clone().into();
    listen(&target, "visibilitychange", move |_: web_sys::Event| {
        let doc = doc_handle.clone();
        if doc.hidden() {
            re_mask_secrets(&doc);
        }
    });
    wire_clear_session(doc);
    wire_strip(doc);
    fill_empty_states(doc);
    // The Seed tab's primary runs the frontier step -- but only when
    // the submit originated there: the form spans the four panels, and
    // Enter inside another tab's field must not run the Seed tab's
    // machine.
    on_submit_and_click(doc, "seed-gen", move |doc| {
        let in_other_panel = tabs::PANEL_IDS.iter().any(|panel| {
            *panel != "seed-panel-seed"
                && doc.active_element().is_some_and(|focused| {
                    focused
                        .closest(&format!("#{panel}"))
                        .map(|hit| hit.is_some())
                        .unwrap_or(false)
                })
        });
        if in_other_panel {
            return;
        }
        match state_of(doc, "seed-gen").as_str() {
            "empty" => entry::generate(doc),
            "apply" => apply_passphrase(doc),
            // The blocked state's gate holds the primary disabled.
            _ => {}
        }
    });
}

/// Registers the sync pass; super::wire_all calls this AFTER the
/// shared invalidation, so every edit event re-derives the empty
/// states, the strip, and the tabs' surfaces from the DOM facts once
/// the invalidation has done its hiding. Only the seed page's own
/// edits run it: another page's keystroke must not trigger the live
/// session's derives.
pub fn wire_sync(doc: &Document) {
    let target: web_sys::EventTarget = doc.clone().into();
    for event in ["input", "change"] {
        let doc_handle = doc.clone();
        listen(&target, event, move |raw: web_sys::Event| {
            let in_seed_page = raw
                .target()
                .and_then(|node| node.dyn_ref::<web_sys::Element>().cloned())
                .and_then(|node| node.closest("#page-seed-gen").ok().flatten())
                .is_some();
            if in_seed_page {
                sync(&doc_handle);
            }
        });
    }
    sync(doc);
}

/// Re-derives every derived visibility from the DOM facts: the Seed
/// tab's stage swap and primary button, the shared empty states, the
/// derivation stage's gate, the strip, and the other tabs' surfaces.
fn sync(doc: &Document) {
    disarm_passphrase_apply(doc);
    entry::sync_entry(doc);
    let live = session_live(doc);
    sync_empty_states(doc, live);
    element::<HtmlElement>(doc, "seed-derive-stage").set_hidden(!live);
    refresh_session(doc);
    bip85::sync(doc);
    qr::sync_qr(doc, live);
}

/// The chain profile changed (D-2-2): the words, the stages, and every
/// derived artifact reset. The form reset has already cleared the
/// controls' values; this clears the session's flag and what is not a
/// control, and settles the workbench back at its entropy stage.
pub fn reset_all(doc: &Document) {
    clear_session(doc);
}

/// Re-masks every revealed secret on the page: the words' grid, the
/// entropy reveal pair, the root keys' cards, the derivation's xprv
/// and account encoding, the per-address WIFs, and the BIP 85 child
/// output all go back behind their password inputs, and the reveal
/// controls' labels reset. The working session survives: no value,
/// stage, or derived result changes, only the reveal drops. Runs on
/// the navigation to any other page, on a tab switch, on the tab
/// losing visibility, and on the page's reset.
pub fn re_mask_secrets(doc: &Document) {
    // The Seed QR is a revealed secret like the rest: the page-leave,
    // tab-switch, and visibility-loss re-mask drops the figure (the
    // variant choice stays; it is not a secret).
    qr::clear_reveal(doc);
    let list = element::<HtmlElement>(doc, "seed-words-grid")
        .query_selector_all("input.seed-word")
        .expect("the word inputs query");
    for node in crate::dom::nodes(&list) {
        if let Some(field) = node.dyn_ref::<HtmlInputElement>() {
            field.set_type("password");
        }
    }
    element::<HtmlButtonElement>(doc, "seed-reveal").set_text_content(Some("Reveal mnemonic"));
    let review = element::<HtmlElement>(doc, "seed-word-review");
    let list = review
        .query_selector_all("input.seed-review-word")
        .expect("the review word inputs query");
    for node in crate::dom::nodes(&list) {
        if let Some(field) = node.dyn_ref::<HtmlInputElement>() {
            field.set_type("password");
        }
    }
    let list = review
        .query_selector_all("button.seed-review-reveal")
        .expect("the review reveal buttons query");
    for node in crate::dom::nodes(&list) {
        if let Some(button) = node.dyn_ref::<HtmlButtonElement>() {
            button.set_text_content(Some("Reveal"));
        }
    }
    for (field_id, button_id, label) in [
        ("seed-entropy-hex", "seed-entropy-reveal", "Reveal entropy"),
        (
            "seed-supplemental-hex",
            "seed-entropy-reveal",
            "Reveal entropy",
        ),
        ("seed-seedhex", "seed-seedhex-reveal", "Reveal seed"),
        ("seed-root-xprv", "seed-root-xprv-reveal", "Reveal xprv"),
        ("seed-xprv", "seed-xprv-reveal", "Reveal xprv"),
        ("seed-encode-priv", "seed-encode-priv-reveal", "Reveal key"),
        (
            "seed-account-enc-priv",
            "seed-account-enc-priv-reveal",
            "Reveal key",
        ),
        ("seed-bip85-output", "seed-bip85-reveal", "Reveal"),
    ] {
        element::<HtmlInputElement>(doc, field_id).set_type("password");
        element::<HtmlButtonElement>(doc, button_id).set_text_content(Some(label));
    }
    let wifs = doc
        .get_element_by_id("seed-addresses")
        .map(|list| {
            list.query_selector_all("input.seed-row-wif")
                .expect("the row WIF inputs query")
        })
        .map(|list| crate::dom::nodes(&list))
        .unwrap_or_default();
    for node in &wifs {
        if let Some(field) = node.dyn_ref::<HtmlInputElement>() {
            field.set_type("password");
        }
    }
    let reveals = doc
        .get_element_by_id("seed-addresses")
        .map(|list| {
            list.query_selector_all("button.seed-row-wif-reveal")
                .expect("the row WIF reveals query")
        })
        .map(|list| crate::dom::nodes(&list))
        .unwrap_or_default();
    for node in &reveals {
        if let Some(button) = node.dyn_ref::<HtmlButtonElement>() {
            button.set_text_content(Some("Reveal WIF"));
        }
    }
}

// --- the session context ------------------------------------------------------

/// Whether a valid mnemonic is loaded: the words (generated grid or
/// import field) present AND their BIP 39 checksum valid. This is the
/// ONLY gate: the moment it holds, every tab derives from the words at
/// the applied passphrase and the chain profile.
fn session_live(doc: &Document) -> bool {
    current_words(doc).is_some_and(|words| anvil_wasm::seed::mnemonic_check_typed(words).valid)
}

/// The session's view over the given paths (the words and the APPLIED
/// passphrase, derived under the current profile). Refusals carry the
/// field and corrective through seed_refusal.
fn session_view_at(doc: &Document, paths: &[&str]) -> Result<SeedView, ClassifiedRefusal> {
    let profile_id = chain_profile_id(doc);
    let profile =
        anvil_wasm::profile::parse_profile(&profile_id).map_err(|error| ClassifiedRefusal {
            error,
            field: "chain-profile",
            corrective: "Check the chain profile, then derive again.",
        })?;
    let words = current_words(doc).ok_or_else(|| ClassifiedRefusal {
        error: WasmError::msg("No mnemonic words are present."),
        field: "seed-import-words",
        corrective: "Generate or enter the mnemonic words first.",
    })?;
    anvil_wasm::seed::derive_from_mnemonic_typed(
        words,
        passphrase_of(doc),
        paths.iter().map(|path| (*path).to_owned()).collect(),
        profile,
    )
    .map_err(seed_refusal)
}

/// Re-renders the session context: the strip's non-secret facts, the
/// Root Keys cards, and the BIP 85 gate. One derive at the master path
/// when a valid mnemonic is loaded; the honest empty facts otherwise.
/// The strip never persists: the facts are re-read from the live DOM
/// state (D-2-9). The amber notice is NOT touched here: it survives
/// the tab switches and the re-renders until dismissed.
fn refresh_session(doc: &Document) {
    element::<HtmlElement>(doc, "seed-context-network")
        .set_text_content(Some(&crate::nav::profile_label(&chain_profile_id(doc))));
    let view = if session_live(doc) {
        session_view_at(doc, &["m"]).ok()
    } else {
        None
    };
    let live = view.is_some();
    if live {
        let words = current_words(doc).map(|words| words.len()).unwrap_or(0);
        element::<HtmlElement>(doc, "seed-context-words")
            .set_text_content(Some(&format!("{words} words")));
        let set = passphrase_of(doc).is_some();
        element::<HtmlElement>(doc, "seed-context-passphrase").set_text_content(Some(if set {
            "Set"
        } else {
            "Empty"
        }));
        element::<HtmlElement>(doc, "seed-context-passphrase-fact").set_hidden(false);
        let fingerprint = view
            .as_ref()
            .expect("live holds the session's view")
            .master_fingerprint_hex
            .clone();
        element::<HtmlElement>(doc, "seed-context-fingerprint")
            .set_text_content(Some(&fingerprint));
        element::<HtmlElement>(doc, "seed-context-fingerprint-fact").set_hidden(false);
    } else {
        element::<HtmlElement>(doc, "seed-context-words")
            .set_text_content(Some("No mnemonic loaded"));
        element::<HtmlElement>(doc, "seed-context-passphrase-fact").set_hidden(true);
        element::<HtmlElement>(doc, "seed-context-fingerprint-fact").set_hidden(true);
    }
    let has_secrets = [
        "seed-hex-paste",
        "seed-import-words",
        "seed-qr-import-payload",
        "seed-qr-import-file",
        "seed-passphrase",
        "seed-passphrase-confirm",
        "seed-passphrase-applied",
    ]
    .iter()
    .any(|id| !super::raw_input(doc, id).is_empty())
        || grid_words(doc).iter().any(|word| !word.is_empty());
    element::<HtmlButtonElement>(doc, "seed-clear-session").set_hidden(!has_secrets);
    root_keys::refresh(doc, view.as_ref());
    bip85::refresh(doc, live);
    derivation::sync(doc);
}

/// The strip's controls: [Edit] jumps to the Seed tab's passphrase
/// editor (the tab, then the field), and the amber notice's Dismiss
/// retires it. The notice itself is only ever shown by the apply.
fn wire_strip(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-passphrase-edit"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            tabs::show(&doc, "seed-panel-seed");
            element::<HtmlInputElement>(&doc, "seed-passphrase")
                .focus()
                .ok();
        },
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-notice-dismiss"),
        "click",
        move |_: web_sys::Event| {
            element::<HtmlElement>(&doc_handle, "seed-passphrase-notice").set_hidden(true);
        },
    );
    // The shared empty states' Seed link: one delegated listener serves
    // the three tabs' anchors (the lines are built once at wire time).
    let doc_handle = doc.clone();
    let target: web_sys::EventTarget = doc.clone().into();
    listen(&target, "click", move |event: web_sys::Event| {
        let hit = event
            .target()
            .and_then(|node| node.dyn_ref::<web_sys::Element>().cloned())
            .and_then(|node| node.closest("a.seed-empty-link").ok().flatten());
        if hit.is_some() {
            event.prevent_default();
            tabs::show(&doc_handle, "seed-panel-seed");
        }
    });
}

/// Builds the shared empty states once at wire time: the Seed tab's
/// own line points at the entry UI below it; the other three tabs'
/// lines point back at the Seed tab through the same link. One builder
/// renders the component, so the copy cannot drift between tabs.
fn fill_empty_states(doc: &Document) {
    element::<HtmlElement>(doc, "seed-seed-empty").set_text_content(Some(
        "No mnemonic loaded. Generate or import a mnemonic below.",
    ));
    for id in ["seed-root-empty", "seed-derive-empty", "seed-bip85-empty"] {
        let shell = element::<HtmlElement>(doc, id);
        shell.set_text_content(Some(
            "No mnemonic loaded. Generate or import a mnemonic on the ",
        ));
        let link = doc
            .create_element("a")
            .expect("an anchor creates")
            .dyn_into::<HtmlElement>()
            .expect("an anchor is an element");
        link.set_class_name("seed-empty-link");
        link.set_attribute("href", "#").ok();
        link.set_text_content(Some("Seed"));
        shell.append_child(&link).ok();
        // The web-sys Text feature is not enabled; the trailing words
        // ride an unstyled inline span (the same rendering as a text
        // node inside the paragraph).
        shell
            .append_child(&crate::dom::el_text(doc, "span", "", " tab."))
            .ok();
    }
}

/// The shared empty states' visibility: they render only while no
/// valid mnemonic is loaded, on all four views alike.
fn sync_empty_states(doc: &Document, live: bool) {
    for id in [
        "seed-seed-empty",
        "seed-root-empty",
        "seed-derive-empty",
        "seed-bip85-empty",
    ] {
        element::<HtmlElement>(doc, id).set_hidden(live);
    }
}

/// The armed clear-session control: the first click arms (the label
/// names the consequence), the second clears; any seed edit disarms.
fn wire_clear_session(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-clear-session"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let button = element::<HtmlButtonElement>(&doc, "seed-clear-session");
            if CLEAR_ARMED.swap(false, std::sync::atomic::Ordering::Relaxed) {
                button.set_text_content(Some(CLEAR_LABEL));
                button.set_class_name("secondary");
                clear_session(&doc);
            } else {
                CLEAR_ARMED.store(true, std::sync::atomic::Ordering::Relaxed);
                button.set_text_content(Some(ARMED_LABEL));
                button.set_class_name("secondary danger-armed");
            }
        },
    );
}

fn disarm_clear(doc: &Document) {
    if !CLEAR_ARMED.swap(false, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let button = element::<HtmlButtonElement>(doc, "seed-clear-session");
    button.set_text_content(Some(CLEAR_LABEL));
    button.set_class_name("secondary");
}

fn invalidate_session_exports(doc: &Document) {
    crate::pages::sign_clear_session_carry(doc);
    re_mask_secrets(doc);
}

/// The session's whole wipe: the words (both sources), the passphrase
/// pair, the confirmed flag, every derived artifact, and the context.
/// The coin and dice transcript stays. Pasted hex may contain private
/// material, so it clears with the session.
fn clear_session(doc: &Document) {
    let slot = element::<HtmlElement>(doc, "seed-import-verdict");
    slot.set_text_content(None);
    slot.set_hidden(true);
    element::<HtmlInputElement>(doc, "seed-hex-paste").set_value("");
    element::<HtmlInputElement>(doc, "seed-import-words").set_value("");
    element::<HtmlInputElement>(doc, "seed-passphrase").set_value("");
    element::<HtmlInputElement>(doc, "seed-passphrase-confirm").set_value("");
    element::<HtmlInputElement>(doc, "seed-passphrase-applied").set_value("");
    reset_downstream(doc);
    sync(doc);
}

// Reveal listeners can retain detached inputs. Empty them while still reachable.
fn clear_secret_rows(container: &HtmlElement) {
    let inputs = container
        .query_selector_all("input")
        .expect("input is a valid selector");
    for index in 0..inputs.length() {
        if let Some(input) = inputs
            .item(index)
            .and_then(|node| node.dyn_into::<HtmlInputElement>().ok())
        {
            input.set_value("");
        }
    }
    container.set_text_content(None);
}

/// The stages below the words reset: the grid dies with its entropy,
/// every derived artifact clears, and the amber notice retires with
/// them (its "recalculated" claim belongs to keys that no longer
/// exist). The passphrase pair survives: the draft and the applied
/// value are the user's passphrase choice, not a fact of the words
/// (D-2-6 preserves the entered data).
fn reset_downstream(doc: &Document) {
    disarm_clear(doc);
    element::<HtmlElement>(doc, "seed-words-stage").set_hidden(true);
    clear_secret_rows(&element::<HtmlElement>(doc, "seed-words-grid"));
    element::<HtmlInputElement>(doc, "seed-recorded").set_checked(false);
    element::<HtmlButtonElement>(doc, "seed-reveal").set_text_content(Some("Reveal mnemonic"));
    entry::clear_entropy_reveal(doc);
    // The import review's rows hold the words too: they die with
    // them, and the offer resets with the verdict it belongs to.
    let review = element::<HtmlElement>(doc, "seed-word-review");
    clear_secret_rows(&review);
    review.set_hidden(true);
    let offer = element::<HtmlButtonElement>(doc, "seed-review-words");
    offer.set_hidden(true);
    offer.set_text_content(Some("Review words"));
    invalidate_word_outputs(doc);
}

// Review edits must preserve the active row and its caret.
fn invalidate_word_outputs(doc: &Document) {
    invalidate_wallet_outputs(doc);
    qr::clear_import(doc);
    refresh_session(doc);
}

fn invalidate_wallet_outputs(doc: &Document) {
    invalidate_session_exports(doc);
    let panel = element::<HtmlElement>(doc, "seed-gen-result");
    panel.set_text_content(None);
    panel.set_hidden(true);
    root_keys::refresh(doc, None);
    element::<HtmlElement>(doc, "seed-context-fingerprint").set_text_content(None);
    element::<HtmlElement>(doc, "seed-passphrase-notice").set_hidden(true);
    bip85::clear_output(doc);
    derivation::clear_derive_artifacts(doc);
}

/// The passphrase editor's Apply commit: the draft pair must agree
/// (or both be empty), the draft becomes the APPLIED passphrase, and
/// an actual change re-derives every rendered artifact (the
/// derivation rows and the BIP 85 child -- the parameters stay, the
/// values replace) and raises the amber notice beneath the strip.
/// The change runs behind the PRE-apply warning's armed confirm:
/// the first press arms (the warning strip shows, the label names
/// the replacement), the second applies. An apply that changes
/// nothing after normalization records the raw draft silently.
///
/// On a real change every stale derived artifact invalidates: the
/// derived keys and the BIP 85 child re-derive, the key sent to the
/// Sign page's session carry died with the old passphrase (the carry
/// clears), and every reveal indicator re-masks (the export views
/// and the copied-state indicators go back behind their masks).
fn apply_passphrase(doc: &Document) {
    if let Some(error) = passphrase_mismatch(doc) {
        fail(
            doc,
            "seed-gen",
            "seed-passphrase-confirm",
            "Enter the same passphrase in both fields, or clear both fields to derive without one.",
            &error,
        );
        return;
    }
    let draft = super::raw_input(doc, "seed-passphrase");
    let previous = super::raw_input(doc, "seed-passphrase-applied");
    let was_armed = disarm_passphrase_apply(doc);
    let changed = anvil_wasm::seed::passphrase_changes_wallet(&previous, &draft);
    if changed && !was_armed {
        arm_passphrase_apply(doc);
        return;
    }
    element::<HtmlInputElement>(doc, "seed-passphrase-applied").set_value(&draft);
    if changed {
        match re_derive_artifacts(doc) {
            Ok(()) => element::<HtmlElement>(doc, "seed-passphrase-notice").set_hidden(false),
            Err(refusal) => fail(
                doc,
                "seed-gen",
                refusal.field,
                refusal.corrective,
                &refusal.error,
            ),
        }
    }
    sync(doc);
}

/// The apply's re-derive: only the artifacts the page currently
/// renders replace (nothing appears that the user had not derived).
fn re_derive_artifacts(doc: &Document) -> Result<(), ClassifiedRefusal> {
    let keys = !element::<HtmlElement>(doc, "seed-keys").hidden();
    let child = !element::<HtmlElement>(doc, "seed-bip85-out-block").hidden();
    invalidate_wallet_outputs(doc);
    if keys {
        // Restart at one address. Show more pages only the new wallet.
        derivation::derive_view(doc)?;
    }
    if child {
        bip85::re_derive(doc)?;
    }
    Ok(())
}

// --- shared reads and mappings --------------------------------------------------

/// The words the page currently holds: the import field's text in
/// import mode, the generated grid's cells otherwise.
fn current_words(doc: &Document) -> Option<Vec<String>> {
    let import_mode = element::<HtmlInputElement>(doc, "seed-mode-import").checked();
    let words: Vec<String> = if import_mode {
        import_words(doc)
    } else {
        grid_words(doc)
    }
    .into_iter()
    .filter(|word| !word.is_empty())
    .collect();
    (!words.is_empty()).then_some(words)
}

fn import_words(doc: &Document) -> Vec<String> {
    text_of(doc, "seed-import-words")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

fn grid_words(doc: &Document) -> Vec<String> {
    let list = element::<HtmlElement>(doc, "seed-words-grid")
        .query_selector_all("input.seed-word")
        .expect("the word inputs query");
    crate::dom::nodes(&list)
        .iter()
        .filter_map(|node| node.dyn_ref::<HtmlInputElement>())
        .map(|input| input.value())
        .collect()
}

/// The APPLIED passphrase: the value the last Apply committed (a
/// data-session-carry hidden input, structurally excluded from the
/// persistence table, empty until a passphrase is applied). The
/// editor's draft pair reads the draft fields instead -- the two are
/// distinct until the apply converges them.
fn passphrase_of(doc: &Document) -> Option<String> {
    let passphrase = super::raw_input(doc, "seed-passphrase-applied");
    (!passphrase.is_empty()).then_some(passphrase)
}

/// The passphrase pair must agree before anything past this stage
/// happens (D-2-6: the refusal focuses the confirmation and preserves
/// both fields).
fn passphrase_mismatch(doc: &Document) -> Option<WasmError> {
    let passphrase = super::raw_input(doc, "seed-passphrase");
    let confirm = super::raw_input(doc, "seed-passphrase-confirm");
    (passphrase != confirm)
        .then(|| WasmError::msg("The passphrase and its confirmation do not match."))
}

/// Maps the engine's seed refusals to their field and corrective
/// sentence (D-2-6): the path refusals name the path shape, the
/// pagination refusals name the index, and the rest cannot fire on a
/// derive whose words the checksum gate passed.
fn seed_refusal(refusal: SeedRefusal) -> ClassifiedRefusal {
    let (field, corrective) = match &refusal {
        SeedRefusal::PathShape { path: _, detail: _ } => (
            "seed-path-custom",
            "Enter the path as a valid BIP 32 path (for example m/84'/0'/0'/0), then derive again. Any depth works; address listing needs a chain whose last component is not hardened.",
        ),
        SeedRefusal::PathPurpose { path: _ } => (
            "seed-path-custom",
            "The path's first component is not a standard purpose (44', 49', 84' or 86'), so no address kind is implied. The keys at the path still derive; pick a leaf chain under a standard purpose to list addresses.",
        ),
        SeedRefusal::PaginationCount { count: _ }
        | SeedRefusal::PageIndexRange {
            start_index: _,
            detail: _,
        } => (
            "seed-start-index",
            "Choose a first address index that leaves the page below the 2^31 index limit.",
        ),
        SeedRefusal::MnemonicUnreadable { detail: _ }
        | SeedRefusal::Strength { provided: _ }
        | SeedRefusal::EntropySource { detail: _ }
        | SeedRefusal::ObservationsUnreadable { detail: _ }
        | SeedRefusal::ObservationOutcome {
            position: _,
            detail: _,
        } => (
            "seed-import-words",
            "Check the mnemonic words, then derive again.",
        ),
        SeedRefusal::HexPasteUnreadable { detail: _ }
        | SeedRefusal::HexPasteTooLong { provided: _ } => (
            "seed-hex-paste",
            "The hex paste must be an even number of hex characters (0-9, a-f, A-F), at most 2048 characters for 1024 bytes; correct the paste, then generate again.",
        ),
        SeedRefusal::Bip85MasterKey { detail: _ } | SeedRefusal::Bip85InvalidKey { detail: _ } => (
            "seed-bip85-app",
            "The BIP 85 apps take the session's master key; reload the mnemonic words, then derive again.",
        ),
        SeedRefusal::Bip85Index { index: _ } => (
            "seed-bip85-index",
            "The BIP 85 index must be a whole number below 2^31 (hardened); correct the index, then derive again.",
        ),
        SeedRefusal::Bip85WordCount { provided: _ } => (
            "seed-bip85-words",
            "The BIP 85 word count must be 12, 15, 18, 21 or 24; choose a legal count, then derive again.",
        ),
        SeedRefusal::Bip85HexLength { provided: _ } => (
            "seed-bip85-bytes",
            "The BIP 85 hex app takes 16 to 64 bytes; choose a length in range, then derive again.",
        ),
        SeedRefusal::Bip85PasswordLength { provided: _ } => (
            "seed-bip85-password-length",
            "The BIP 85 password length must be 20 to 86 characters; choose a length in range, then derive again.",
        ),
        SeedRefusal::Bip48Path { detail: _ } => (
            "seed-bip48-script",
            "Enter the BIP 48 path as m/48'/coin'/account'/script' with the script level 0', 1' or 2', then derive again.",
        ),
    };
    ClassifiedRefusal {
        error: WasmError::from(refusal),
        field,
        corrective,
    }
}

/// Fires a bubbling event on one control, the way a user's edit does
/// (the same shape the persistence layer's restore uses).
fn dispatch(doc: &Document, id: &str, event_type: &str) {
    let node = element::<HtmlElement>(doc, id);
    let init = web_sys::EventInit::new();
    init.set_bubbles(true);
    let event = web_sys::Event::new_with_event_init_dict(event_type, &init)
        .expect("a bubbling event builds");
    node.dispatch_event(&event).ok();
}
