//! Card 2, Seed tools: a four-tab workbench over the engine's
//! seed doors. THE TABS ARE VIEWS OF ONE SEED CONTEXT, NOT STEPS: the
//! moment a valid mnemonic exists (generated or imported) every tab
//! derives from it at the field's own passphrase (empty by default)
//! and the chain profile -- no tab waits on a confirmation. The Seed
//! tab = the two-step flow: STEP 1 fills the one words field in any
//! way (the generate draw, the typed phrase, the entropy paste, the
//! QR), STEP 2 shows the views about what's filled. The passphrase
//! applies LIVE: every keystroke re-derives every rendered artifact
//! (the parameters stay, the values replace) and updates the strip.
//! The context strip beneath the tabs carries the non-secret facts
//! (count, passphrase Empty/Set, network, master fingerprint) on
//! every view, and one shared empty state renders while no valid
//! mnemonic is loaded. The page's state lives in the DOM itself;
//! every outcome renders as a layered verdict (D-2-5).
//!
//! The words render password-style (D-1-6) and are absent from the
//! persistence table -- a refresh lands back at the empty state,
//! with the observation transcript restored: it records coin faces
//! and dice throws, no key material, so it is not a secret (D-2-9).
//! The strip's facts are likewise non-secret and re-rendered from
//! the live DOM state, never persisted; the passphrase field is a
//! secret input the persistence layer structurally excludes.

mod bip85;
mod derivation;
mod entry;
mod qr;
mod root_keys;
mod tabs;

use super::{ClassifiedRefusal, chain_profile_id, fail, on_submit_and_click, text_of};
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

pub fn wire(doc: &Document) {
    // Password inputs strip line breaks before the input event fires.
    for id in ["seed-passphrase", "seed-qr-import-payload"] {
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
            super::re_mask_all_reveals(&doc);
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
        // The generate runs ONLY from the button's own press or when
        // there are no words to lose. The state attribute the old
        // machine drove is gone, so Enter in any filled field (the
        // passphrase, the words, the QR paste) must never replace the
        // user's words with a fresh draw.
        // The submitter discriminates the button's press from the
        // Enter key: a click submit carries the button; Enter in ANY
        // field submits with no submitter, and must never replace
        // the user's words with a fresh draw.
        let from_button = web_sys::window()
            .map(|window| {
                window
                    .event()
                    .dyn_ref::<web_sys::SubmitEvent>()
                    .and_then(|event| event.submitter())
                    .is_some()
            })
            .unwrap_or(false);
        if current_words(doc).is_none() || from_button {
            entry::generate(doc);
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
                // The passphrase field applies LIVE (the user's
                // order): every keystroke re-derives the session's
                // keys, the fingerprint included. This runs AFTER the
                // invalidation's reset, so the fresh report the apply
                // renders stays visible. No apply button; the
                // primary's machine never shows it.
                let edited_passphrase = raw
                    .target()
                    .and_then(|node| node.dyn_ref::<web_sys::Element>().cloned())
                    .and_then(|node| node.get_attribute("id"))
                    .is_some_and(|id| id == "seed-passphrase");
                if raw.type_() == "input" && edited_passphrase {
                    apply_passphrase(&doc_handle);
                }
            }
        });
    }
    sync(doc);
}

/// Re-derives every derived visibility from the DOM facts: the Seed
/// tab's stage swap and primary button, the shared empty states, the
/// derivation stage's gate, the strip, and the other tabs' surfaces.
fn sync(doc: &Document) {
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

/// Re-masks every revealed secret on the page: the words field, the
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
    // The words field (the one display) re-masks like the rest --
    // UNLESS the user is editing it right now: the reveal exists so
    // the words can be checked against paper, and blinding the
    // field under a live caret defeats it. A leave (the navigation,
    // the tab switch, the visibility loss) keeps the mask rule.
    let words_field: web_sys::Element =
        element::<HtmlInputElement>(doc, "seed-import-words").into();
    let editing_now = doc
        .active_element()
        .is_some_and(|focused| focused == words_field);
    if !editing_now {
        element::<HtmlInputElement>(doc, "seed-import-words").set_type("password");
        element::<HtmlButtonElement>(doc, "seed-reveal").set_text_content(Some("Reveal mnemonic"));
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
/// state (D-2-9).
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
        element::<HtmlElement>(doc, "seed-context-passphrase").set_text_content(Some("Empty"));
        element::<HtmlElement>(doc, "seed-context-passphrase-fact").set_hidden(true);
        element::<HtmlElement>(doc, "seed-context-fingerprint-fact").set_hidden(true);
    }
    let has_secrets = [
        "seed-hex-paste",
        "seed-import-words",
        "seed-qr-import-payload",
        "seed-qr-import-file",
        "seed-passphrase",
    ]
    .iter()
    .any(|id| !super::raw_input(doc, id).is_empty());
    element::<HtmlButtonElement>(doc, "seed-clear-session").set_hidden(!has_secrets);
    root_keys::refresh(doc, view.as_ref());
    bip85::refresh(doc, live);
    derivation::sync(doc);
}

/// The strip's controls: [Edit] jumps to the Seed tab's passphrase
/// editor (the tab, then the field).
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

pub fn disarm_clear(doc: &Document) {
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

/// The stages below the words reset: every derived artifact clears,
/// the copy/reveal claims reset, and the draw's entropy reveal dies
/// with the words it belonged to. The passphrase field survives: it
/// is the user's passphrase choice, not a fact of the words (D-2-6
/// preserves the entered data).
fn reset_downstream(doc: &Document) {
    disarm_clear(doc);
    element::<HtmlElement>(doc, "seed-words-stage").set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-reveal").set_text_content(Some("Reveal mnemonic"));
    element::<HtmlButtonElement>(doc, "seed-words-copy").set_text_content(Some("Copy words"));
    entry::clear_entropy_reveal(doc);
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
    bip85::clear_output(doc);
    derivation::clear_derive_artifacts(doc);
}

/// The LIVE apply (no button): the field's own value IS the
/// passphrase, and every keystroke re-derives every rendered
/// artifact (the derivation rows and the BIP 85 child -- the
/// parameters stay, the values replace).
///
/// Each keystroke invalidates the stale derived artifacts first:
/// the derived keys and the BIP 85 child re-derive, the key sent to
/// the Sign page's session carry died with the old passphrase (the
/// carry clears), and every reveal indicator re-masks (the export
/// views and the copied-state indicators go back behind their
/// masks), except the words field while it holds the caret.
fn apply_passphrase(doc: &Document) {
    // Typing IS the commit (the user's order: no apply button; the
    // fingerprint and every derived artifact update per keystroke).
    // The field is the one passphrase truth; the mirror field is
    // gone. A no-op input (an edit that changes nothing) still
    // re-derives: the keystroke's own cost, the simple truth.
    if let Err(refusal) = re_derive_artifacts(doc) {
        fail(
            doc,
            "seed-gen",
            refusal.field,
            refusal.corrective,
            &refusal.error,
        );
    }
    sync(doc);
}

/// The apply's re-derive: only the artifacts the page currently
/// renders replace (nothing appears that the user had not derived).
/// The keys surface = the single-chain keys block OR the all-kinds
/// table (the default preset keeps the block hidden BY DESIGN; its
/// table is the derive's output and re-derives per keystroke too).
fn re_derive_artifacts(doc: &Document) -> Result<(), ClassifiedRefusal> {
    let keys = !element::<HtmlElement>(doc, "seed-keys").hidden();
    let kinds = element::<HtmlElement>(doc, "seed-addresses").child_element_count() > 0;
    let child = !element::<HtmlElement>(doc, "seed-bip85-out-block").hidden();
    invalidate_wallet_outputs(doc);
    if keys || kinds {
        // Restart at one address (or the table's first page). Show
        // more pages only the new wallet.
        derivation::derive_view(doc)?;
    }
    if child {
        bip85::re_derive(doc)?;
    }
    Ok(())
}

// --- shared reads and mappings --------------------------------------------------

/// The words the page currently holds: the one words field's text.
fn current_words(doc: &Document) -> Option<Vec<String>> {
    // The ONE words field (the user's order: the generate and the
    // import fill the same input) is the only source.
    let mut words: Vec<String> = import_words(doc)
        .into_iter()
        .filter(|w| !w.is_empty())
        .collect();
    // The entropy paste: the field holds raw BIP 39 entropy (one hex
    // token of a spec length), not words. It maps through the
    // engine's own mapping to its words (the checksum rides the
    // mapping), so every reader downstream sees a normal mnemonic. A
    // token the door refuses stays as-is: the checksum gate renders
    // the honest refusal for it.
    if words.len() == 1
        && !words[0].is_empty()
        && words[0].chars().all(|c| c.is_ascii_hexdigit())
        && words[0].len() % 2 == 0
        && let Ok(derived) = anvil_wasm::seed::mnemonic_from_entropy_hex_typed(&words[0])
    {
        words = derived.words;
    }
    (!words.is_empty()).then_some(words)
}

fn import_words(doc: &Document) -> Vec<String> {
    text_of(doc, "seed-import-words")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// The APPLIED passphrase: the live `seed-passphrase` field's value
/// once an Apply has committed it (the field is structurally
/// excluded from the persistence table, so it never stores). Empty
/// means no passphrase is applied.
fn passphrase_of(doc: &Document) -> Option<String> {
    let passphrase = super::raw_input(doc, "seed-passphrase");
    (!passphrase.is_empty()).then_some(passphrase)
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
        SeedRefusal::EntropyShape { detail: _ } => (
            "seed-import-words",
            "Paste the entropy as hex (0-9, a-f, A-F, an even count) at a BIP 39 length of 16, 20, 24, 28 or 32 bytes, or enter the words instead.",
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
