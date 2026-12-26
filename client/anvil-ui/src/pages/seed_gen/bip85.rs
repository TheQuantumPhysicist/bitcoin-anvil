//! The BIP 85 tab: deterministic child secrets from the loaded
//! session's master key, through the engine's five doors (mnemonic,
//! hex, WIF, extended key, base64 password). The child output renders
//! masked with the standard reveal control and dies with the session;
//! a second derive REPLACES the output (the slot holds one child, the
//! newest). The warning card is PERSISTENT: it renders on the tab
//! with and without a session. Nothing here ever changes the active
//! seed.

use crate::dom::{element, listen};
use crate::pages::{ClassifiedRefusal, run_classified, text_of};
use anvil_wasm::error::WasmError;
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_wasm::seed::bip85::{Bip85App, InvalidParameter, resolve_parameters};
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlInputElement};

pub fn wire(doc: &Document) {
    // The app's change re-renders the parameters (and kills any child
    // output -- it belonged to the previous application).
    let doc_handle = doc.clone();
    listen(
        &element::<web_sys::HtmlSelectElement>(doc, "seed-bip85-app"),
        "change",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            clear_output(&doc);
        },
    );
    let doc_handle = doc.clone();
    listen(
        &element::<web_sys::HtmlSelectElement>(doc, "seed-bip85-words"),
        "change",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            clear_output(&doc);
        },
    );
    for id in [
        "seed-bip85-bytes",
        "seed-bip85-password-length",
        "seed-bip85-index",
    ] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "input",
            move |_: web_sys::Event| clear_output(&doc_handle),
        );
    }
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-bip85-derive"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            derive_child(&doc);
        },
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-bip85-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let field = element::<HtmlInputElement>(&doc, "seed-bip85-output");
            let reveal = field.type_() == "password";
            field.set_type(if reveal { "text" } else { "password" });
            element::<HtmlButtonElement>(&doc, "seed-bip85-reveal")
                .set_text_content(Some(if reveal { "Hide" } else { "Reveal" }));
        },
    );
}

/// The tab's sync pass: the app's parameter fields' swap, the live
/// path line, and the derive button's gate. The derive runs only on a
/// loaded session (a valid mnemonic; no confirmation gate).
pub fn sync(doc: &Document) {
    let app = text_of(doc, "seed-bip85-app");
    element::<HtmlElement>(doc, "seed-bip85-words-field").set_hidden(app != "mnemonic");
    element::<HtmlElement>(doc, "seed-bip85-bytes-field").set_hidden(app != "hex");
    element::<HtmlElement>(doc, "seed-bip85-password-length-field").set_hidden(app != "base64");
    element::<HtmlInputElement>(doc, "seed-bip85-path").set_value(&resolved_path(doc));
    element::<HtmlButtonElement>(doc, "seed-bip85-derive").set_disabled(!super::session_live(doc));
}

fn parameters(doc: &Document) -> Result<(Bip85App, u32), ClassifiedRefusal> {
    resolve_parameters(
        &text_of(doc, "seed-bip85-app"),
        &text_of(doc, "seed-bip85-index"),
        &text_of(doc, "seed-bip85-words"),
        &text_of(doc, "seed-bip85-bytes"),
        &text_of(doc, "seed-bip85-password-length"),
    )
    .map_err(|invalid| {
        let (field, corrective) = match invalid {
            InvalidParameter::Index => (
                "seed-bip85-index",
                "Enter a valid index from 0 to 2147483647.",
            ),
            InvalidParameter::Application => ("seed-bip85-app", "Choose a BIP 85 application."),
            InvalidParameter::Words => ("seed-bip85-words", "Choose a valid mnemonic word count."),
            InvalidParameter::Bytes => ("seed-bip85-bytes", "Enter a byte count from 16 to 64."),
            InvalidParameter::PasswordLength => (
                "seed-bip85-password-length",
                "Enter a password length from 20 to 86.",
            ),
        };
        ClassifiedRefusal {
            field,
            corrective,
            error: WasmError::msg("Invalid BIP 85 parameter."),
        }
    })
}

fn resolved_path(doc: &Document) -> String {
    match parameters(doc) {
        Ok((app, index)) => anvil_wasm::seed::bip85::bip85_preview_path(app, index),
        Err(refusal) => refusal.corrective.to_owned(),
    }
}

/// Renders the tab for the session's facts: the controls or nothing
/// (the shared empty state is the sync pass's fact). The warning card
/// is persistent and renders in both.
pub fn refresh(doc: &Document, live: bool) {
    element::<HtmlElement>(doc, "seed-bip85-controls").set_hidden(!live);
    if !live {
        clear_output(doc);
    }
}

/// The child slot's clear: the output goes empty and masked, the
/// reveal's label rests (a fresh or replaced child renders masked).
pub fn clear_output(doc: &Document) {
    element::<HtmlElement>(doc, "seed-bip85-out-block").set_hidden(true);
    let field = element::<HtmlInputElement>(doc, "seed-bip85-output");
    field.set_type("password");
    field.set_value("");
    element::<HtmlButtonElement>(doc, "seed-bip85-reveal").set_text_content(Some("Reveal"));
}

/// The derive: the master key from the session's words and applied
/// passphrase (the root xprv), then the chosen application's door. The
/// output slot replaces (a second derive rewrites it, newest wins).
fn derive_child(doc: &Document) {
    if !super::session_live(doc) {
        return;
    }
    run_classified(doc, "seed-gen", |doc| {
        let (value, label, path) = derive_child_value(doc)?;
        render_child(doc, &value, &label, &path);
        Ok(child_report(&path, &label))
    });
}

/// The passphrase apply's re-derive: the child replaces at the SAME
/// application parameters under the new passphrase (the slot holds
/// one, the newest). A failure renders loudly; a success re-renders
/// the slot without popping the derive's report again.
pub fn re_derive(doc: &Document) -> Result<(), ClassifiedRefusal> {
    let (value, label, path) = derive_child_value(doc)?;
    render_child(doc, &value, &label, &path);
    Ok(())
}

/// The slot's render: the masked output, the label, the reveal's
/// resting state, and the engine's authoritative path line.
fn render_child(doc: &Document, value: &str, label: &str, path: &str) {
    element::<HtmlInputElement>(doc, "seed-bip85-path").set_value(path);
    let field = element::<HtmlInputElement>(doc, "seed-bip85-output");
    field.set_type("password");
    field.set_value(value);
    element::<HtmlElement>(doc, "seed-bip85-out-name").set_text_content(Some(label));
    element::<HtmlButtonElement>(doc, "seed-bip85-reveal").set_text_content(Some("Reveal"));
    element::<HtmlElement>(doc, "seed-bip85-out-block").set_hidden(false);
}

/// The child derivation over the fields' parameters: the value, its
/// label, and the engine's own path spelling.
fn derive_child_value(doc: &Document) -> Result<(String, String, String), ClassifiedRefusal> {
    let (app, index) = parameters(doc)?;
    let session = super::session_view_at(doc, &["m"])?;
    let master = &session
        .chain_paths
        .first()
        .expect("the master path derives")
        .xprv;
    let (value, label, path) = match app {
        Bip85App::Mnemonic { words } => {
            let child = anvil_wasm::seed::bip85::bip85_mnemonic_typed(master, words, index)
                .map_err(super::seed_refusal)?;
            (
                child.words.join(" "),
                format!("Derived mnemonic ({} words)", child.words.len()),
                child.path,
            )
        }
        Bip85App::Hex { num_bytes: bytes } => {
            let child = anvil_wasm::seed::bip85::bip85_hex_typed(master, bytes, index)
                .map_err(super::seed_refusal)?;
            (
                child.hex,
                format!("Derived hex ({bytes} bytes)"),
                child.path,
            )
        }
        Bip85App::Wif => {
            let child = anvil_wasm::seed::bip85::bip85_wif_typed(master, index)
                .map_err(super::seed_refusal)?;
            (child.wif, "Derived WIF private key".to_owned(), child.path)
        }
        Bip85App::Xprv => {
            let child = anvil_wasm::seed::bip85::bip85_xprv_typed(master, index)
                .map_err(super::seed_refusal)?;
            (
                child.xprv,
                "Derived extended private key (xprv)".to_owned(),
                child.path,
            )
        }
        Bip85App::Base64 { pwd_len: length } => {
            let child = anvil_wasm::seed::bip85::bip85_base64_typed(master, length, index)
                .map_err(super::seed_refusal)?;
            (
                child.password,
                format!("Derived base64 password ({length} characters)"),
                child.path,
            )
        }
    };
    // The engine's own path is the authoritative spelling; the
    // render takes it (it agrees with the composed preview).
    Ok((value, label, path))
}

/// The derive's report: facts only (D-1-1) -- what was derived, at
/// what path, what it is, and what it is not (it is not the parent).
fn child_report(path: &str, label: &str) -> InspectionReport {
    InspectionReport {
        heading: "Deterministic child secrets".to_owned(),
        badge: Badge::new(BadgeKind::Decoded, "Derived"),
        rows: vec![
            Row::text("Application", label.to_owned()),
            Row::text("Child path", path.to_owned()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: format!("Derived a BIP 85 child at {path}."),
            reason: "BIP 85 derives the child from the master key at m/83696968', with the application's number and the index in the path. The child is a full, independent secret."
                .to_owned(),
            evidence: vec![
                "The output renders masked above; a second derive replaces it.".to_owned(),
                "Nothing here changes the active seed: the root keys and the fingerprint on the other tabs are unchanged.".to_owned(),
            ],
            next_action: "Store the child with its own backup; it cannot be recovered from this page without the parent seed and passphrase.".to_owned(),
        },
    }
}
