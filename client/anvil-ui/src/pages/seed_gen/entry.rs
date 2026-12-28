//! The Seed tab: the progressive workbench's entry stages. Entropy
//! (the OS draw, the recorded observations, the hex paste), the
//! one words field (the generate fills it, the import types into
//! it), and the passphrase pair.
//! The mixed entropy behind the generated mnemonic renders masked
//! beside it, with the standard reveal control: it is as secret as
//! the mnemonic (D-1-6) and absent from the persistence table.

use super::{dispatch, reset_downstream};
use crate::dom::{element, listen, result_panel};
use crate::pages::text_of;
use crate::report_view::{render, render_error};
use anvil_wasm::error::WasmError;
use anvil_wasm::seed::{CoinOutcome, ObservationEntry};
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlInputElement, HtmlSelectElement};

/// The observation controls: each click appends one token to the
/// transcript (H/T for coin faces, the face for a die roll).
const OBSERVATION_BUTTONS: [(&str, &str); 8] = [
    ("seed-coin-heads", "H"),
    ("seed-coin-tails", "T"),
    ("seed-die-1", "1"),
    ("seed-die-2", "2"),
    ("seed-die-3", "3"),
    ("seed-die-4", "4"),
    ("seed-die-5", "5"),
    ("seed-die-6", "6"),
];

pub fn wire(doc: &Document) {
    // The entropy sources (the transcript, the hex paste, the
    // strength) feed only the NEXT Generate draw: they are inputs to
    // the fill action, not facts of the words already in the field
    // (the user's two-step flow -- the field's words stand until the
    // user replaces or regenerates them). They still disarm the
    // armed clear (any seed edit does; the safe default), and the
    // persistence write and the counts' re-render ride sync.
    for id in ["seed-transcript", "seed-hex-paste"] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "input",
            move |_: web_sys::Event| super::disarm_clear(&doc_handle),
        );
    }
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlSelectElement>(doc, "seed-strength"),
        "change",
        move |_: web_sys::Event| super::disarm_clear(&doc_handle),
    );
    // The observation buttons append one token each and fire the
    // transcript's own input event, so the persistence write, the
    // shared invalidation, and the re-render ride one path.
    for (id, token) in OBSERVATION_BUTTONS {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlButtonElement>(doc, id),
            "click",
            move |_: web_sys::Event| {
                let doc = doc_handle.clone();
                record_observation(&doc, token);
            },
        );
    }
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-obs-clear"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            element::<HtmlInputElement>(&doc, "seed-transcript").set_value("");
            dispatch(&doc, "seed-transcript", "input");
        },
    );
    wire_entropy_reveal(doc);
    wire_words_copy(doc);
    wire_reveal_grid(doc);
    // The words' check runs as they are typed. The verdict
    // lives in the stage's own slot -- the shared invalidation hides
    // the page's result panel on every edit, and it must not eat a
    // live check (the fill panel's slot pattern).
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlInputElement>(doc, "seed-import-words"),
        "input",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            reset_downstream(&doc);
            render_import_verdict(&doc);
        },
    );
}

/// The Seed tab's sync pass: the observation counts and progress
/// stages behind their gates. The words' display and the passphrase
/// editor show the moment the field holds a VALID mnemonic (the
/// generate's draw is valid by construction; the typed phrase checks
/// live) -- the other tabs derive from the same words with no
/// further gate.
pub fn sync_entry(doc: &Document) {
    render_observations(doc);
    // The TWO-STEP flow (the user's order): STEP 1 = the fill, in any
    // way (type, paste, entropy, QR, or the Generate draw) -- the one
    // words field + the generate source, always visible. STEP 2 =
    // the view: once the field holds a VALID mnemonic, the words'
    // display (the copy, the reveal, the draw's entropy) and the
    // passphrase stage show.
    let valid = super::current_words(doc)
        .is_some_and(|words| anvil_wasm::seed::mnemonic_check_typed(words).valid);
    element::<HtmlElement>(doc, "seed-words-stage").set_hidden(!valid);
    element::<HtmlElement>(doc, "seed-passphrase-stage").set_hidden(!valid);
}

// --- stage A: entropy -------------------------------------------------------

/// Appends one observation token and fires the transcript's input
/// event: one path for the persistence write, the invalidation, and
/// the re-render.
fn record_observation(doc: &Document, token: &str) {
    let mut tokens = transcript_tokens(doc);
    tokens.push(token.to_owned());
    element::<HtmlInputElement>(doc, "seed-transcript").set_value(&tokens.join(","));
    dispatch(doc, "seed-transcript", "input");
}

/// The transcript's tokens: H/T for coin faces, 1..=6 for die faces.
/// Anything else in the field is dropped (the tokens only ever come
/// from the observation buttons).
fn transcript_tokens(doc: &Document) -> Vec<String> {
    text_of(doc, "seed-transcript")
        .split(',')
        .map(str::trim)
        .filter(|token| is_observation_token(token))
        .map(str::to_owned)
        .collect()
}

/// Whether the token is one observation. The transcript's text is
/// open-ended input: the pattern absorbs every token that is not one
/// of the six die faces or the two coin faces, which is the design.
#[cfg_attr(
    samlinter,
    expect(
        matches_macro,
        reason = "open-ended input: the transcript's text is not a closed enum; every non-observation token is absorbed by design"
    )
)]
fn is_observation_token(token: &str) -> bool {
    matches!(token, "H" | "T" | "1" | "2" | "3" | "4" | "5" | "6")
}

/// The hex paste's shape, through the engine's own predicate (the
/// door's parse stays the authority). A refusal names the fix.
fn hex_paste(doc: &Document) -> Result<String, String> {
    let paste = text_of(doc, "seed-hex-paste");
    if paste.is_empty() {
        return Ok(paste);
    }
    if !anvil_wasm::seed::hex_paste_shaped(&paste) {
        return Err(
            "The hex paste must be an even number of hex characters (0-9, a-f, A-F), at most 2048 characters for 1024 bytes."
                .to_owned(),
        );
    }
    Ok(paste)
}

/// The transcript's tokens and the validated hex paste as the
/// engine's typed observation entries (serde owns the boundary
/// shape; no caller hand-formats the JSON).
fn observations_typed(doc: &Document) -> Result<Vec<ObservationEntry>, String> {
    let paste = hex_paste(doc)?;
    let tokens = transcript_tokens(doc);
    let mut entries: Vec<ObservationEntry> = tokens
        .iter()
        .map(|token| match token.as_str() {
            "H" => ObservationEntry::Coin {
                outcome: CoinOutcome::Heads,
            },
            "T" => ObservationEntry::Coin {
                outcome: CoinOutcome::Tails,
            },
            face => ObservationEntry::Dice {
                outcome: face
                    .parse()
                    .expect("the token filter admits the die faces 1 to 6"),
            },
        })
        .collect();
    if !paste.is_empty() {
        entries.push(ObservationEntry::Hex { hex: paste });
    }
    Ok(entries)
}

/// The observation counts and the live progress line, from the
/// engine's own doors: `entropy_progress_from_entries` supplies the
/// count and the nominal centipoints; the reference comes from the
/// selected strength's `entropy_spec_typed`; `progress_line_text`
/// renders the line (the centipoints round half up in integer
/// math). A malformed paste's refusal names the fix in the line's
/// place.
fn render_observations(doc: &Document) {
    let tokens = transcript_tokens(doc);
    let coins = tokens
        .iter()
        .filter(|token| token.as_str() == "H" || token.as_str() == "T")
        .count();
    let dice = tokens.len() - coins;
    element::<HtmlElement>(doc, "seed-coin-count").set_text_content(Some(&coins.to_string()));
    element::<HtmlElement>(doc, "seed-dice-count").set_text_content(Some(&dice.to_string()));
    element::<HtmlButtonElement>(doc, "seed-obs-clear").set_hidden(tokens.is_empty());
    let progress = element::<HtmlElement>(doc, "seed-progress");
    let entries = match observations_typed(doc) {
        Ok(entries) => entries,
        Err(message) => {
            progress.set_text_content(Some(&message));
            progress.set_hidden(false);
            return;
        }
    };
    if entries.is_empty() {
        progress.set_hidden(true);
        return;
    }
    let strength: u32 = text_of(doc, "seed-strength").parse().unwrap_or(128);
    let Ok(facts) = anvil_wasm::seed::entropy_progress_from_entries(&entries) else {
        progress.set_hidden(true);
        return;
    };
    let reference = anvil_wasm::seed::entropy_spec_typed(strength)
        .map(|spec| spec.bits)
        .unwrap_or(128);
    let hex_bytes: u64 = entries
        .iter()
        .map(|entry| match entry {
            ObservationEntry::Hex { hex } => {
                u64::try_from(hex.len() / 2).expect("usize is at most u64")
            }
            ObservationEntry::Coin { outcome: _ } | ObservationEntry::Dice { outcome: _ } => 0,
        })
        .sum();
    progress.set_text_content(Some(&anvil_wasm::seed::progress_line_text(
        facts.theoretical_bits,
        u64::from(reference),
        anvil_wasm::seed::ObservationCounts {
            coins: u64::try_from(coins).expect("usize is at most u64"),
            dice: u64::try_from(dice).expect("usize is at most u64"),
            hex_bytes,
        },
    )));
    progress.set_hidden(false);
}

// --- stage B: the mnemonic words --------------------------------------------

/// The primary action's entropy state: generate the mnemonic through
/// the engine door, fill the words field, and report the outcome.
pub fn generate(doc: &Document) {
    let panel = result_panel(doc, "seed-gen");
    let strength: u32 = text_of(doc, "seed-strength").parse().unwrap_or(128);
    let entries = match observations_typed(doc) {
        Ok(entries) => entries,
        Err(message) => {
            render_error(
                &panel,
                &message,
                "Correct the hex paste, then generate again.",
                Some("seed-hex-paste"),
            );
            return;
        }
    };
    match anvil_wasm::seed::generate_mnemonic_from_entries(strength, &entries) {
        Ok(seed) => {
            // The fresh draw FILLS THE FIELD (the one words input,
            // the user's order: the generate and the import = the
            // same shape), then rides the field's own input path:
            // the checksum verdict, the passphrase stage, and every
            // view follow like a typed phrase would.
            element::<HtmlInputElement>(doc, "seed-import-words")
                .set_value(&seed.mnemonic_words.join(" "));
            super::dispatch(doc, "seed-import-words", "input");
            // The draw's own entropy renders after the dispatch: the
            // input's reset_downstream clears the block it belongs to.
            render_entropy_reveal(doc, &seed);
            crate::nav::dismiss_profile_notice(doc);
        }
        Err(error) => render_error(
            &panel,
            &WasmError::from(error).detail,
            "Try again; if it keeps failing, this device's randomness source is unavailable.",
            None,
        ),
    }
}

/// The entropy reveal beside the mnemonic: the mixed entropy this
/// draw used (as secret as the mnemonic) and, when observations were
/// recorded, the supplemental source's canonical form. Both render
/// password-style and stay masked until the reveal control says
/// otherwise; they are absent from the persistence table.
fn render_entropy_reveal(doc: &Document, seed: &anvil_wasm::seed::GeneratedSeed) {
    let block = element::<HtmlElement>(doc, "seed-entropy-reveal-block");
    let entropy = element::<HtmlInputElement>(doc, "seed-entropy-hex");
    let supplemental = element::<HtmlInputElement>(doc, "seed-supplemental-hex");
    entropy.set_type("password");
    supplemental.set_type("password");
    entropy.set_value(&seed.entropy_hex);
    supplemental.set_value(&seed.supplemental_hex);
    element::<HtmlButtonElement>(doc, "seed-entropy-reveal")
        .set_text_content(Some("Reveal entropy"));
    element::<HtmlElement>(doc, "seed-supplemental-row")
        .set_hidden(seed.supplemental_hex.is_empty());
    block.set_hidden(false);
}

/// The reveal block's clear (the fresh draw or the session's wipe
/// kills the previous draw's entropy with it).
pub fn clear_entropy_reveal(doc: &Document) {
    element::<HtmlElement>(doc, "seed-entropy-reveal-block").set_hidden(true);
    for id in ["seed-entropy-hex", "seed-supplemental-hex"] {
        element::<HtmlInputElement>(doc, id).set_value("");
        element::<HtmlInputElement>(doc, id).set_type("password");
    }
    element::<HtmlButtonElement>(doc, "seed-entropy-reveal")
        .set_text_content(Some("Reveal entropy"));
}

/// The one-click words copy: the click reads the page's CURRENT
/// words field and writes them through the shared clipboard helper. No
/// words yet reads the honest "Could not copy" flip.
fn wire_words_copy(doc: &Document) {
    let button = element::<web_sys::HtmlButtonElement>(doc, "seed-words-copy");
    let doc = doc.clone();
    crate::dom::wire_clipboard_copy(&button, move || {
        super::current_words(&doc).map(|words| words.join(" "))
    });
}

fn wire_entropy_reveal(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-entropy-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let entropy = element::<HtmlInputElement>(&doc, "seed-entropy-hex");
            let reveal = entropy.type_() == "password";
            for id in ["seed-entropy-hex", "seed-supplemental-hex"] {
                element::<HtmlInputElement>(&doc, id).set_type(if reveal {
                    "text"
                } else {
                    "password"
                });
            }
            element::<HtmlButtonElement>(&doc, "seed-entropy-reveal").set_text_content(Some(
                if reveal {
                    "Hide entropy"
                } else {
                    "Reveal entropy"
                },
            ));
        },
    );
}

fn wire_reveal_grid(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let field = element::<HtmlInputElement>(&doc, "seed-import-words");
            let reveal = field.type_() == "password";
            field.set_type(if reveal { "text" } else { "password" });
            element::<HtmlButtonElement>(&doc, "seed-reveal").set_text_content(Some(if reveal {
                "Hide mnemonic"
            } else {
                "Reveal mnemonic"
            }));
        },
    );
}

/// The words field's live checksum verdict (D-2-5): valid,
/// wrong word count, or failed checksum each name their fix. The
/// verdict never echoes the words.
/// The import field's tokens, entropy-mapped: a single hex token of a
/// BIP 39 length IS pasted entropy, and the verdict (and everything
/// downstream) reads the words the mapping produced. Anything else
/// passes through unchanged.
fn import_words_or_entropy(doc: &Document) -> Vec<String> {
    let words = super::import_words(doc);
    if words.len() == 1
        && !words[0].is_empty()
        && words[0].chars().all(|c| c.is_ascii_hexdigit())
        && words[0].len() % 2 == 0
        && let Ok(derived) = anvil_wasm::seed::mnemonic_from_entropy_hex_typed(&words[0])
    {
        derived.words
    } else {
        words
    }
}

fn render_import_verdict(doc: &Document) {
    let slot = element::<HtmlElement>(doc, "seed-import-verdict");
    let words = import_words_or_entropy(doc);
    if words.is_empty() {
        slot.set_text_content(None);
        slot.set_hidden(true);
        return;
    }
    let report = anvil_wasm::seed::mnemonic_inspection_typed(words);
    slot.set_class_name("fill-report");
    render(&slot, &report);
}
