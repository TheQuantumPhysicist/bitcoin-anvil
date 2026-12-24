//! The Seed tab: the progressive workbench's entry stages. Entropy
//! (the OS draw, the recorded observations, the hex paste), the
//! mnemonic words' grid or the import field, and the passphrase pair.
//! The mixed entropy behind the generated mnemonic renders masked
//! beside it, with the standard reveal control: it is as secret as
//! the mnemonic (D-1-6) and absent from the persistence table.

use super::{dispatch, reset_downstream};
use crate::dom::{el, el_text, element, listen, result_panel};
use crate::pages::text_of;
use crate::report_view::{render, render_error};
use anvil_wasm::error::WasmError;
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_wasm::seed::{CoinOutcome, ObservationEntry};
use wasm_bindgen::JsCast;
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
    // Entry mode: a switch resets everything downstream of the words.
    for id in ["seed-mode-generate", "seed-mode-import"] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "change",
            move |_: web_sys::Event| reset_downstream(&doc_handle),
        );
    }
    // Entropy edits reset the stages below them: any transcript,
    // paste, or strength change kills the words and everything
    // derived from them. (The counts and the progress line re-render
    // in sync.)
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlInputElement>(doc, "seed-transcript"),
        "input",
        move |_: web_sys::Event| reset_downstream(&doc_handle),
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlInputElement>(doc, "seed-hex-paste"),
        "input",
        move |_: web_sys::Event| reset_downstream(&doc_handle),
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlSelectElement>(doc, "seed-strength"),
        "change",
        move |_: web_sys::Event| reset_downstream(&doc_handle),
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
    wire_reveal_grid(doc);
    // The passphrase pair's edits are DRAFT edits: nothing re-derives
    // per keystroke. The Apply commit (the primary, mod.rs) is the
    // one point where a passphrase change reaches the session.
    // The import review's toggle (the failed check's corrective, D-2-6):
    // the phrase expands into a numbered list of editable single-word
    // fields, each masked with its own reveal.
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-review-words"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            toggle_word_review(&doc);
        },
    );
    // Import: the words' check runs as they are typed. The verdict
    // lives in the stage's own slot -- the shared invalidation hides
    // the page's result panel on every edit, and it must not eat a
    // live check (the fill panel's slot pattern).
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlInputElement>(doc, "seed-import-words"),
        "input",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            // The review, when open, re-reads the phrase the main
            // field now holds; the caret is in the main field, so
            // rebuilding the rows cannot interrupt row typing.
            let review_open = !element::<HtmlElement>(&doc, "seed-word-review").hidden();
            reset_downstream(&doc);
            render_import_verdict(&doc);
            if review_open && !super::import_words(&doc).is_empty() {
                build_word_review(&doc);
                update_word_review_states(&doc);
                element::<HtmlElement>(&doc, "seed-word-review").set_hidden(false);
                element::<HtmlButtonElement>(&doc, "seed-review-words")
                    .set_text_content(Some("Hide word review"));
            }
        },
    );
}

/// The Seed tab's sync pass: the observation counts and progress
/// line, the mode's stage swap, the stages behind their gates, and
/// the primary button's state, label, and gate. The passphrase editor
/// shows the moment the words are a VALID mnemonic (generated words
/// are valid by construction; import checks live) -- the other tabs
/// derive from the same words with no further gate.
pub fn sync_entry(doc: &Document) {
    render_observations(doc);
    let import_mode = element::<HtmlInputElement>(doc, "seed-mode-import").checked();
    element::<HtmlElement>(doc, "seed-entropy-stage").set_hidden(import_mode);
    element::<HtmlElement>(doc, "seed-import-stage").set_hidden(!import_mode);
    let words_present = if import_mode {
        !super::import_words(doc).is_empty()
    } else {
        !super::grid_words(doc).is_empty()
    };
    let valid = words_present
        && super::current_words(doc)
            .is_some_and(|words| anvil_wasm::seed::mnemonic_check_typed(words).valid);
    element::<HtmlElement>(doc, "seed-words-stage").set_hidden(import_mode || !words_present);
    element::<HtmlElement>(doc, "seed-passphrase-stage").set_hidden(!valid);
    let (state, label, disabled) = if !import_mode && !words_present {
        ("empty", "Generate mnemonic", false)
    } else if !valid {
        ("blocked", "Apply passphrase", true)
    } else {
        ("apply", "Apply passphrase", false)
    };
    let button = element::<HtmlButtonElement>(doc, "seed-gen-action");
    button.set_disabled(disabled);
    button.set_text_content(Some(label));
    button.set_attribute("data-state", state).ok();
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
/// the engine door, render the masked grid, and report the outcome.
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
            // The fresh draw invalidates everything downstream of it;
            // the new grid renders after the reset.
            reset_downstream(doc);
            render_word_grid(doc, &seed.mnemonic_words);
            render_entropy_reveal(doc, &seed);
            let check = anvil_wasm::seed::mnemonic_check_typed(seed.mnemonic_words.clone());
            panel.set_class_name("result");
            render(&panel, &generated_report(&seed, &check));
            crate::nav::dismiss_profile_notice(doc);
            super::sync(doc);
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

fn generated_report(
    seed: &anvil_wasm::seed::GeneratedSeed,
    check: &anvil_wasm::seed::MnemonicCheck,
) -> InspectionReport {
    let count = seed.mnemonic_words.len();
    InspectionReport {
        heading: "Mnemonic generated".into(),
        badge: Badge::new(
            BadgeKind::Verified,
            if check.valid {
                "Checksum valid"
            } else {
                "Checksum NOT valid"
            },
        ),
        rows: vec![
            Row::text("Word count", count.to_string()),
            Row::text("Entropy strength", format!("{} bits", seed.entropy_bits)),
            Row::text("Supplemental entropy", seed.supplemental_note.clone()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: format!(
                "A {count}-word mnemonic was generated locally; its BIP 39 checksum is valid."
            ),
            reason: "The entropy is the operating system's CSPRNG draw, mixed with any recorded observations; the words exist only on this page."
                .into(),
            evidence: vec![seed.supplemental_note.clone()],
            next_action: "Write the words on paper and tick the confirmation under the grid."
                .into(),
        },
    }
}

/// Renders the numbered word grid, masked (D-1-6): one password-style
/// readonly input per word, re-masked on every fresh draw.
fn render_word_grid(doc: &Document, words: &[String]) {
    let grid = element::<HtmlElement>(doc, "seed-words-grid");
    grid.set_text_content(None);
    for (position, word) in words.iter().enumerate() {
        let cell = el(doc, "label", "seed-word-cell");
        cell.append_child(&el_text(
            doc,
            "span",
            "seed-word-num",
            &(position + 1).to_string(),
        ))
        .ok();
        let input = doc
            .create_element("input")
            .expect("an input creates")
            .dyn_into::<HtmlInputElement>()
            .expect("an input is an input");
        input.set_type("password");
        input.set_class_name("seed-word");
        input.set_id(&format!("seed-word-{}", position + 1));
        input.set_read_only(true);
        input.set_autocomplete("off");
        input.set_attribute("spellcheck", "false").ok();
        input.set_value(word);
        cell.append_child(&input).ok();
        grid.append_child(&cell).ok();
    }
    element::<HtmlElement>(doc, "seed-words-stage").set_hidden(false);
    element::<HtmlButtonElement>(doc, "seed-reveal").set_text_content(Some("Reveal mnemonic"));
}

fn wire_reveal_grid(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let list = element::<HtmlElement>(&doc, "seed-words-grid")
                .query_selector_all("input.seed-word")
                .expect("the word inputs query");
            let inputs = crate::dom::nodes(&list);
            let reveal = inputs.first().is_some_and(|input| {
                input
                    .dyn_ref::<HtmlInputElement>()
                    .is_some_and(|field| field.type_() == "password")
            });
            for node in &inputs {
                if let Some(field) = node.dyn_ref::<HtmlInputElement>() {
                    field.set_type(if reveal { "text" } else { "password" });
                }
            }
            element::<HtmlButtonElement>(&doc, "seed-reveal").set_text_content(Some(if reveal {
                "Hide mnemonic"
            } else {
                "Reveal mnemonic"
            }));
        },
    );
}

/// The import entry mode's live checksum verdict (D-2-5): valid,
/// wrong word count, or failed checksum each name their fix. The
/// verdict never echoes the words.
fn render_import_verdict(doc: &Document) {
    let slot = element::<HtmlElement>(doc, "seed-import-verdict");
    let words = super::import_words(doc);
    if words.is_empty() {
        slot.set_text_content(None);
        slot.set_hidden(true);
        return;
    }
    let check = anvil_wasm::seed::mnemonic_check_typed(words.clone());
    let count = check.word_count;
    let report = if check.valid {
        InspectionReport {
            heading: "Mnemonic check".into(),
            badge: Badge::new(BadgeKind::Verified, "Checksum valid"),
            rows: vec![Row::text("Word count", count.to_string())],
            evidence: vec![],
            verdict: Verdict {
                conclusion: format!(
                    "The phrase parses as a valid BIP 39 mnemonic of {count} words."
                ),
                reason: "The word list, the word count and the checksum were verified locally; nothing left this page.".into(),
                evidence: vec![],
                next_action: "The workbench derives from this phrase now; the passphrase below applies explicitly, or correct the words first.".into(),
            },
        }
    } else if !anvil_wasm::seed::is_bip39_word_count(count) {
        InspectionReport {
            heading: "Mnemonic check".into(),
            badge: Badge::new(BadgeKind::Rejected, "Not a valid mnemonic"),
            rows: vec![Row::text("Word count", count.to_string())],
            evidence: vec![],
            verdict: Verdict {
                conclusion: format!(
                    "A BIP 39 mnemonic holds 12, 15, 18, 21 or 24 words; this phrase holds {count}."
                ),
                reason: "The checksum could not be checked: the word count is not one a BIP 39 mnemonic has.".into(),
                evidence: vec![],
                next_action: "Enter the words in order, separated by spaces; everything you typed is still in place.".into(),
            },
        }
    } else {
        let unknown = words
            .iter()
            .filter(|word| !anvil_wasm::seed::word_known_typed(word))
            .count();
        if unknown > 0 {
            InspectionReport {
                heading: "Mnemonic check".into(),
                badge: Badge::new(BadgeKind::Rejected, "Not a valid mnemonic"),
                rows: vec![
                    Row::text("Word count", count.to_string()),
                    Row::text(
                        "Words not in the BIP 39 English word list",
                        unknown.to_string(),
                    ),
                ],
                evidence: vec![],
                verdict: Verdict {
                    conclusion: format!(
                        "The phrase is not a valid BIP 39 mnemonic: {unknown} word(s) are not in the BIP 39 English word list."
                    ),
                    reason: "The word count fits, so each word was checked against the word list first; the checksum is only checked once every word is known.".into(),
                    evidence: vec![],
                    next_action: "Open Review words: every unknown word's row is named. Correct the words; everything you typed is still in place.".into(),
                },
            }
        } else {
            InspectionReport {
                heading: "Mnemonic check".into(),
                badge: Badge::new(BadgeKind::Rejected, "Not a valid mnemonic"),
                rows: vec![Row::text("Word count", count.to_string())],
                evidence: vec![],
                verdict: Verdict {
                    conclusion: "The phrase is not a valid BIP 39 mnemonic: every word is in the word list, but the checksum fails, so the phrase's structure is wrong.".into(),
                    reason: "The checksum is computed over the whole phrase, so a failed checksum names no wrong word; there is no such thing as one wrong word for a checksum.".into(),
                    evidence: vec![],
                    next_action: "Check the words' order and spelling against your backup, or open Review words to compare them one by one. Everything you typed is still in place.".into(),
                },
            }
        }
    };
    slot.set_class_name("fill-report");
    render(&slot, &report);
    // A failed check offers the per-word review; a passing one needs
    // no offer.
    element::<HtmlButtonElement>(doc, "seed-review-words").set_hidden(check.valid);
}

// --- the import review (the failed check's corrective) -----------------------

/// The review's toggle: the phrase expands into a numbered list of
/// editable single-word fields (each masked, each with its own
/// reveal), built from the masked main field's words.
fn toggle_word_review(doc: &Document) {
    let review = element::<HtmlElement>(doc, "seed-word-review");
    if review.hidden() {
        build_word_review(doc);
        update_word_review_states(doc);
        review.set_hidden(false);
        element::<HtmlButtonElement>(doc, "seed-review-words")
            .set_text_content(Some("Hide word review"));
    } else {
        review.set_text_content(None);
        review.set_hidden(true);
        element::<HtmlButtonElement>(doc, "seed-review-words")
            .set_text_content(Some("Review words"));
    }
}

/// Rebuilds the review's rows from the main field's current words.
fn build_word_review(doc: &Document) {
    let review = element::<HtmlElement>(doc, "seed-word-review");
    review.set_text_content(None);
    for (position, word) in super::import_words(doc).into_iter().enumerate() {
        let row = el(doc, "div", "seed-review-row");
        row.set_attribute("data-word-position", &(position + 1).to_string())
            .ok();
        row.append_child(&el_text(
            doc,
            "span",
            "seed-word-num",
            &(position + 1).to_string(),
        ))
        .ok();
        let input = doc
            .create_element("input")
            .expect("an input creates")
            .dyn_into::<HtmlInputElement>()
            .expect("an input is an input");
        input.set_type("password");
        input.set_class_name("seed-review-word");
        input.set_autocomplete("off");
        input.set_attribute("spellcheck", "false").ok();
        input.set_value(&word);
        let doc_handle = doc.clone();
        listen(&input.clone(), "input", move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            review_row_edited(&doc);
        });
        row.append_child(&input).ok();
        let reveal = doc
            .create_element("button")
            .expect("a button creates")
            .dyn_into::<HtmlButtonElement>()
            .expect("a button is a button");
        reveal.set_type("button");
        reveal.set_class_name("secondary seed-review-reveal");
        reveal.set_text_content(Some("Reveal"));
        let input_handle = input.clone();
        let button_handle = reveal.clone();
        listen(&reveal, "click", move |_: web_sys::Event| {
            let reveal_now = input_handle.type_() == "password";
            input_handle.set_type(if reveal_now { "text" } else { "password" });
            button_handle.set_text_content(Some(if reveal_now { "Hide" } else { "Reveal" }));
        });
        row.append_child(&reveal).ok();
        row.append_child(&el(doc, "span", "seed-review-state")).ok();
        review.append_child(&row).ok();
    }
}

/// The review's rows' words, in order.
fn review_words(doc: &Document) -> Vec<String> {
    let list = element::<HtmlElement>(doc, "seed-word-review")
        .query_selector_all("input.seed-review-word")
        .expect("the review word inputs query");
    crate::dom::nodes(&list)
        .iter()
        .filter_map(|node| node.dyn_ref::<HtmlInputElement>())
        .map(|input| input.value())
        .collect()
}

/// One review row's edit: the rows are the phrase's source while the
/// review is open. The main masked field re-joins them, the verdict
/// re-renders, every row's word-list state re-checks, and the
/// workbench re-syncs. The main field's own listener does NOT fire
/// (its edit path rebuilds the rows, which would pull the row out
/// from under the typing caret).
fn review_row_edited(doc: &Document) {
    element::<HtmlInputElement>(doc, "seed-import-words").set_value(&review_words(doc).join(" "));
    render_import_verdict(doc);
    update_word_review_states(doc);
    super::sync(doc);
}

/// Re-checks every row's word against the BIP 39 English word list:
/// an unknown word is named on its own row, immediately. The checksum
/// is never a per-row fact (it is computed over the whole phrase, so
/// no row can carry it).
fn update_word_review_states(doc: &Document) {
    let list = element::<HtmlElement>(doc, "seed-word-review")
        .query_selector_all(".seed-review-row")
        .expect("the review rows query");
    for node in crate::dom::nodes(&list) {
        let Some(row) = node.dyn_ref::<HtmlElement>() else {
            continue;
        };
        let word = row
            .query_selector("input.seed-review-word")
            .ok()
            .flatten()
            .and_then(|input| input.dyn_into::<HtmlInputElement>().ok())
            .map(|input| input.value())
            .unwrap_or_default();
        let verdict = if word.is_empty() {
            "the word is missing"
        } else if anvil_wasm::seed::word_known_typed(&word) {
            ""
        } else {
            "not in the BIP 39 word list"
        };
        if let Some(state) = row
            .query_selector(".seed-review-state")
            .ok()
            .flatten()
            .and_then(|state| state.dyn_into::<HtmlElement>().ok())
        {
            state.set_text_content(Some(verdict));
        }
    }
}

// --- stage C: the passphrase editor -------------------------------------------
//
// The editor's fields are a DRAFT pair; the Apply commit lives in
// mod.rs (apply_passphrase) -- it is the session-level operation, not
// the Seed tab's own step.
