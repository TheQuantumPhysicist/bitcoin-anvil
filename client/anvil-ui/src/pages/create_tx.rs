//! Card 4, Create/Edit Transaction: build through the SAME pure edit
//! ops the CLI uses, from an empty base transaction -- from scratch,
//! or from a serialized transaction loaded into the rows. Inputs and
//! outputs use the ONE shared row-group component (D-2-10); the rows
//! start at zero (D-2-8); the non-secret form state persists across
//! reloads (D-2-9). The prevout fill lives in the expandable bar
//! under the Inputs heading: one bar whose resting state names the
//! draft's completeness, expanding into the panel with two exclusive
//! methods (paste offline, or an explicit explorer fetch).

use super::{chain_profile_id, next_state, on_submit_and_click, run, state_of, text_of, u64_of};
use crate::dom::{RoundGuard as FillRoundGuard, element, focus};
use crate::rows::{CellGate, FieldKind, GroupSpec, HintFollow, RowField};
use crate::severity::Severity;
use wasm_bindgen::JsCast;
use web_sys::{
    Document, Element, HtmlElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement,
};

/// The fill surface's element ids: the expandable bar (the panel's
/// header; the interactive bar carries the resting state's glyph,
/// message, count, and chevron), the no-transaction informational
/// twin (a non-interactive div), the panel's two exclusive method
/// bodies, and the method radios (the checked radio IS the chosen
/// method).
const FILL_BAR: &str = "tx-fill-bar";
const FILL_BAR_STATIC: &str = "tx-fill-bar-static";
const FILL_BAR_GLYPH: &str = "tx-fill-bar-glyph";
const FILL_BAR_MESSAGE: &str = "tx-fill-bar-message";
const FILL_BAR_COUNT: &str = "tx-fill-bar-count";
const FILL_PANEL: &str = "tx-fill-panel";
const PASTE_METHOD: &str = "tx-fill-paste-method";
const FETCH_METHOD: &str = "tx-fill-fetch-method";
const PASTE_RADIO: &str = "tx-fill-method-paste";

/// The lock time field's live classification line (the field's
/// teaching span under the hint; the engine writes its meaning
/// there).
const LOCK_TIME_NOTE: &str = "tx-locktime-note";

/// The input row's Sequence column (its position in INPUT_FIELDS;
/// the same index the parse destructures by).
const SEQUENCE_FIELD: usize = 6;

/// The input row's seven columns (the card's field copy, D-2-3).
const INPUT_FIELDS: &[RowField] = &[
    RowField {
        name: "Previous transaction ID",
        hint: "Enter the transaction containing the coins.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Output index",
        hint: "Enter its zero-based output number.",
        kind: FieldKind::Number,
    },
    RowField {
        name: "Input amount (sats)",
        hint: "Enter the exact previous output value.",
        kind: FieldKind::Number,
    },
    RowField {
        name: "Previous output script",
        hint: "Enter its locking script in hex.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Input scriptSig (hex)",
        hint: "Filled by a load when the transaction carries one; leave empty to build unsigned.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Witness items (hex, comma-separated)",
        hint: "Filled by a load when the input carries a witness stack; leave empty to build unsigned.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Sequence",
        hint: "Set this input's sequence for replacement or relative locks.",
        kind: FieldKind::Number,
    },
];

/// The Destination field's type-specific instructions: the row's
/// Output type selects which one shows (the followed-hint table,
/// rows.rs HintFollow; D-2-3: the omnibus sentence asked for four
/// things at once, the selection asks for one).
const DESTINATION_HINTS: &[(&str, &str)] = &[
    ("Address", "Enter the paying address."),
    ("Raw script", "Enter the raw scriptPubKey in hex."),
    (
        "Multisig",
        "Enter the required count then the hex keys, space separated (2 <key1> <key2>).",
    ),
    ("OP_RETURN", "Enter the OP_RETURN payload in hex."),
];

/// The Destination column's label per choice: an OP_RETURN's second
/// column holds no destination at all - the payload's hex data; a
/// raw script's holds the scriptPubKey's hex.
const DESTINATION_LABELS: &[(&str, &str)] =
    &[("Raw script", "Script in hex"), ("OP_RETURN", "Hex data")];

/// The output row's three columns. The Destination hint is the
/// default selection's (the type-specific table overrides it).
const OUTPUT_FIELDS: &[RowField] = &[
    RowField {
        name: "Output type",
        // The options speak for themselves; no hint text.
        hint: "",
        kind: FieldKind::Choice(&["Address", "Raw script", "Multisig", "OP_RETURN"]),
    },
    RowField {
        name: "Destination",
        hint: "Enter the paying address.",
        kind: FieldKind::Text,
    },
    RowField {
        name: "Output amount (sats)",
        hint: "Enter the exact amount to assign.",
        kind: FieldKind::Number,
    },
];

/// The two groups' specs, shared with the persistence table (D-2-9):
/// the same const wires the group and names its rows' storage key.
pub static INPUT_GROUP: GroupSpec = GroupSpec {
    page: "create-tx",
    rows_id: "tx-input-rows",
    add_id: "tx-add-input",
    noun: "input",
    empty_text: "No inputs yet: add one row per previous output you spend.",
    fields: INPUT_FIELDS,
    columns: "",
    hint_follows: None,
    empty_cells_meaningful: false,
    // The inputs' cells are txid/number/script-shaped by design,
    // never key material: no cell gate (the scope note at
    // GroupSpec::cell_gate).
    cell_gate: CellGate::None,
    tag_clearing_fields: &[],
    // The rows are arrangeable: the up/down arrows swap adjacent
    // rows; the announcements land in the page's polite live region
    // (tx-move-note), and the inputs' last slot carries no fee
    // semantics, so no last-slot note (see ReorderSpec).
    reorder: Some(crate::rows::ReorderSpec {
        status_id: "tx-move-note",
        last_note: "",
    }),
};

pub static OUTPUT_GROUP: GroupSpec = GroupSpec {
    page: "create-tx",
    rows_id: "tx-output-rows",
    add_id: "tx-add-output",
    noun: "output",
    empty_text: "No outputs yet: add one row per payment or change destination.",
    fields: OUTPUT_FIELDS,
    // The Destination column is the wide one: addresses and raw
    // scripts live there; the type and amount columns stay compact.
    columns: "minmax(0, 10rem) minmax(0, 1fr) minmax(0, 12rem)",
    hint_follows: Some(HintFollow {
        source: 0,
        target: 1,
        hints: DESTINATION_HINTS,
        labels: DESTINATION_LABELS,
    }),
    empty_cells_meaningful: false,
    // The change output's designation describes the destination the
    // confirmed plan computed: editing the row's type (0) or address
    // (1) ends it (the round-14 finding). The amount is not
    // identifying. The clearing runs in the shared invalidation
    // (rows::clear_edited_row_tag).
    tag_clearing_fields: &[0, 1],
    // The outputs' cells are address/script/sats-shaped by design,
    // never key material: no cell gate (the scope note at
    // GroupSpec::cell_gate).
    cell_gate: CellGate::None,
    // The rows are arrangeable: the up/down arrows swap adjacent
    // rows; the announcements land in the page's polite live region
    // (tx-move-note), and the last slot earns the "now last" note
    // (the last output receives the fee and remainder adjustments).
    reorder: Some(crate::rows::ReorderSpec {
        status_id: "tx-move-note",
        last_note: ", now last",
    }),
};

pub fn wire(doc: &Document) {
    // The persisted rate choice restores before the first strip
    // render: the boot's figures render at the restored basis (the
    // choice is a draft pref, D-2-9).
    restore_rate_selection(doc);
    // Zero rows at wire time (D-2-8): the groups show their teaching
    // empty states until the user adds rows.
    crate::rows::wire_group(doc, &INPUT_GROUP);
    crate::rows::wire_group(doc, &OUTPUT_GROUP);
    let note = element::<web_sys::HtmlElement>(doc, "tx-load-note");
    crate::dom::listen(
        &element::<web_sys::HtmlTextAreaElement>(doc, "tx-load-hex"),
        "input",
        move |_: web_sys::Event| note.set_hidden(true),
    );
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, "tx-load-button"),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            let hex = text_of(&doc, "tx-load-hex");
            load_into_builder(&doc, &hex);
        },
    );
    // The expandable bar opens and closes the fill panel: the whole
    // bar is the toggle (a native button, so Enter and Space come
    // free); aria-expanded names the state and aria-controls the
    // region it drives.
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, FILL_BAR),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            let open = element::<web_sys::HtmlButtonElement>(&doc, FILL_BAR)
                .get_attribute("aria-expanded")
                .as_deref()
                == Some("true");
            set_fill_expanded(&doc, !open);
        },
    );
    // The prevout fill round controls: the paste button runs the
    // engine door in-process; the fetch button awaits the explorer
    // round inside one spawned task. No background fetching: nothing
    // here runs without a click.
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, "tx-fill-button"),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            fill_from_pasted(&doc);
        },
    );
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, "tx-fetch-button"),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            wasm_bindgen_futures::spawn_local(async move {
                // The in-flight guard: all fill buttons go dark at the
                // guard's start, so a double click cannot interleave
                // two rounds; its drop re-enables them on every exit
                // path (the refusals are rendered, not returned, so
                // the await's return covers success and error alike).
                let guard_doc = doc.clone();
                let _in_flight = FillRoundGuard::start(move |disabled| {
                    set_fill_buttons_disabled(&guard_doc, disabled);
                });
                fetch_and_fill(&doc).await;
            });
        },
    );
    on_submit_and_click(doc, "create-tx", move |doc| {
        if state_of(doc, "create-tx") == "built" {
            let tx_hex = text_of(doc, "create-tx-result-hex");
            super::carry_typed(doc, "verify", "verify-data", &tx_hex, Some("Transaction"));
        } else {
            build(doc);
        }
    });
    wire_balance_strip(doc);
    refresh_balance_strip(doc);
    // The live teaching lines render from the empty draft's defaults
    // (lock time 0, no rows) from the first paint on.
    refresh_live_teachers(doc);
}

/// The loader's live secret refusal (the round-23 fix), wired after
/// the shared invalidation (pages::wire_all's sync-pass slot, the
/// multisig cells' and the Verify kind-swap's pattern): a
/// secret-shaped paste (a WIF, an xprv, a mnemonic) into the raw
/// transaction field renders the helping refusal naming the field,
/// the text kept in place for correcting (D-2-6). Nothing is stored
/// regardless: the persistence gate (Control::TxLoadDraft, the
/// either-form parse) refuses the value at every save. Valid
/// transaction hex and ordinary junk stay
/// silent; junk meets the engine's own refusal when Load runs.
pub fn wire_loader_secret_refusal(doc: &Document) {
    for event in ["input", "change"] {
        let doc_handle = doc.clone();
        let target: web_sys::EventTarget = doc.clone().into();
        crate::dom::listen(&target, event, move |_: web_sys::Event| {
            // The boot-time restore dispatches the same events a
            // user's typing does; it must not render verdicts (and a
            // secret-shaped value can never come back from storage:
            // the gate refuses it at every save and the boot prune
            // purges it).
            if crate::persist::restoring() {
                return;
            }
            let doc = &doc_handle;
            let value = text_of(doc, "tx-load-hex");
            if !value.is_empty() && anvil_wasm::key::is_secret_shaped_key(&value) {
                refuse_secret_load(&element(doc, "tx-load-note"));
            }
        });
    }
}

/// The refusal's one honest line (D-2-6): the secret shape named,
/// the persistence promise stated, the correction named. Never the
/// value itself.
fn refuse_secret_load(note: &web_sys::HtmlElement) {
    note.set_class_name(&format!("load-note {}", Severity::Error.strip_classes()));
    note.set_text_content(Some(
        "This looks like a private key or seed phrase, not a transaction. Nothing pasted into the raw transaction field is stored unless it decodes as a transaction. Replace it with the transaction's complete hexadecimal encoding, then load again.",
    ));
    note.set_hidden(false);
}

/// "Load from transaction": a serialized transaction's structure
/// becomes the builder's fields and rows, through the SAME decode
/// door the Verify page drives (D-1-4). From load on, the fields are
/// the source of truth: editable, rebuildable.
///
/// A serialized transaction carries neither its inputs' amounts nor
/// their previous-output scripts: those fields are left empty with
/// their hints intact, and the fee math names what is missing
/// (D-2-5). The signature material the serialization does carry --
/// each input's scriptSig and witness stack -- loads into its own
/// columns and rides every rebuild, so the per-signature verdicts
/// can say what an edit did to it.
///
/// Shared by the page's own load control and the cross-page Edit
/// hand-offs (Analysis's "Edit transaction", the workbench's Edit):
/// their artifacts load into EDITABLE rows, not hidden result fields.
pub fn load_into_builder(doc: &Document, hex: &str) {
    load(doc, hex, "");
}

pub fn load_psbt_transaction(doc: &Document, hex: &str) {
    load(
        doc,
        hex,
        "Imported only the unsigned transaction from the PSBT. Embedded UTXOs, signatures and derivations stay in the PSBT. ",
    );
}

/// The page's chain profile: the header select's parsed value. The
/// select's options are the engine's own profile list, so a parse
/// failure would be a broken select, never a user error.
fn load_profile(doc: &Document) -> anvil_chain::ChainProfile {
    anvil_wasm::profile::parse_profile(&chain_profile_id(doc))
        .expect("the header select only offers the engine's profile ids")
}

fn load(doc: &Document, hex: &str, origin: &str) {
    crate::nav::show_page(doc, "create-tx");
    element::<web_sys::HtmlTextAreaElement>(doc, "tx-load-hex").set_value(hex);
    // The previous load's state dies with the new attempt: a
    // refused load leaves no basis and no PSBT source behind.
    element::<HtmlInputElement>(doc, "tx-load-evidence").set_value("");
    element::<HtmlInputElement>(doc, "tx-load-psbt").set_value("");
    let note = element::<web_sys::HtmlElement>(doc, "tx-load-note");
    let refuse = || {
        // The load state dies with every refusal, including the late
        // ones (a version outside the builder's set lands after the
        // evidence writes): no basis and no PSBT source behind.
        element::<HtmlInputElement>(doc, "tx-load-evidence").set_value("");
        element::<HtmlInputElement>(doc, "tx-load-psbt").set_value("");
        note.set_hidden(false);
        element::<web_sys::HtmlElement>(doc, "tx-load-box")
            .set_attribute("open", "")
            .ok();
        focus(doc, "tx-load-hex");
    };
    // The secret shape refuses before the engine's decode (the
    // round-23 fix): the refusal names the shape and the loader's
    // persistence promise, not a hex parse error over a WIF.
    if anvil_wasm::key::is_secret_shaped_key(hex.trim()) {
        refuse_secret_load(&note);
        refuse();
        return;
    }
    // The import's two shapes: a PSBT (base64, or the wire encoding
    // in hex) or a raw transaction's hex. The PSBT's UTXO maps fill
    // the amount and prevout-script cells a raw hex never carries.
    let text = hex.trim();
    let psbt_shape =
        text.starts_with("cHN") || text.starts_with("70736274ff") || text.starts_with("70736274FF");
    let (view, origin_note, stored_hex) = if psbt_shape {
        match anvil_wasm::build::tx_load_view_from_psbt_typed(hex, load_profile(doc)) {
            Ok(loaded) => {
                // The load evidence NORMALIZES to the transaction's
                // own hex WITH the PSBT's finalized signature material
                // applied: every fee-basis consumer that reads the
                // load box (the exact basis's decode, the loaded spend
                // weights, the prevout fill's pairing, persistence)
                // decodes raw transaction hex. Storing the PSBT text
                // here left the PSBT-filled amount cells computing an
                // exact fee the basis refused to claim.
                let evidence = loaded.unsigned_tx_hex.clone();
                // The note says what actually loaded: a SIGNED PSBT's
                // export carries its signatures in the per-input maps,
                // and they rode the rows -- "unsigned ... stay in the
                // PSBT" would be a lie about the very material this
                // round stops cropping.
                let material_rode = loaded.inputs.iter().any(|input| {
                    !input.script_sig_hex.trim().is_empty() || !input.witness_items.is_empty()
                });
                let note = if material_rode {
                    "Imported the transaction from the PSBT with its finalized signatures riding the input rows; the inputs' amounts and scripts filled from the PSBT's UTXO data where it carries them. "
                } else {
                    "Imported the unsigned transaction from the PSBT; the inputs' amounts and scripts filled from the PSBT's UTXO data where it carries them. Signatures and derivations stay in the PSBT. "
                };
                (loaded, note, evidence)
            }
            Err(error) => {
                note.set_class_name(&format!("load-note {}", Severity::Error.strip_classes()));
                note.set_text_content(Some(&format!(
                    "{} Paste the PSBT (base64) or the transaction's complete hexadecimal encoding, then load again.",
                    error.detail
                )));
                refuse();
                return;
            }
        }
    } else {
        match anvil_wasm::build::tx_load_view_typed(hex, load_profile(doc)) {
            Ok(view) => (view, origin, hex.trim().to_string()),
            Err(error) => {
                note.set_class_name(&format!("load-note {}", Severity::Error.strip_classes()));
                note.set_text_content(Some(&format!(
                    "{} Paste the transaction's complete hexadecimal encoding, then load again.",
                    error.detail
                )));
                refuse();
                return;
            }
        }
    };
    let origin = origin_note;
    // The evidence takes the normalized hex; the visible box keeps
    // the user's pasted text VERBATIM (the paste is never rewritten
    // -- the box is the user's, the evidence is the engine's).
    element::<HtmlInputElement>(doc, "tx-load-evidence").set_value(&stored_hex);
    // The PSBT export's source: a PSBT load keeps the engine's
    // canonical copy so the built transaction exports as THE PSBT
    // edited (its per-input maps ride); a raw-hex load exports the
    // creator form. The visible box stays untouched.
    element::<HtmlInputElement>(doc, "tx-load-psbt").set_value(&view.source_psbt_base64);
    // The version must survive the round trip exactly: the builder's
    // select carries only versions 1-3, and a loaded version outside
    // them refuses the load rather than silently rebuilding as
    // another version.
    let version = view.version.to_string();
    if !select_has_option(doc, "tx-version", &version) {
        note.set_class_name(&format!("load-note {}", Severity::Error.strip_classes()));
        note.set_text_content(Some(&format!(
            "This transaction's version ({version}) is outside the builder's versions (1, 2, 3): the builder cannot edit it faithfully."
        )));
        refuse();
        return;
    }
    element::<HtmlSelectElement>(doc, "tx-version").set_value(&version);
    element::<HtmlInputElement>(doc, "tx-locktime").set_value(&view.locktime.to_string());
    // The loaded structure lands in the same rows the build path
    // reads (D-2-10's one component; the inputs' amount and prevout
    // script columns stay empty, as the serialization holds neither).
    let input_values: Vec<Vec<String>> = view
        .inputs
        .iter()
        .map(|input| {
            vec![
                input.previous_txid.clone(),
                input.previous_vout.to_string(),
                input
                    .amount_sats
                    .map(|sats| sats.to_string())
                    .unwrap_or_default(),
                input.script_pubkey_hex.clone(),
                input.script_sig_hex.clone(),
                input.witness_items.join(","),
                input.sequence.to_string(),
            ]
        })
        .collect();
    let output_values: Vec<Vec<String>> = view
        .outputs
        .iter()
        .map(|output| {
            vec![
                output.kind.to_string(),
                output.destination.clone(),
                output.value_sats.to_string(),
            ]
        })
        .collect();
    crate::rows::restore(doc, &INPUT_GROUP, &input_values);
    crate::rows::restore(doc, &OUTPUT_GROUP, &output_values);
    // A fresh import re-arms the rate adoption: the transaction's
    // own rate is the current value, and the box takes it the first
    // time the exact fee exists (the prevouts' fill).
    RATE_ADOPTED.with(|flag| flag.set(false));
    // A new draft invalidates the previous result (the shared
    // contract: source data changes invalidate dependent results).
    super::reset_page(doc, "create-tx");
    // The loader collapses once its work is done: the rows are the
    // draft now. The note shrinks to the loaded facts in one line;
    // what the rows still miss (each input's amount and locking
    // script) the Inputs line counts and the fill panel's concept
    // sentence teaches (D-2-3), instead of a repeated paragraph.
    element::<Element>(doc, "tx-load-box")
        .remove_attribute("open")
        .ok();
    let input_noun = if view.inputs.len() == 1 {
        "input"
    } else {
        "inputs"
    };
    let output_noun = if view.outputs.len() == 1 {
        "output"
    } else {
        "outputs"
    };
    // The success note is the verdict surface (the green tile): the
    // direct outcome of an explicit user action, the same one
    // composition the save gate recognizes.
    note.set_class_name(&crate::persist::load_note_success_classes());
    note.set_text_content(Some(&format!(
        "{origin}Loaded transaction: {} {input_noun}, {} {output_noun}, version {}.",
        view.inputs.len(),
        view.outputs.len(),
        view.version
    )));
    note.set_hidden(false);
    crate::persist::save_all(doc);
}

// --- prevout fill: the load feature's offline paste + fetch paths ---------

/// The section's own verdict slot: NOT the page's result panel. The
/// fill dispatches input events (the shared invalidation resets the
/// page), and the fill's verdict must survive that reset, since it
/// describes the edit itself.
const FILL_VERDICT: &str = "tx-fill-verdict";

// The draft's revision: bumped by every invalidating edit the page
// sees (each lands in reset_artifacts). The fetch snapshots it
// before awaiting the explorer and discards the reply when it moved
// -- a fetch must never silently overwrite a draft that changed
// under it.
thread_local! {
    static DRAFT_REVISION: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn draft_revision() -> u64 {
    DRAFT_REVISION.with(|revision| revision.get())
}

fn bump_draft_revision() {
    DRAFT_REVISION.with(|revision| revision.set(revision.get() + 1));
}

/// The fill section's round controls: all go disabled while a
/// fetch round runs (the in-flight guard).
const FILL_ROUND_BUTTONS: &[&str] = &["tx-fill-button", "tx-fetch-button"];

/// Enables or disables both round controls (the in-flight guard); the
/// stylesheet's `button:disabled` rule makes the state visible.
fn set_fill_buttons_disabled(doc: &Document, disabled: bool) {
    for &id in FILL_ROUND_BUTTONS {
        element::<web_sys::HtmlButtonElement>(doc, id).set_disabled(disabled);
    }
}

/// The panel's two methods are exclusive; the checked radio is the
/// state. Only the chosen method's body shows (default fetch, the
/// one-click path; paste is the offline fallback). A radio's change
/// rides the shared invalidation into `reset_artifacts`, which
/// re-syncs here.
fn sync_fill_methods(doc: &Document) {
    let method = fill_method(doc);
    element::<web_sys::HtmlElement>(doc, PASTE_METHOD).set_hidden(method != FillMethod::Paste);
    element::<web_sys::HtmlElement>(doc, FETCH_METHOD).set_hidden(method != FillMethod::Fetch);
}

/// The fill panel's two exclusive methods, read from the radios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FillMethod {
    Fetch,
    Paste,
}

fn fill_method(doc: &Document) -> FillMethod {
    let paste = element::<web_sys::HtmlInputElement>(doc, PASTE_RADIO).checked();
    if paste {
        FillMethod::Paste
    } else {
        FillMethod::Fetch
    }
}

/// Opens or closes the fill panel and keeps the bar's aria-expanded
/// in step: the bar is the collapsible region's header, so the state
/// lives on it. No other path toggles the panel's visibility except
/// the no-transaction collapse (refresh_fill_availability).
fn set_fill_expanded(doc: &Document, open: bool) {
    element::<web_sys::HtmlButtonElement>(doc, FILL_BAR)
        .set_attribute("aria-expanded", if open { "true" } else { "false" })
        .ok();
    element::<web_sys::HtmlElement>(doc, FILL_PANEL).set_hidden(!open);
    sync_bar_glyph(doc);
}

/// The bar's glyph: the state's shape (● a detail is missing, ✓ all
/// complete), overridden by the ✕ error mark while a rejected fill
/// verdict is held and the panel is collapsed -- the unresolved error
/// stays visible after closing (the shapes never rely on color
/// alone; the colors come from the stylesheet's data-state /
/// data-error rules).
fn sync_bar_glyph(doc: &Document) {
    let bar = element::<web_sys::HtmlButtonElement>(doc, FILL_BAR);
    let collapsed = bar.get_attribute("aria-expanded").as_deref() != Some("true");
    let error = bar.get_attribute("data-error").as_deref() == Some("true");
    let glyph = if error && collapsed {
        "\u{2715}"
    } else if bar.get_attribute("data-state").as_deref() == Some("complete") {
        "\u{2713}"
    } else {
        "\u{25cf}"
    };
    element::<web_sys::HtmlElement>(doc, FILL_BAR_GLYPH).set_text_content(Some(glyph));
}

/// The expandable bar's resting state, re-read from the DOM facts on
/// every invalidation and page show. The load's presence picks the
/// state: no transaction loaded renders the informational,
/// NON-interactive twin bar (a div, no chevron, nothing to expand --
/// the fill writes into the rows a load creates), and collapses any
/// open panel; a load renders the interactive bar whose message
/// names the completeness and whose count (the polite live region)
/// announces it. The panel's open state is NEVER touched here once a
/// load exists: a fill's row writes re-run this through the shared
/// invalidation and must leave the panel expanded (the bar's message
/// and count update in place instead).
fn refresh_fill_availability(doc: &Document) {
    let bar = element::<web_sys::HtmlButtonElement>(doc, FILL_BAR);
    let static_bar = element::<web_sys::HtmlElement>(doc, FILL_BAR_STATIC);
    if text_of(doc, "tx-load-evidence").is_empty() {
        bar.set_hidden(true);
        static_bar.set_hidden(false);
        element::<web_sys::HtmlElement>(doc, FILL_PANEL).set_hidden(true);
        return;
    }
    static_bar.set_hidden(true);
    bar.set_hidden(false);
    let rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let view = anvil_wasm::build::fill_bar_view(&rows);
    let state = match view.state {
        anvil_wasm::build::FillBarState::Complete => "complete",
        anvil_wasm::build::FillBarState::Missing => "missing",
    };
    bar.set_attribute("data-state", state).ok();
    element::<web_sys::HtmlElement>(doc, FILL_BAR_MESSAGE).set_text_content(Some(view.message));
    element::<web_sys::HtmlElement>(doc, FILL_BAR_COUNT).set_text_content(Some(&view.count));
    sync_bar_glyph(doc);
}

/// Sets one row input's value and fires the bubbling input event the
/// document-level listeners read (the shared invalidation and the
/// persistence save): validation, staleness invalidation, and
/// persistence all run exactly as if typed. The rows' controls carry
/// no ids; the field's position is the address (the driver's pattern).
/// One row control's input element, by field position.
fn row_input_control(row: &Element, field: usize) -> Option<HtmlInputElement> {
    let controls = row
        .query_selector_all("input, select")
        .expect("the row's controls query");
    let control = crate::dom::nodes(&controls).get(field)?.clone();
    control.dyn_into::<HtmlInputElement>().ok()
}

/// Sets one row control's value WITHOUT signaling: the quiet half of
/// a row edit. The batched apply writes every step quietly, then
/// signals the finished batch ONCE (one invalidation, one save, one
/// strip recompute) -- never one event per row.
fn write_row_input(row: &Element, field: usize, value: &str) {
    if let Some(input) = row_input_control(row, field) {
        input.set_value(value);
    }
}

/// One row edit the way a user's typing lands: the value written and
/// the input event dispatched (the shared invalidation reads it).
fn set_row_input_value(row: &Element, field: usize, value: &str) {
    let Some(input) = row_input_control(row, field) else {
        return;
    };
    input.set_value(value);
    let init = web_sys::EventInit::new();
    init.set_bubbles(true);
    let event = web_sys::Event::new_with_event_init_dict("input", &init)
        .expect("a bubbling input event builds");
    input.dispatch_event(&event).ok();
}

/// Applies a fill report to the rows: each filled entry's value and
/// script land in the row that shows the entry's OUTPOINT -- the row
/// whose txid and vout inputs carry the entry's strings (both sides
/// use the load path's exact Display form), by a dispatched input
/// event. Position is not the address: the rows are editable after a
/// load, so the Nth entry is not the Nth row. A filled entry whose
/// outpoint no row shows is skipped -- never written somewhere else
/// -- and the verdict names it "not filled". Returns the indexes per
/// outcome category: the UPDATES (a value or script actually
/// differed, so the row was written) and the ALREADY-matched (the row
/// carried the exact value and script, so nothing differed and
/// nothing was written -- a re-paste must not count as an update).
fn apply_fill(doc: &Document, fill: &anvil_wasm::build::PrevoutFillReport) -> (Vec<u32>, Vec<u32>) {
    let rows_list = element::<Element>(doc, INPUT_GROUP.rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the input rows query");
    let row_elements = crate::dom::nodes(&rows_list);
    // The same rows query the elements use, in the same order: one
    // read for the outpoint match, one handle for the write.
    let row_values = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let mut applied = Vec::new();
    let mut already = Vec::new();
    for entry in &fill.filled {
        let Some((row, fields)) = row_elements
            .iter()
            .zip(&row_values)
            .find(|(_, fields)| row_shows_outpoint(fields, &entry.txid, &entry.vout))
        else {
            continue;
        };
        if row_carries_details(fields, entry) {
            already.push(entry.index);
            continue;
        }
        set_row_input_value(row, 2, &entry.value_sats.to_string());
        set_row_input_value(row, 3, &entry.script_hex);
        applied.push(entry.index);
    }
    (applied, already)
}

/// Whether one row already carries EXACTLY the entry's value and
/// script: the re-paste's no-op case, counted as "already matched",
/// never as an update (the counts stay honest).
fn row_carries_details(fields: &[String], entry: &anvil_wasm::build::PrevoutFillRow) -> bool {
    match fields.get(2..4) {
        Some([sats, script]) => {
            sats.trim() == entry.value_sats.to_string() && script.trim() == entry.script_hex
        }
        _ => false,
    }
}

/// Whether one row's field values show the outpoint: the row's txid
/// and vout inputs match the entry's strings, trimmed. Both strings
/// come from the same Display forms the load path writes, so the
/// comparison is exact (a hand-edited txid simply stops matching).
fn row_shows_outpoint(fields: &[String], txid: &str, vout: &str) -> bool {
    match fields {
        [row_txid, row_vout, ..] => row_txid.trim() == txid && row_vout.trim() == vout,
        _ => false,
    }
}

/// The one apply path both fill buttons share: the outpoint-keyed
/// writes, the layered verdict, and the unresolved row's focus. The
/// rows were checked against the loaded transaction BEFORE the round
/// ran (rows_matching_load), so the writes land where the outpoints
/// say.
fn apply_or_refuse(
    doc: &Document,
    fill: &anvil_wasm::build::PrevoutFillReport,
    parents_provided: usize,
    fetch_failures: &[anvil_wasm::build::NamedFailure],
) {
    let (applied, already) = apply_fill(doc, fill);
    // The rows' fields AFTER the writes: the completeness map (the
    // report separates this round's updates from overall
    // completeness) and the rows' txids (a fetch failure names its
    // input through the txid the row shows).
    let row_fields = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let complete: Vec<bool> = row_fields
        .iter()
        .map(|fields| !anvil_wasm::build::row_misses_fill_details(fields))
        .collect();
    let input_txids: Vec<String> = row_fields
        .iter()
        .filter_map(|fields| fields.first().cloned())
        .collect();
    let report = anvil_wasm::build::prevout_fill_report(
        fill,
        parents_provided,
        &applied,
        &already,
        &complete,
        &input_txids,
        fetch_failures,
    );
    render_fill(doc, &report);
    focus_first_unresolved(doc);
}

/// The state both fill paths must establish BEFORE any work: a loaded
/// transaction whose inputs the current rows still show (same count,
/// same outpoints in the same order -- the fill matches the loaded
/// inputs and writes into the rows displaying them, so a drifted
/// draft has no honest write target). Returns the loaded hex so the
/// callers parse it once. On drift it renders the specific refusal
/// and returns None; the fetch path calls this before networking, so
/// a drifted draft sends zero requests.
fn rows_matching_load(doc: &Document) -> Option<String> {
    let tx_hex = text_of(doc, "tx-load-evidence");
    if tx_hex.is_empty() {
        render_no_load_refusal(doc);
        return None;
    }
    let view = match anvil_wasm::build::tx_load_view_typed(&tx_hex, load_profile(doc)) {
        Ok(view) => view,
        Err(error) => {
            render_fill_refusal(
                doc,
                &error.detail,
                "Reload the transaction above, then fill again.",
                None,
            );
            return None;
        }
    };
    let rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let drifted = rows.len() != view.inputs.len()
        || rows
            .iter()
            .zip(&view.inputs)
            .any(|(fields, input)| !match fields.as_slice() {
                [txid, vout, ..] => {
                    txid.trim() == input.previous_txid
                        && vout.trim() == input.previous_vout.to_string()
                }
                _ => false,
            });
    if !drifted {
        return Some(tx_hex);
    }
    let input_noun = if view.inputs.len() == 1 {
        "input"
    } else {
        "inputs"
    };
    render_fill_halt(
        doc,
        "Drift",
        &format!(
            "Loaded transaction: {} {input_noun}. Current draft: {}. Reload to restore the original {input_noun}.",
            view.inputs.len(),
            rows.len()
        ),
        "The fill matches the loaded transaction's inputs and writes into the rows that show them; these rows no longer do.",
        // The fetch path's fact: the refusal ran before networking.
        // The paste path has no network leg to stay silent about.
        if network_path(doc) {
            "No request was sent: nothing was fetched and nothing was filled."
        } else {
            "Nothing was filled: no row was written."
        },
        "Reloading replaces your edits to the draft.",
    );
    None
}

/// Whether the running fill can send requests (the drift refusal's
/// evidence names the un-sent request only on a network path): the
/// explorer fetch does; the paste path does not.
fn network_path(doc: &Document) -> bool {
    fill_method(doc) == FillMethod::Fetch
}

/// Focuses one row's control by row and field position (the fill
/// refusals' D-2-6: the offending row, not the container).
fn focus_row_input(doc: &Document, rows_id: &str, row_index: usize, field: usize) {
    let rows_list = element::<Element>(doc, rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the rows query");
    let rows = crate::dom::nodes(&rows_list);
    let Some(row) = rows.get(row_index) else {
        return;
    };
    let controls = row
        .query_selector_all("input, select")
        .expect("the row's controls query");
    if let Some(control) = crate::dom::nodes(&controls).get(field)
        && let Some(field_element) = control.dyn_ref::<HtmlElement>()
    {
        field_element.focus().ok();
    }
}

/// Renders the fill's layered verdict into the section's own slot,
/// and holds the verdict's severity on the bar: a rejected verdict
/// (a refusal, a stale or drifted round) leaves the error mark on
/// the collapsed bar's glyph until the next verdict or edit clears
/// it (the unresolved error stays visible when collapsed).
fn render_fill(doc: &Document, report: &anvil_wasm::report::InspectionReport) {
    let panel = element::<Element>(doc, FILL_VERDICT);
    crate::report_view::render(&panel, report);
    element::<web_sys::HtmlButtonElement>(doc, FILL_BAR)
        .set_attribute(
            "data-error",
            if report.badge.kind == anvil_wasm::report::BadgeKind::Rejected {
                "true"
            } else {
                "false"
            },
        )
        .ok();
    sync_bar_glyph(doc);
}

/// Renders the fill's refusal into the section's own slot: the SAME
/// direct report shape the halt verdicts use (no result-panel chrome,
/// so the slot never becomes a card inside the card), focusing the
/// offending field when the refusal names one (D-2-6).
fn render_fill_refusal(doc: &Document, detail: &str, corrective: &str, offending: Option<&str>) {
    let report = anvil_wasm::report::InspectionReport {
        heading: "Fill refused".into(),
        badge: anvil_wasm::report::Badge::new(
            anvil_wasm::report::BadgeKind::Rejected,
            "Needs attention",
        ),
        rows: vec![anvil_wasm::report::Row::text("What failed", detail)],
        evidence: vec![],
        verdict: anvil_wasm::report::Verdict {
            conclusion: detail.to_string(),
            reason: "The fill refused the request; nothing was computed, and everything you entered is still in place.".into(),
            evidence: vec![match offending {
                Some(field) => format!("Input refusal. Check field: {field}."),
                None => "Request refused before a result was available.".into(),
            }],
            next_action: corrective.to_string(),
        },
    };
    render_fill(doc, &report);
    if let Some(field) = offending {
        crate::dom::focus(doc, field);
    }
}

/// Refusal both fill paths share: the fill writes into the input rows
/// a load creates, so with nothing loaded it refuses and teaches.
fn render_no_load_refusal(doc: &Document) {
    render_fill_refusal(
        doc,
        "No transaction is loaded: the fill writes into the input rows a load creates.",
        "Load the transaction above first, then fill from the parents.",
        Some("tx-load-hex"),
    );
}

/// Focuses the first unresolved row's first missing field (the value,
/// else the script): the fill's after-action (D-2-6: the offender,
/// not the container).
fn focus_first_unresolved(doc: &Document) {
    let rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    for (row_index, fields) in rows.iter().enumerate() {
        if !anvil_wasm::build::row_misses_fill_details(fields) {
            continue;
        }
        let value_first = fields.get(2).is_some_and(|sats| sats.trim().is_empty());
        focus_row_input(
            doc,
            INPUT_GROUP.rows_id,
            row_index,
            if value_first { 2 } else { 3 },
        );
        return;
    }
}

/// "There is nothing to fetch" is NOT an error: every input already
/// carries its value and script, so the fetch had nothing to act on.
/// The verdict renders the informational treatment (the badge kind's
/// own data decides the styling, D-2-5), calm copy, no focus grab.
fn render_nothing_to_fetch(doc: &Document) {
    // The fill panel's own heading, an informational badge, and one
    // concise conclusion (the round-14 finding: the state is not
    // named three times).
    let report = anvil_wasm::report::InspectionReport {
        heading: "Fill previous output details".into(),
        badge: anvil_wasm::report::Badge::new(anvil_wasm::report::BadgeKind::Info, "Info"),
        rows: vec![],
        evidence: vec![],
        verdict: anvil_wasm::report::Verdict {
            conclusion: "Every input already has its amount and locking script.".into(),
            reason: "The fetch fills the rows that miss their amount or locking script; no row misses either.".into(),
            evidence: vec![],
            next_action: "Build the transaction when the rows are ready.".into(),
        },
    };
    render_fill(doc, &report);
}

/// The fill's halt verdicts (the drift refusal, the stale fetch
/// reply): a direct report, NOT the generic error renderer -- the
/// conclusion states the facts once (no repetition), the reason names
/// the mechanism, the evidence names what did not happen, and no
/// field-reference boilerplate appears (D-2-5, kept specific).
fn render_fill_halt(
    doc: &Document,
    label: &str,
    conclusion: &str,
    reason: &str,
    evidence: &str,
    next_action: &str,
) {
    let report = anvil_wasm::report::InspectionReport {
        heading: "Fill refused".into(),
        badge: anvil_wasm::report::Badge::new(anvil_wasm::report::BadgeKind::Rejected, label),
        rows: vec![],
        evidence: vec![],
        verdict: anvil_wasm::report::Verdict {
            conclusion: conclusion.into(),
            reason: reason.into(),
            evidence: vec![evidence.into()],
            next_action: next_action.into(),
        },
    };
    render_fill(doc, &report);
}

/// "Fill from pasted transactions": the loaded transaction's inputs
/// are matched against the pasted parents through the engine door,
/// the matches land in the rows as dispatched input events, and the
/// section's verdict reports the fill in layers (D-2-5).
fn fill_from_pasted(doc: &Document) {
    // The drift + no-load checks run before the paste parses.
    let Some(tx_hex) = rows_matching_load(doc) else {
        return;
    };
    let parents: Vec<String> = text_of(doc, "tx-fill-parents")
        .split([',', '\n'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect();
    if parents.is_empty() {
        render_fill_refusal(
            doc,
            "No parent transaction is pasted: the fill has nothing to match the inputs against.",
            "Paste the raw transactions that paid these inputs, then fill again.",
            Some("tx-fill-parents"),
        );
        return;
    }
    match anvil_wasm::build::tx_prevout_fill_typed(&tx_hex, &parents) {
        Ok(fill) => apply_or_refuse(doc, &fill, parents.len(), &[]),
        Err(error) => render_fill_refusal(
            doc,
            &error.detail,
            "Check every pasted transaction is complete, raw, and in hex, then fill again.",
            Some("tx-fill-parents"),
        ),
    }
}

/// "Fetch missing details from the explorer": one click fetches the
/// raw transactions for the input rows still missing their value or
/// script (the exact txid list from the rows, deduplicated in row
/// order), then runs the SAME fill path the paste button drives. A
/// click with nothing missing is an informational outcome, not an
/// error (the fill had nothing to act on); a fetch that brings back
/// nothing names every failure (D-2-6).
async fn fetch_and_fill(doc: &Document) {
    // The drift + no-load checks run BEFORE any networking: a draft
    // that no longer matches the loaded transaction sends nothing,
    // and the request list derives only from rows that do match it.
    let tx_hex = match rows_matching_load(doc) {
        Some(tx_hex) => tx_hex,
        None => return,
    };
    let base = text_of(doc, "tx-fill-endpoint");
    if base.is_empty() {
        render_fill_refusal(
            doc,
            "No explorer endpoint is set: the fetch has nowhere to ask.",
            "Enter the explorer's API base, or paste the parents instead.",
            Some("tx-fill-endpoint"),
        );
        return;
    }
    let txids = missing_txids(doc);
    if txids.is_empty() {
        render_nothing_to_fetch(doc);
        return;
    }
    if refuse_mistyped_txid(doc, &txids) {
        return;
    }
    let txid_list: Vec<String> = txids.iter().map(|(txid, _)| txid.clone()).collect();
    // The staleness snapshot: every invalidating edit bumps the
    // draft's revision; a change across the await means the rows
    // moved under the round, and the reply is discarded instead of
    // silently overwriting the newer draft.
    let revision = draft_revision();
    let fetch = anvil_wasm::explorer::tx_prevout_fetch_parents_typed(&base, &txid_list).await;
    if draft_revision() != revision {
        render_stale_halt(doc);
        return;
    }
    let parents: Vec<String> = fetch
        .fetched
        .iter()
        .map(|parent| parent.tx_hex.clone())
        .collect();
    let failures: Vec<anvil_wasm::build::NamedFailure> = fetch
        .failed
        .iter()
        .map(|failure| anvil_wasm::build::NamedFailure {
            txid: failure.txid.clone(),
            line: failure.cause.line(),
        })
        .collect();
    if parents.is_empty() {
        // One line per failed input (D-2-6, the round-11 finding):
        // the input number the row cards show plus the cause's plain
        // sentence, never the request URL, never the raw error dump.
        render_all_failed_refusal(
            doc,
            &txids,
            &failures,
            "explorer fetch",
            "The fill refused the request; nothing was computed, and everything you entered is still in place.",
            "Check the endpoint's spelling and the connection, or paste the parents instead.",
        );
        return;
    }
    match anvil_wasm::build::tx_prevout_fill_typed(&tx_hex, &parents) {
        Ok(fill) => apply_or_refuse(doc, &fill, parents.len(), &failures),
        Err(error) => render_fill_refusal(
            doc,
            &error.detail,
            "The fetched reply was not a usable transaction: check the endpoint, or paste the parents instead.",
            Some("tx-fill-endpoint"),
        ),
    }
}

/// The missing parents' txids, deduplicated in row order, each
/// carrying the first row that shows it (the verdict names a
/// mistyped row by that index). Both network fill methods share it.
fn missing_txids(doc: &Document) -> Vec<(String, usize)> {
    let mut txids: Vec<(String, usize)> = Vec::new();
    for (row_index, fields) in crate::rows::values(doc, INPUT_GROUP.rows_id)
        .iter()
        .enumerate()
    {
        if let [txid, _vout, sats, script, _script_sig, _witness, _sequence] = fields.as_slice()
            && (sats.trim().is_empty() || script.trim().is_empty())
        {
            let txid = txid.trim().to_string();
            if !txid.is_empty() && !txids.iter().any(|(seen, _)| *seen == txid) {
                txids.push((txid, row_index));
            }
        }
    }
    txids
}

/// A txid that cannot name a transaction is refused before the
/// round, naming its row (D-2-6): the typo lives in that row, and
/// the focus lands on its txid field. Returns true when the refusal
/// rendered (the caller stops there); the same form rule the
/// network doors enforce runs here first, so the refusal can be the
/// row's, which the wasm side cannot name.
fn refuse_mistyped_txid(doc: &Document, txids: &[(String, usize)]) -> bool {
    let Some((txid, row_index)) = txids
        .iter()
        .find(|(txid, _)| !anvil_wasm::explorer::txid_is_fetchable(txid))
    else {
        return false;
    };
    render_fill_refusal(
        doc,
        &format!(
            // Zero-based: the row cards' visible index (the shared row
            // pattern stamps "Input N"), so the refusal names the
            // row the user sees.
            "Input #{}'s transaction id {txid:?} is not 64 hexadecimal characters: no request can name a transaction with it.",
            row_index
        ),
        "Correct that row's transaction id, then fetch again.",
        None,
    );
    focus_row_input(doc, INPUT_GROUP.rows_id, *row_index, 0);
    true
}

/// The staleness halt both network paths share: the reply landed
/// after the rows moved, and filling it could overwrite newer edits.
fn render_stale_halt(doc: &Document) {
    render_fill_halt(
        doc,
        "Stale reply",
        "The draft changed while fetching. Nothing was filled.",
        "The reply landed after the rows changed; filling it could overwrite your newer edits.",
        "The reply was discarded; no row was written.",
        "Try again.",
    );
}

/// The every-request-failed refusal both network paths share (D-2-6,
/// the round-11 finding's one line per input, collapsed by the
/// round-23 finding): identical failure sentences across inputs
/// deduplicate to ONE evidence line naming the affected count, the
/// cause's plain words carry the fix question once, and the
/// conclusion states the outcome without repeating the explanation.
/// Never the request URL, never the raw error dump.
fn render_all_failed_refusal(
    doc: &Document,
    txids: &[(String, usize)],
    failures: &[anvil_wasm::build::NamedFailure],
    round_name: &str,
    reason: &str,
    corrective: &str,
) {
    let input_txids: Vec<String> = txids.iter().map(|(txid, _)| txid.clone()).collect();
    let report = anvil_wasm::report::InspectionReport {
        heading: "Fill refused".into(),
        badge: anvil_wasm::report::Badge::new(
            anvil_wasm::report::BadgeKind::Rejected,
            "Needs attention",
        ),
        rows: vec![],
        evidence: vec![],
        verdict: anvil_wasm::report::Verdict {
            conclusion: format!("The {round_name} brought back nothing."),
            reason: reason.to_string(),
            evidence: anvil_wasm::build::collapsed_fetch_failure_lines(&input_txids, failures),
            next_action: corrective.to_string(),
        },
    };
    render_fill(doc, &report);
}

/// The page's derived artifacts beyond the result panel (the reset
/// contract, D-2-2): the fill verdict slot describes the last fill,
/// so a changed draft -- a reload, a removed or added row, a profile
/// change -- clears it with everything else. What the user typed
/// stays; what the page derived never survives the change. The same
/// hook bumps the draft's revision (the fetch's staleness check) and
/// re-reads the fill availability + method visibility, whose state
/// the profile change's form reset rewinds without an event.
pub fn reset_artifacts() {
    bump_draft_revision();
    let doc = crate::dom::document();
    // The rate choice is a draft pref: it survives ordinary edits
    // (the held rate keeps driving the figures while the rows
    // change) and rewinds ONLY on the profile change's invalidation
    // (nav::invalidate_all; the armed clear replays that same path).
    // The move note is derived state too: it announces the LAST
    // arrangement edit, a reset rewound that draft, so it empties
    // with everything else (the region lives in the groups'
    // ReorderSpec; both arrangeable groups share the page's one
    // region, so the clear is idempotent).
    crate::rows::clear_move_note(&doc, &INPUT_GROUP);
    crate::rows::clear_move_note(&doc, &OUTPUT_GROUP);
    sync_fill_methods(&doc);
    // The held error mark dies with the verdict that set it: no
    // verdict, no error to keep visible. Cleared before the bar's
    // repaint, so one glyph sync reads both facts.
    element::<web_sys::HtmlButtonElement>(&doc, FILL_BAR)
        .set_attribute("data-error", "false")
        .ok();
    refresh_fill_availability(&doc);
    refresh_balance_strip(&doc);
    refresh_live_teachers(&doc);
    element::<Element>(&doc, FILL_VERDICT)
        .dyn_ref::<HtmlElement>()
        .expect("the fill verdict slot is an element")
        .set_hidden(true);
}

/// The hook `nav::show_page` runs when the page returns into view:
/// the rows' fill availability is recomputed from the storage the
/// boot-time restore just laid down (the restore holds the shared
/// invalidation off, so no reset ran).
pub fn on_page_shown(doc: &Document) {
    sync_fill_methods(doc);
    refresh_fill_availability(doc);
    refresh_balance_strip(doc);
    refresh_live_teachers(doc);
}

/// The editor's live teaching lines: the lock time field's
/// classification of its CURRENT value, and every input row's
/// sequence decomposition. Pure rendering over the engine's
/// classification (D-1-2); the text re-derives from the DOM facts on
/// the same paths the other derived state runs (the shared
/// invalidation's reset, the page show, the boot wire).
fn refresh_live_teachers(doc: &Document) {
    refresh_lock_time_note(doc);
    sync_sequence_notes(doc);
}

/// The lock time field's classification line: what the current value
/// means, the version-1 warning when it applies, and the
/// final-sequences interaction. An unparseable or out-of-range field
/// renders nothing (the build refusal owns that error, D-2-6).
fn refresh_lock_time_note(doc: &Document) {
    let note = element::<web_sys::HtmlElement>(doc, LOCK_TIME_NOTE);
    let parsed = match text_of(doc, "tx-locktime").parse::<u32>() {
        Ok(value) => value,
        Err(_) => {
            note.set_text_content(Some(""));
            return;
        }
    };
    note.set_text_content(Some(&anvil_wasm::build::lock_time_note(
        parsed,
        selected_version(doc),
        all_sequences_final(doc),
    )));
}

/// The version select's parsed value: the select carries only the
/// builder's three versions (the load path refuses anything else),
/// so the parse cannot fail; 2 is the markup default.
fn selected_version(doc: &Document) -> i32 {
    text_of(doc, "tx-version").parse().unwrap_or(2)
}

/// Whether every input row's sequence is the final marker (the lock
/// time's ignoring condition). No rows, or any unparseable sequence:
/// not final (the page never claims the interaction it cannot see).
fn all_sequences_final(doc: &Document) -> bool {
    let rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    !rows.is_empty()
        && rows.iter().all(|fields| {
            fields
                .get(SEQUENCE_FIELD)
                .and_then(|text| text.trim().parse::<u32>().ok())
                == Some(anvil_wasm::build::SEQUENCE_FINAL)
        })
}

/// Each input row's sequence decomposition line (the RBF answer,
/// rendered per row under the Sequence field): BIP 68's bits plus
/// BIP 125's verdict, from the engine's decomposition. The note span
/// is created on first sync; a rebuilt row (add, restore, load)
/// re-syncs on the same paths.
fn sync_sequence_notes(doc: &Document) {
    let container = element::<Element>(doc, INPUT_GROUP.rows_id);
    let rows = container
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the input rows query");
    for row in crate::dom::nodes(&rows) {
        let labels = crate::dom::nodes(
            &row.query_selector_all(".field")
                .expect("the row fields query"),
        );
        let Some(label) = labels.get(SEQUENCE_FIELD) else {
            continue;
        };
        let value = label
            .query_selector("input")
            .ok()
            .flatten()
            .and_then(|input| {
                input
                    .dyn_ref::<HtmlInputElement>()
                    .map(|input| input.value())
            })
            .unwrap_or_default();
        let note = match label.query_selector(".row-note").ok().flatten() {
            Some(note) => note,
            None => {
                let note = doc.create_element("span").expect("span creates");
                note.set_class_name("hint row-note");
                label.append_child(&note).ok();
                note
            }
        };
        note.set_text_content(Some(&anvil_wasm::build::sequence_note(&value)));
    }
}

/// Whether the select carries an option with this value (the loaded
/// version's check; the value attributes are the options' ids).
fn select_has_option(doc: &Document, id: &str, value: &str) -> bool {
    let select = element::<HtmlSelectElement>(doc, id);
    let mut child = select.first_element_child();
    while let Some(option) = child {
        if option.get_attribute("value").as_deref() == Some(value) {
            return true;
        }
        child = option.next_element_sibling();
    }
    false
}

fn build(doc: &Document) {
    let version = selected_version(doc);
    let locktime = match u64_of(
        doc,
        "tx-locktime",
        "Lock time (height or timestamp)",
        0..=u64::from(u32::MAX),
    ) {
        Ok(value) => value,
        Err(error) => {
            return super::fail(
                doc,
                "create-tx",
                "tx-locktime",
                "Enter a block height, timestamp or zero.",
                &error,
            );
        }
    };
    let profile_id = chain_profile_id(doc);
    let input_rows = crate::rows::values(doc, "tx-input-rows");
    let inputs = anvil_wasm::build::parse_input_rows(&input_rows);

    let output_rows = crate::rows::values(doc, "tx-output-rows");
    let outputs = anvil_wasm::build::parse_output_rows(&output_rows);

    // The over-spend check runs page-side so the offending output row's
    // amount field gets the focus (D-2-6); the engine's door keeps its
    // own authoritative refusal. A rendered refusal ends the step.
    if let (Ok(inputs), Ok(outputs)) = (&inputs, &outputs)
        && check_over_spend(doc, inputs, outputs)
    {
        return;
    }

    run(
        doc,
        "create-tx",
        "tx-output-rows",
        "Review the amounts: outputs cannot exceed inputs.",
        move |doc| {
            let args = anvil_wasm::build::BuildArgs {
                inputs: inputs?,
                outputs: outputs?,
                version,
                locktime: u32::try_from(locktime)
                    .map_err(|_| anvil_wasm::error::WasmError::msg("lock time must fit 32 bits"))?,
                profile_id: profile_id.clone(),
            };
            let view = anvil_wasm::build::build_tx_typed(&args)?;
            // The built hex lands in a hidden field for the Verify carry.
            if let Some(field) = doc.get_element_by_id("create-tx-result-hex") {
                field
                    .dyn_ref::<HtmlInputElement>()
                    .expect("the hex carry field is an input")
                    .set_value(&view.unsigned_tx_hex);
            }
            next_state(doc, "create-tx", "built", "Verify transaction");
            Ok(anvil_wasm::build::build_report(&view))
        },
    );
    append_result_copies(doc);
}

/// The built artifact's copies (the user's order): the hex sits in a
/// read-only field (one click selects it all; the browser's copy
/// does the rest) with a one-click copy, and a second button copies
/// the same transaction wrapped as a Base64 PSBT (BIP 174's creator
/// form, built in-process from the same hex).
fn append_result_copies(doc: &Document) {
    let hex = text_of(doc, "create-tx-result-hex");
    if hex.is_empty() {
        return;
    }
    let panel = crate::dom::result_panel(doc, "create-tx");
    let row = crate::dom::el(doc, "div", "result-copies");
    append_copy_group(doc, &row, "Built transaction hex", "Copy hex", &hex);
    // The PSBT export's two forms: when the build edits a loaded
    // PSBT, the export carries THAT PSBT's per-input maps (the
    // witness and redeem scripts, UTXO data, derivations, and
    // signatures the signer's tool supplied) matched by outpoint --
    // a creator-form skeleton would strip them, and the re-imported
    // PSBT reports a missing WitnessScript and cannot sign. The
    // label says how many input maps rode.
    let source_psbt = text_of(doc, "tx-load-psbt");
    if source_psbt.is_empty() {
        match anvil_wasm::build::unsigned_tx_psbt_base64(&hex) {
            Ok(psbt) => append_copy_group(
                doc,
                &row,
                "Built transaction as PSBT (base64)",
                "Copy as PSBT",
                &psbt,
            ),
            Err(error) => psbt_copy_unavailable(doc, &row, &error.detail),
        }
    } else {
        match anvil_wasm::build::built_psbt_roundtrip_view(&source_psbt, &hex) {
            Ok(view) => {
                // The divergence account: a carried input whose
                // page-applied material the maps do not hold makes
                // the exported PSBT's wire form differ from the built
                // hex -- named here, never silent.
                let diverged = if view.diverged_inputs > 0 {
                    format!(
                        "; {} input(s) carry page material the maps do not hold",
                        view.diverged_inputs
                    )
                } else {
                    String::new()
                };
                append_copy_group(
                    doc,
                    &row,
                    &format!(
                        "Built transaction as PSBT (base64, {} of {} input maps carried{})",
                        view.carried_inputs, view.input_count, diverged
                    ),
                    "Copy as PSBT",
                    &view.psbt_base64,
                )
            }
            Err(error) => psbt_copy_unavailable(doc, &row, &error.detail),
        }
    }
    panel.append_child(&row).ok();
}

/// The honest disabled copy button for an export the wrap refused.
fn psbt_copy_unavailable(doc: &Document, row: &web_sys::Element, detail: &str) {
    let button = crate::dom::el_text(doc, "button", "secondary", "Copy as PSBT");
    button
        .set_attribute("title", &format!("PSBT unavailable: {detail}"))
        .ok();
    button.set_attribute("disabled", "").ok();
    row.append_child(&button).ok();
}

/// One copy group: the serialized artifact sits in a read-only
/// multi-line textarea (one click selects it all; the browser's copy
/// works even where the async clipboard does not) with its copy
/// button under it.
fn append_copy_group(
    doc: &Document,
    row: &web_sys::Element,
    label: &str,
    button_label: &str,
    text: &str,
) {
    let group = crate::dom::el(doc, "div", "result-copy");
    let area = doc
        .create_element("textarea")
        .expect("the result area creates");
    let area = area
        .dyn_ref::<HtmlTextAreaElement>()
        .expect("the result area is a textarea")
        .clone();
    area.set_class_name("mono result-hex-field");
    area.set_read_only(true);
    area.set_attribute("spellcheck", "false").ok();
    area.set_attribute("rows", "4").ok();
    area.set_attribute("aria-label", label).ok();
    area.set_value(text);
    let for_select = area.clone();
    crate::dom::listen(
        area.dyn_ref::<web_sys::EventTarget>()
            .expect("a textarea is an event target"),
        "focus",
        move |_: web_sys::Event| {
            for_select.select();
        },
    );
    group.append_child(&area).ok();
    group
        .append_child(&copy_button(doc, button_label, text))
        .ok();
    row.append_child(&group).ok();
}

/// One clipboard-copy button: one window-eval statement writes the
/// text through the async clipboard and flips the button's own label
/// to the ack (the resolved or the rejected side). A refused write
/// (a non-secure context, a denied permission) reads the honest
/// "Could not copy"; the field above stays for select-and-copy.
fn copy_button(doc: &Document, label: &str, text: &str) -> web_sys::Element {
    let button = crate::dom::el_text(doc, "button", "secondary", label);
    button.set_attribute("type", "button").ok();
    let text = text.to_string();
    crate::dom::wire_clipboard_copy(
        button
            .dyn_ref::<web_sys::HtmlButtonElement>()
            .expect("a button is a button"),
        move || Some(text.clone()),
    );
    button
}

/// The over-spend check, page-side render only: the engine's pure
/// verdict (`over_spend_offender`) names the output row that pushed
/// the total past the inputs and the shortfall; this focuses THAT
/// row's amount field (D-2-6: the offender, not the container) and
/// renders the engine's figure. The engine's door keeps its own
/// authoritative refusal (tested in the export layer); this exists
/// for the focus.
fn check_over_spend(
    doc: &Document,
    inputs: &[anvil_wasm::build::InputRow],
    outputs: &[anvil_wasm::build::OutputRow],
) -> bool {
    let Some((offending, shortfall_sats)) = anvil_wasm::build::over_spend_offender(inputs, outputs)
    else {
        return false;
    };
    let error = anvil_wasm::error::WasmError::msg(format!(
        "Outputs exceed inputs by {} sats. Reduce a payment or add funds.",
        shortfall_sats
    ));
    let panel = crate::dom::result_panel(doc, "create-tx");
    crate::report_view::render_error(
        &panel,
        &error.detail,
        "Reduce a payment or add funds, then create again.",
        None,
    );
    let rows = element::<Element>(doc, "tx-output-rows")
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the output rows query");
    if let Some(row) = crate::dom::nodes(&rows).get(offending) {
        let amount = row
            .query_selector_all("input")
            .expect("the row's inputs query");
        if let Some(field) = crate::dom::nodes(&amount).pop()
            && let Some(field) = field.dyn_ref::<web_sys::HtmlElement>()
        {
            field.focus().ok();
        }
    }
    true
}

// --- balance strip: the remainder line under the outputs -----------------

/// The strip's element ids: the persistent line under the outputs list,
/// its two state actions, and the change editor the positive state
/// opens (the consultation's surface, computed by the wasm doors).
const BALANCE_LINE: &str = "tx-balance-line";
const BALANCE_ACTION: &str = "tx-balance-action";
const SUGGEST_TOGGLE: &str = "tx-suggest-toggle";
const SUGGEST_BAR_GLYPH: &str = "tx-suggest-bar-glyph";
const SUGGEST_PANEL: &str = "tx-suggest-panel";
const SUGGEST_TITLE: &str = "tx-suggest-title";
const SUGGEST_TEACH: &str = "tx-suggest-teach";
const SUGGEST_FACTS: &str = "tx-suggest-facts";
const SUGGEST_ROWS: &str = "tx-suggest-rows";
const SUGGEST_PLANS: &str = "tx-suggest-plans";
const SUGGEST_NONE: &str = "tx-suggest-none";
const SUGGEST_LAST: &str = "tx-suggest-last";
/// The rate selector's ids (the panel's top block): the block, the
/// stepper's two buttons flanking the one inline numeric field, the
/// figures line, the field's live parse line, and the section's own
/// check row (the default-rate fact, the checklist's icon language).
const RATE_CHECK_LABEL: &str = "tx-rate-check-label";
const RATE_CHECK_ICON: &str = "tx-rate-check-icon";
const SUGGEST_RATE_STEP_DOWN: &str = "tx-suggest-rate-step-down";
const SUGGEST_RATE_STEP_UP: &str = "tx-suggest-rate-step-up";
const SUGGEST_RATE_INPUT: &str = "tx-suggest-rate-input";
const SUGGEST_RATE_FIGURES: &str = "tx-suggest-rate-figures";
const SUGGEST_RATE_REFUSAL: &str = "tx-suggest-rate-refusal";
const CHANGE_EDITOR: &str = "tx-change-editor";
const CHANGE_ADDRESS: &str = "tx-change-address";
const CHANGE_AMOUNT: &str = "tx-change-amount";
const CHANGE_FEE: &str = "tx-change-fee";
const CHANGE_NOTE: &str = "tx-change-note";
const CHANGE_CONFIRM: &str = "tx-change-confirm";
const CHANGE_CANCEL: &str = "tx-change-cancel";

/// Wires the strip's controls: the positive state's change action,
/// the suggestions toggle (the over-assigned state's panel), the
/// editor's address input (the plan recomputes on every edit), and
/// its confirm and cancel buttons.
fn wire_balance_strip(doc: &Document) {
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, BALANCE_ACTION),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            open_change_editor(&doc);
        },
    );
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            let open = element::<web_sys::HtmlButtonElement>(&doc, SUGGEST_TOGGLE)
                .get_attribute("aria-expanded")
                .as_deref()
                == Some("true");
            set_suggest_expanded(&doc, !open);
        },
    );
    crate::dom::listen(
        &element::<web_sys::HtmlInputElement>(doc, CHANGE_ADDRESS),
        "input",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            refresh_change_plan(&doc);
        },
    );
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, CHANGE_CONFIRM),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            confirm_change_output(&doc);
        },
    );
    crate::dom::listen(
        &element::<web_sys::HtmlButtonElement>(doc, CHANGE_CANCEL),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            close_change_editor(&doc);
            refresh_balance_strip(&doc);
        },
    );
    // The add-input state keeps its TEXT suggestion only (no
    // button): adding an input stays the user's own click on the
    // Inputs group's own add control.
    wire_suggest_rate_selector(doc);
}

// The chosen rate on the FIXED-POINT milli basis (1 sat/vByte =
// 1,000; never a float). ONE spin box shows and edits it: the field
// always carries the canonical text of the rate driving the
// figures, the minus/plus buttons step by 0.1 sats/vByte (Shift
// for the 1-sat coarse step), and the arrow keys match the
// buttons. The
// rate is a draft pref (D-2-9): every choice persists (the milli
// figure under persist's rate-choice key), a boot restores it, and
// only the profile change's and the armed clear's invalidation
// rewind it to the policy rate. It starts at the policy rate (the
// transaction's current fee basis) when nothing valid is stored.
thread_local! {
    static RATE_MILLI: std::cell::Cell<u64> =
        const { std::cell::Cell::new(anvil_wasm::build::DUST_POLICY_RATE_MILLI) };
    // The import's rate-adoption gate: false on a fresh load, set
    // the first time the loaded transaction's own exact rate lands
    // in the box. After it, the box is the user's to edit and
    // nothing adopts again until the next import.
    static RATE_ADOPTED: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// The selected rate on the milli basis (the doors' fee basis for the
/// whole panel).
fn selected_rate() -> u64 {
    RATE_MILLI.with(|rate| rate.get())
}

/// The selection's ONE write: stores the draft pref (the milli
/// figure), re-renders the spin box, then invalidates every shown
/// plan and pending selection and recomputes the panel at the new
/// basis. The clear runs BEFORE the recompute, so no figure from the
/// old rate survives the change.
fn set_rate_selection(doc: &Document, rate_milli: u64) {
    RATE_MILLI.with(|rate| rate.set(rate_milli));
    crate::persist::save_rate_choice(rate_milli);
    render_rate_selector(doc);
    clear_suggestions(doc);
    // The strip re-renders at the new basis (its own refresh), and
    // the expanded panel's re-render rides that refresh: the panel
    // and the strip move to the chosen basis in the one pass.
    refresh_balance_strip(doc);
}

/// The chosen rate's rewind: back to the policy rate, the stored
/// choice pruned. The PROFILE CHANGE's invalidation is the one
/// caller (the armed clear replays the same path): it must never run
/// on an ordinary edit, or an edit's own change event would wipe the
/// selection while the draft changes (D-2-2: the pref follows the
/// profile, not every edit).
pub fn reset_rate_selection(doc: &Document) {
    RATE_MILLI.with(|rate| rate.set(anvil_wasm::build::DUST_POLICY_RATE_MILLI));
    crate::persist::clear_rate_choice();
    element::<web_sys::HtmlElement>(doc, SUGGEST_RATE_REFUSAL).set_text_content(Some(""));
    render_rate_selector(doc);
    show_custom_rate_text(doc);
}

/// The chosen rate restored at boot (the persisted draft pref): the
/// stored milli figure, garbage pruned by the persist layer. Nothing
/// stored keeps the policy rate default.
fn restore_rate_selection(doc: &Document) {
    if let Some(rate_milli) = crate::persist::restore_rate_choice() {
        RATE_MILLI.with(|rate| rate.set(rate_milli));
    }
    render_rate_selector(doc);
    show_custom_rate_text(doc);
}

/// The spin box's DOM projection: the step buttons carry their
/// honest disabled states at the bounds, and the section's check
/// row reads the held rate (the default passes, a custom choice
/// dashes). The FIELD TEXT is not
/// written here: a live parse would otherwise rewrite the user's
/// mid-typing text (typing "3.05" would canonicalize the "3.0"
/// prefix to "3" and the next keystroke would read "35"). The text
/// is written by the explicit paths only (a step, the boot
/// restore, the panel reopen, and the edit-completion
/// canonicalize below).
fn render_rate_selector(doc: &Document) {
    let rate = selected_rate();
    element::<web_sys::HtmlButtonElement>(doc, SUGGEST_RATE_STEP_DOWN)
        .set_disabled(!anvil_wasm::build::can_step_rate_down(rate));
    element::<web_sys::HtmlButtonElement>(doc, SUGGEST_RATE_STEP_UP)
        .set_disabled(!anvil_wasm::build::can_step_rate_up(rate));
    // The section's own check row (the checklist's icon language):
    // the default rate is the passing fact (nothing to fix), a
    // custom choice is the muted dash - a deliberate choice, not a
    // defect. The rate never reaches a failed state here: a refused
    // entry does not store, and the refusal line names the bounds.
    let (label, (glyph, class, aria)) = if rate == anvil_wasm::build::DUST_POLICY_RATE_MILLI {
        (
            format!(
                "At the default rate ({} sats/vByte)",
                anvil_wasm::build::DUST_POLICY_SAT_PER_VBYTE
            ),
            check_icon(anvil_wasm::build::CheckState::Passed),
        )
    } else {
        (
            format!(
                "Custom rate ({} sats/vByte)",
                anvil_wasm::build::canonical_rate_text(rate)
            ),
            // The dash's class and glyph, but the row's own truth:
            // the choice is KNOWN custom, not an unknown fact.
            ("\u{2013}", "check-icon check-unknown", "Custom"),
        )
    };
    element::<web_sys::HtmlElement>(doc, RATE_CHECK_LABEL).set_text_content(Some(&label));
    let icon = element::<web_sys::HtmlElement>(doc, RATE_CHECK_ICON);
    icon.set_text_content(Some(glyph));
    icon.set_class_name(class);
    icon.set_attribute("aria-label", aria).ok();
}

/// The spin box field's programmatically-written text: the held
/// rate's canonical form. The typed path never runs this (the
/// entered text stays in place until editing completes, D-2-6); the
/// stepper's steps, the boot restore, the panel reopen, and the
/// edit-completion canonicalize do (the field always shows
/// the figure that is driving the figures once the user is not
/// mid-edit).
fn show_custom_rate_text(doc: &Document) {
    let rate = selected_rate();
    element::<web_sys::HtmlInputElement>(doc, SUGGEST_RATE_INPUT)
        .set_value(&anvil_wasm::build::canonical_rate_text(rate));
}

/// The custom field's empty-state helper (D-2-3's imperative voice):
/// the decimal rule in one short sentence, the cap grouped like
/// every displayed sat figure.
fn custom_rate_empty_hint() -> String {
    format!(
        "Enter a fee rate from 0.001 to {} sats/vByte, up to three decimals.",
        anvil_wasm::support::grouped(anvil_wasm::build::CUSTOM_RATE_CAP_SAT_PER_VBYTE)
    )
}

/// The custom rate field's parse: the wasm door's decimal-string
/// validator (up to three decimals, positive, capped), returning the
/// rate on the milli basis the doors compute at.
fn parse_custom_rate(text: &str) -> Result<u64, anvil_wasm::error::WasmError> {
    anvil_wasm::build::validate_rate_sat_per_vbyte(text)
}

/// The stepper's direction: which end the step moves toward. A
/// distinct enum, not a bool, so the two step sites read their
/// intent and a third direction must be decided deliberately.
#[derive(Debug, Clone, Copy)]
enum StepDirection {
    Up,
    Down,
}

/// One stepper step from the held rate: the stepped rate becomes the
/// selection (stored with the rest of the pref), the field takes the
/// canonical rendering, and the live parse line re-derives (a step
/// always lands on a valid rate, so it clears a typed refusal).
fn step_custom_rate(doc: &Document, direction: StepDirection, coarse: bool) {
    let held = selected_rate();
    let step_milli = if coarse {
        anvil_wasm::build::CUSTOM_RATE_COARSE_STEP_MILLI
    } else {
        anvil_wasm::build::CUSTOM_RATE_STEP_MILLI
    };
    let next = match direction {
        StepDirection::Up => anvil_wasm::build::step_rate_up_milli(held, step_milli),
        StepDirection::Down => anvil_wasm::build::step_rate_down_milli(held, step_milli),
    };
    set_rate_selection(doc, next);
    show_custom_rate_text(doc);
    refresh_custom_rate_line(doc);
}

/// Wires the spin box's controls: the minus/plus buttons (a 0.1
/// sats/vByte step; Shift for the 1-sats/vByte coarse step), the field's
/// arrow keys (matching the buttons), and the field's live parse (a
/// valid rate recomputes the panel, a refused one keeps the last
/// figures and names the bounds).
fn wire_suggest_rate_selector(doc: &Document) {
    for (id, direction) in [
        (SUGGEST_RATE_STEP_DOWN, StepDirection::Down),
        (SUGGEST_RATE_STEP_UP, StepDirection::Up),
    ] {
        crate::dom::listen(
            &element::<web_sys::HtmlButtonElement>(doc, id),
            "click",
            move |event: web_sys::Event| {
                let coarse = event
                    .dyn_ref::<web_sys::MouseEvent>()
                    .is_some_and(|mouse| mouse.shift_key());
                let doc = crate::dom::document();
                step_custom_rate(&doc, direction, coarse);
            },
        );
    }
    // The field's arrow keys step too (the spin-box semantics,
    // hand-rolled: no native number parsing anywhere). Shift = the
    // coarse step, matching the buttons. Every other key edits the
    // text; the input event's parse handles it.
    let input = element::<web_sys::HtmlInputElement>(doc, SUGGEST_RATE_INPUT);
    crate::dom::listen(
        input
            .dyn_ref::<web_sys::EventTarget>()
            .expect("an input is an event target"),
        "keydown",
        move |event: web_sys::Event| {
            let key_event = event
                .dyn_ref::<web_sys::KeyboardEvent>()
                .expect("a keydown is a keyboard event");
            let direction = match key_event.key().as_str() {
                "ArrowUp" => Some(StepDirection::Up),
                "ArrowDown" => Some(StepDirection::Down),
                // Every other key edits the text (raw input, the
                // parse boundary owns it).
                _ => None,
            };
            let Some(direction) = direction else {
                return;
            };
            // The step consumes the key: the caret must not move.
            event.prevent_default();
            let doc = crate::dom::document();
            step_custom_rate(&doc, direction, key_event.shift_key());
        },
    );
    crate::dom::listen(
        &element::<web_sys::HtmlInputElement>(doc, SUGGEST_RATE_INPUT),
        "input",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            let text = text_of(&doc, SUGGEST_RATE_INPUT);
            if text.trim().is_empty() {
                element::<web_sys::HtmlElement>(&doc, SUGGEST_RATE_REFUSAL)
                    .set_text_content(Some(&custom_rate_empty_hint()));
                return;
            }
            match parse_custom_rate(&text) {
                Ok(rate) => {
                    element::<web_sys::HtmlElement>(&doc, SUGGEST_RATE_REFUSAL)
                        .set_text_content(Some(""));
                    set_rate_selection(&doc, rate);
                }
                Err(error) => {
                    // The refusal names the bounds; the entered text
                    // stays in the field and the last rate keeps
                    // driving the figures (never a silent change).
                    element::<web_sys::HtmlElement>(&doc, SUGGEST_RATE_REFUSAL)
                        .set_text_content(Some(&error.detail));
                }
            }
        },
    );
    // The edit's completion canonicalizes: on the change event (the
    // field loses focus or the entry commits), a parseable text takes
    // the held rate's canonical rendering. Typing "3.05" thus ends
    // with "3.05" in the field; the live parse never rewrote it.
    crate::dom::listen(
        &element::<web_sys::HtmlInputElement>(doc, SUGGEST_RATE_INPUT),
        "change",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            let text = text_of(&doc, SUGGEST_RATE_INPUT);
            if parse_custom_rate(&text).is_ok() {
                show_custom_rate_text(&doc);
            }
        },
    );
}

/// The custom field's live line, for the mode's entry (the field's
/// own input handler covers typing): the imperative helper when
/// empty, the parse refusal when invalid, clear when valid.
fn refresh_custom_rate_line(doc: &Document) {
    let text = text_of(doc, SUGGEST_RATE_INPUT);
    let refusal = element::<web_sys::HtmlElement>(doc, SUGGEST_RATE_REFUSAL);
    if text.trim().is_empty() {
        refusal.set_text_content(Some(&custom_rate_empty_hint()));
        return;
    }
    match parse_custom_rate(&text) {
        Ok(_) => refusal.set_text_content(Some("")),
        Err(error) => refusal.set_text_content(Some(&error.detail)),
    }
}

/// The strip's state from the rows: completeness checked page-side
/// (string facts), the money math in the wasm doors (D-1-2). The fee
/// basis: the loaded transaction's own unedited rows (every field the
/// load set still matches) run the EXACT basis, the signed
/// transaction's own truth; every other draft the rate estimate.
enum StripView {
    Unknown(String),
    Computed(anvil_wasm::build::BalanceView),
}

/// The strip's balance at one fee basis: completeness checked
/// page-side, the money math in the wasm doors (D-1-2).
fn apply_loaded_spend_weights(doc: &Document, inputs: &mut [anvil_wasm::build::BalanceInput]) {
    let Some(weights) = loaded_spend_weights(doc) else {
        return;
    };
    let Some(load_inputs) = loaded_inputs(doc) else {
        return;
    };
    // The outpoint match: each row takes its own loaded input's
    // spend fact; a row the load does not name keeps the class
    // canonical's path (the row may be the user's own).
    for input in inputs.iter_mut() {
        let position = load_inputs.iter().position(|loaded| {
            loaded.previous_txid == input.previous_txid.trim()
                && loaded.previous_vout == input.previous_vout
        });
        // A zero weight is an ABSENCE, not a fact: an unsigned
        // serialization carries no scriptSig and no witness, so its
        // per-input cost is the skeleton's zero -- shadowing the
        // class canonical with it read the fee rate over the
        // UNSIGNED size (1.08 where the signed truth was 0.80). A
        // signed input's real weight is never zero, so only real
        // facts ride.
        if let Some(position) = position
            && let Some(weight) = weights.get(position)
            && *weight > 0
        {
            input.spend_weight_wu = Some(*weight);
        }
    }
}

/// The loaded transaction's own inputs (the outpoints), when the load
/// box still holds a decodable transaction.
fn loaded_inputs(doc: &Document) -> Option<Vec<anvil_wasm::build::LoadInputRow>> {
    let hex = text_of(doc, "tx-load-evidence");
    if hex.trim().is_empty() {
        return None;
    }
    anvil_wasm::build::tx_load_view_typed(&hex, load_profile(doc))
        .ok()
        .map(|view| view.inputs)
}

/// The loaded transaction's own per-input spend weights, in input
/// order. None when the load box is empty or no longer decodes.
fn loaded_spend_weights(doc: &Document) -> Option<Vec<u64>> {
    let hex = text_of(doc, "tx-load-evidence");
    if hex.trim().is_empty() {
        return None;
    }
    anvil_wasm::tx::tx_input_spend_weights_typed(&hex).ok()
}

/// The strip's fee basis: a loaded, unedited draft's own serialized
/// size is the truth (the skeleton estimate would misrate it); the
/// shared choice, so every recompute agrees with the strip.
fn current_fee_basis(doc: &Document) -> anvil_wasm::build::FeeBasis {
    if !draft_is_loaded_unedited(doc) {
        return anvil_wasm::build::FeeBasis::Estimated;
    }
    match anvil_wasm::tx::tx_decode_typed(&text_of(doc, "tx-load-evidence")) {
        Ok(report) => {
            // The Exact basis is the loaded transaction's truth ONLY
            // when the serialization carries its inputs' material: an
            // UNSIGNED load's size is the skeleton's (no scriptSig,
            // no witness), and rating the fee over it reported rates
            // the signed transaction will never pay. A bare input
            // downgrades the basis to the estimate, whose class
            // canonicals grow the skeleton by the real spend weights.
            let carries_material = report.inputs.iter().all(|input| {
                !input.script_sig_hex.trim().is_empty() || !input.witness_items.is_empty()
            });
            if !carries_material {
                return anvil_wasm::build::FeeBasis::Estimated;
            }
            match u64::try_from(report.vsize) {
                Ok(actual_vsize) => anvil_wasm::build::FeeBasis::Exact { actual_vsize },
                // Unreachable for a transaction that loaded; the honest
                // downgrade keeps the strip alive regardless.
                Err(_) => anvil_wasm::build::FeeBasis::Estimated,
            }
        }
        Err(_) => anvil_wasm::build::FeeBasis::Estimated,
    }
}

fn balance_view(doc: &Document, fee_rate_milli: u64) -> StripView {
    let input_rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let output_rows = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    if output_rows
        .iter()
        .any(|fields| fields.get(2).is_none_or(|sats| sats.trim().is_empty()))
    {
        return StripView::Unknown("fill the output amounts first".into());
    }
    let inputs = match anvil_wasm::build::parse_balance_inputs(&input_rows) {
        Ok(mut inputs) => {
            apply_loaded_spend_weights(doc, &mut inputs);
            inputs
        }
        Err(_) => return StripView::Unknown("fill input details first".into()),
    };
    let outputs = match anvil_wasm::build::parse_output_rows(&output_rows) {
        Ok(outputs) => outputs,
        Err(_) => return StripView::Unknown("check the output amounts".into()),
    };
    let basis = current_fee_basis(doc);
    match anvil_wasm::build::balance_view_typed(
        &inputs,
        &outputs,
        &chain_profile_id(doc),
        fee_rate_milli,
        basis,
    ) {
        Ok(view) => StripView::Computed(view),
        Err(_) => StripView::Unknown("check the entered amounts".into()),
    }
}

/// Whether the draft is exactly the loaded transaction: the page
/// hands the engine the load box's hex, the profile, the version and
/// lock time field texts, and the rows' field vectors; the engine's
/// pure verdict decides. The match is CONTENT-KEYED, not
/// position-keyed: the reorder arrows swap rows without changing any
/// row's content, so the match survives them. The exact fee basis
/// rides this: the signed transaction's own in-minus-out truth only
/// describes the transaction it was loaded from.
fn draft_is_loaded_unedited(doc: &Document) -> bool {
    anvil_wasm::build::draft_is_loaded_unedited(
        &text_of(doc, "tx-load-evidence"),
        load_profile(doc),
        &element::<HtmlSelectElement>(doc, "tx-version").value(),
        &element::<HtmlInputElement>(doc, "tx-locktime").value(),
        &crate::rows::values(doc, INPUT_GROUP.rows_id),
        &crate::rows::values(doc, OUTPUT_GROUP.rows_id),
    )
}

/// The strip's fee note at one fee basis. The ACTUAL fee renders
/// whenever every prevout amount is known ("Fee:", the draft's own
/// truth; rate-independent, so no rate is named), with the diverging
/// TARGET (the estimate at the selected rate) beside it when they
/// differ. The estimate-only figure keeps the estimated label (with
/// the rate named when the basis is not the policy rate) - some
/// prevout amount is still unknown, so there is no actual fee to
/// show. The absent figure (the outputs already above the inputs: no
/// fee exists) names nothing here; the deficit wording rides the
/// state's own line.
fn fee_note(view: &anvil_wasm::build::BalanceView, fee_rate_milli: u64) -> String {
    // The transaction's own rate beside its fee: the figure the user
    // inspecting a loaded transaction reads (never the selected
    // editing rate). Present exactly when the fee figure carries the
    // real fee.
    let effective = || {
        view.effective_rate_milli
            .map(|rate| {
                format!(
                    " \u{b7} {} sats/vByte effective",
                    anvil_wasm::build::canonical_rate_text(rate)
                )
            })
            .unwrap_or_default()
    };
    match view.fee {
        anvil_wasm::build::FeeFigure::Exact { fee_sats } => {
            format!(
                " \u{b7} Fee: {} sats{}",
                anvil_wasm::support::grouped(fee_sats),
                effective()
            )
        }
        anvil_wasm::build::FeeFigure::ExactWithTarget {
            actual_sats,
            target_sats,
        } => {
            format!(
                " \u{b7} Fee: {} sats{} \u{b7} Target fee at {} sats/vByte: {} sats",
                anvil_wasm::support::grouped(actual_sats),
                effective(),
                anvil_wasm::build::canonical_rate_text(fee_rate_milli),
                anvil_wasm::support::grouped(target_sats)
            )
        }
        anvil_wasm::build::FeeFigure::Estimated { fee_sats } => {
            strip_fee_note(fee_sats, fee_rate_milli)
        }
        anvil_wasm::build::FeeFigure::Absent => String::new(),
    }
}

/// The strip's fee note at the estimate basis: the estimated fee the
/// remaining figure already subtracts, with the rate named when the
/// basis is not the policy rate (the honest label for a chosen
/// basis; the policy basis is the strip's standing assumption).
fn strip_fee_note(estimated_fee_sats: u64, fee_rate_milli: u64) -> String {
    if fee_rate_milli == anvil_wasm::build::DUST_POLICY_RATE_MILLI {
        format!(
            " \u{b7} Estimated fee so far: {} sats",
            anvil_wasm::support::grouped(estimated_fee_sats)
        )
    } else {
        format!(
            " \u{b7} Estimated fee so far: {} sats at {} sats/vByte",
            anvil_wasm::support::grouped(estimated_fee_sats),
            anvil_wasm::build::canonical_rate_text(fee_rate_milli)
        )
    }
}

/// The unknown state's line: the reason the strip cannot compute.
fn unknown_strip_line(reason: &str) -> String {
    format!("Remaining: unknown ({reason})")
}

/// The strip's line for one computed balance at one fee basis: the
/// ONE constructor every render path shares. The visible
/// reconciliation (the round-14 finding) rides it: the fee the
/// remaining figure already subtracts sits on the line, so
/// "remaining" reconciles against the totals the user entered. The
/// exact basis reads "Fee:" (the signed tx's own truth); the
/// estimate basis "Estimated fee so far:".
fn balance_strip_line(view: &anvil_wasm::build::BalanceView, fee_rate_milli: u64) -> String {
    let note = fee_note(view, fee_rate_milli);
    match &view.state {
        anvil_wasm::build::BalanceState::Unknown { reason } => unknown_strip_line(reason),
        anvil_wasm::build::BalanceState::Balanced => {
            format!("Remaining: 0 sats (balanced){note}")
        }
        anvil_wasm::build::BalanceState::Unassigned { sats } => {
            format!(
                "Remaining: {} sats (unassigned){note}",
                anvil_wasm::support::grouped(*sats)
            )
        }
        anvil_wasm::build::BalanceState::OverAssigned { sats } => {
            format!(
                "Remaining: -{} sats (over-assigned){note}",
                anvil_wasm::support::grouped(*sats)
            )
        }
        // The deficit: the outputs exceed the inputs outright. The
        // honest wording names the gap; never a negative fee. The
        // estimate note rides when the basis carries one (the
        // reductions' give covers it too).
        anvil_wasm::build::BalanceState::Deficit { sats } => {
            format!(
                "The outputs exceed the inputs by {} sats (over-assigned){note}",
                anvil_wasm::support::grouped(*sats)
            )
        }
    }
}

/// The strip's ONE line render: the balance door recomputes at ONE
/// fee basis, the caller's, and the line is that balance's line.
/// Every refresh path renders through this single site at the held
/// selection's basis, so no path can fall back to a hardcoded policy
/// basis (the apply-path defect: the post-apply refresh reverted the
/// strip to the policy figures the user's rate had replaced).
/// The transaction checks checklist's element ids: the four status
/// icons (each row's label is the static markup, the exact wording;
/// the icon carries the state's glyph, class, and accessible label)
/// and the excessive-fee warning strip beneath the list.
const CHECK_AMOUNTS_ICON: &str = "tx-check-amounts-icon";
const CHECK_COVERAGE_ICON: &str = "tx-check-coverage-icon";
const CHECK_DUST_ICON: &str = "tx-check-dust-icon";
const CHECK_EXCESSIVE_ICON: &str = "tx-check-excessive-icon";
const CHECKS_WARNING: &str = "tx-checks-warning";

/// The checklist's icon per state: the glyph, class, and accessible
/// label. Pure, so the states' rendering is pinned by test.
fn check_icon(state: anvil_wasm::build::CheckState) -> (&'static str, &'static str, &'static str) {
    match state {
        anvil_wasm::build::CheckState::Passed => ("\u{2713}", "check-icon check-passed", "Passed"),
        anvil_wasm::build::CheckState::Failed => ("\u{2715}", "check-icon check-failed", "Failed"),
        anvil_wasm::build::CheckState::NotYetKnown => {
            ("\u{2013}", "check-icon check-unknown", "Not yet known")
        }
    }
}

/// The checklist's four rows from the snapshot: the icon's glyph,
/// class, and accessible label per state, plus the excessive-fee
/// warning's strip (its Failed data, the door's own sentence). The
/// dash is the ONLY honest icon for a fact the draft does not
/// determine yet; a green check never renders for an unknown fact.
/// The glyphs ride the fill bar's shape vocabulary (the check, the
/// cross, the dash), never color alone.
fn render_transaction_checks(doc: &Document, checks: &anvil_wasm::build::TransactionChecks) {
    for (id, state) in [
        (CHECK_AMOUNTS_ICON, checks.input_amounts_known),
        (CHECK_COVERAGE_ICON, checks.payments_and_fee_covered),
        (CHECK_DUST_ICON, checks.outputs_meet_dust_limits),
        (CHECK_EXCESSIVE_ICON, checks.fee_not_excessive),
    ] {
        let icon = element::<web_sys::HtmlElement>(doc, id);
        let (glyph, class, label) = check_icon(state);
        icon.set_class_name(class);
        icon.set_text_content(Some(glyph));
        icon.set_attribute("aria-label", label).ok();
    }
}

/// Re-renders the strip from the rows: the ONE single-writer refresh
/// path. Runs on every invalidation (the reset hook), on the page's
/// show, and at the wire. ONE balance snapshot at the held
/// selection's fee basis renders the remainder line, the transaction
/// checks checklist, and the suggestions panel together; nothing
/// here recalculates independently. When the draft stops being
/// unassigned, the change editor closes: its premise died, and a
/// stale preview must not linger.
/// The sections' own serialized footprints (the user's order: the
/// size lives beside the rows): each legend carries its rows' vbytes
/// over the same class-canonical assembly the estimate basis uses.
/// Unknown-shaped rows read 0 (no honest number exists yet).
fn render_section_sizes(doc: &Document) {
    let input_rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let output_rows = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    let sizes = (|| {
        let inputs = anvil_wasm::build::parse_balance_inputs(&input_rows).ok()?;
        let outputs = anvil_wasm::build::parse_output_rows(&output_rows).ok()?;
        anvil_wasm::build::section_vbytes(&inputs, &outputs, load_profile(doc)).ok()
    })()
    .unwrap_or((0, 0));
    element::<web_sys::HtmlElement>(doc, "tx-inputs-size").set_text_content(Some(&format!(
        "\u{00b7} {} vB",
        anvil_wasm::support::grouped(sizes.0)
    )));
    element::<web_sys::HtmlElement>(doc, "tx-outputs-size").set_text_content(Some(&format!(
        "\u{00b7} {} vB",
        anvil_wasm::support::grouped(sizes.1)
    )));
    // Each row's own footprint rides its stamp: the weight's quarter
    // vbytes, rendered as exact quarters (8.5 vB) or whole vB. The
    // renumber pass rewrites the stamp's own text, so the size span
    // is removed and re-added here on every pass.
    let profile = load_profile(doc);
    let inputs = anvil_wasm::build::parse_balance_inputs(&input_rows);
    let outputs = anvil_wasm::build::parse_output_rows(&output_rows);
    stamp_row_sizes(
        doc,
        INPUT_GROUP.rows_id,
        inputs
            .iter()
            .flatten()
            .map(anvil_wasm::build::input_row_weight_wu)
            .collect(),
    );
    if let Ok(outputs) = &outputs {
        stamp_row_sizes(
            doc,
            OUTPUT_GROUP.rows_id,
            outputs
                .iter()
                .map(|row| anvil_wasm::build::output_row_weight_wu(row, profile).unwrap_or(0))
                .collect(),
        );
    }
}

/// One row's vbytes: the weight's exact quarter-vB figure (the wu
/// over 4), trimmed to whole vB when it divides evenly.
fn row_vbytes_text(weight_wu: u64) -> String {
    let whole = weight_wu / 4;
    let quarters = weight_wu % 4;
    if quarters == 0 {
        format!("{} vB", anvil_wasm::support::grouped(whole))
    } else {
        format!(
            "{}.{:0>2} vB",
            anvil_wasm::support::grouped(whole),
            quarters * 25
        )
    }
}

/// Walks a group's rows and re-stamps each row's size span inside
/// its index stamp (remove + re-add: the renumber pass may have
/// rewritten the stamp's text and dropped the span).
fn stamp_row_sizes(doc: &Document, rows_id: &str, weights: Vec<u64>) {
    let list = element::<Element>(doc, rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the row rows query");
    for (at, row) in crate::dom::nodes(&list).into_iter().enumerate() {
        let Some(stamp) = row
            .query_selector(".row-index")
            .expect("the row-index query")
        else {
            continue;
        };
        if let Some(existing) = stamp.query_selector(".row-size").ok().flatten() {
            existing.remove();
        }
        let Some(weight) = weights.get(at) else {
            continue;
        };
        stamp
            .append_child(&crate::dom::el_text(
                doc,
                "span",
                "row-size",
                &format!(" \u{00b7} {}", row_vbytes_text(*weight)),
            ))
            .ok();
    }
}

fn refresh_balance_strip(doc: &Document) {
    let line = element::<web_sys::HtmlElement>(doc, BALANCE_LINE);
    let action = element::<web_sys::HtmlButtonElement>(doc, BALANCE_ACTION);
    let editor = element::<web_sys::HtmlElement>(doc, CHANGE_EDITOR);
    render_section_sizes(doc);
    match balance_view(doc, selected_rate()) {
        StripView::Unknown(reason) => {
            // No snapshot: no figures, no checklist, no panel (the
            // change editor's and the suggestions' premises died
            // together).
            line.set_text_content(Some(&unknown_strip_line(&reason)));
            action.set_hidden(true);
            close_change_editor(doc);
            close_suggestions(doc);
        }
        StripView::Computed(view) => {
            // The import adopts its own rate: at the FIRST exact
            // compute of a loaded, unedited draft, the spin box takes
            // the transaction's own effective rate - the box edits
            // the current value, and the current value is the
            // transaction being imported. Once per import: from here
            // on the box is the user's to edit.
            // An unsigned load's own size is not known, but it is
            // ESTIMABLE without signatures (the UTXO's script class
            // names the witness/scriptSig shape): the estimate's own
            // figure is the adoption's fallback, so the box still
            // updates on deserialize -- and the strip's "effective"
            // label stays exclusive to the signed truth.
            if !RATE_ADOPTED.with(std::cell::Cell::get)
                && draft_is_loaded_unedited(doc)
                && let Some(effective) = view
                    .effective_rate_milli
                    .or(view.estimated_effective_rate_milli)
            {
                RATE_ADOPTED.with(|flag| flag.set(true));
                let clamped = effective.clamp(
                    anvil_wasm::build::CUSTOM_RATE_FLOOR_MILLI,
                    anvil_wasm::build::CUSTOM_RATE_CAP_MILLI,
                );
                if clamped != selected_rate() {
                    set_rate_selection(doc, clamped);
                    // The box's own text: the adopted rate's
                    // canonical form (the steps do the same).
                    show_custom_rate_text(doc);
                    return;
                }
            }
            // The strip's line: the snapshot's own state at the held
            // selection's basis.
            line.set_text_content(Some(&balance_strip_line(&view, selected_rate())));
            // The checklist: the same snapshot's four facts, plus the
            // excessive-fee warning's strip when it fails.
            render_transaction_checks(doc, &view.checks);
            let warning = element::<web_sys::HtmlElement>(doc, CHECKS_WARNING);
            match &view.excessive_fee_warning {
                Some(sentence) => {
                    warning.set_text_content(Some(sentence));
                    warning.set_hidden(false);
                }
                None => {
                    warning.set_text_content(Some(""));
                    warning.set_hidden(true);
                }
            }
            // One exhaustive pass classifies the controls from the
            // state itself: no is-variant round-trips, and a new
            // BalanceState must decide here. The deficit behaves like
            // over-assigned for the controls (no change editor; the
            // suggestions panel names the reductions).
            let unassigned = match &view.state {
                anvil_wasm::build::BalanceState::Unknown { reason: _ } => false,
                anvil_wasm::build::BalanceState::Balanced => false,
                anvil_wasm::build::BalanceState::Unassigned { sats: _ } => true,
                anvil_wasm::build::BalanceState::OverAssigned { sats: _ }
                | anvil_wasm::build::BalanceState::Deficit { sats: _ } => false,
            };
            action.set_hidden(!unassigned || !editor.hidden());
            // The suggestions panel's premise: the snapshot's fee
            // figure exists (the toggle's visibility rides it). Once
            // open the panel STAYS open across states: at balanced
            // the reduction cards hide and the checklist remains. The
            // toggle reappears only when the figure is gone.
            if view.fee == anvil_wasm::build::FeeFigure::Absent {
                close_suggestions(doc);
            } else {
                element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE).set_hidden(false);
                render_suggest_bar_state(doc, &view.checks);
                if suggestions_expanded(doc) {
                    render_suggestions(doc, &view);
                }
            }
            if !unassigned {
                close_change_editor(doc);
            } else if !editor.hidden() {
                // The editor is open and the rows moved under it: the
                // plan is derived state, so it recomputes with the
                // current rows. A stale preview is never shown.
                refresh_change_plan(doc);
            }
        }
    }
}

/// Opens the compact change editor: the user-entered address, the
/// read-only calculated amount preview, the estimated fee including
/// the new output's size, and the one confirm button.
fn open_change_editor(doc: &Document) {
    element::<web_sys::HtmlElement>(doc, CHANGE_EDITOR).set_hidden(false);
    element::<web_sys::HtmlButtonElement>(doc, BALANCE_ACTION).set_hidden(true);
    refresh_change_plan(doc);
    let address = element::<web_sys::HtmlInputElement>(doc, CHANGE_ADDRESS);
    address.focus().ok();
}

/// Closes the editor and clears its derived state: the change address
/// is never a draft (absent from the persistence table on purpose) and
/// never survives the editor.
fn close_change_editor(doc: &Document) {
    element::<web_sys::HtmlElement>(doc, CHANGE_EDITOR).set_hidden(true);
    for id in [CHANGE_ADDRESS, CHANGE_AMOUNT] {
        element::<web_sys::HtmlInputElement>(doc, id).set_value("");
    }
    element::<web_sys::HtmlElement>(doc, CHANGE_FEE).set_text_content(Some(""));
    element::<web_sys::HtmlElement>(doc, CHANGE_NOTE).set_text_content(Some(""));
    let confirm = element::<web_sys::HtmlButtonElement>(doc, CHANGE_CONFIRM);
    confirm.set_disabled(true);
    confirm.set_text_content(Some("Add as change"));
}

/// The editor's derived plan, recomputed on open and on every address
/// edit: the numbers come from the wasm door, and the confirm button's
/// disabled state and its reason come from the plan's own data. The
/// fee estimate names its assumption (the selected rate over the
/// unsigned size) so nothing here reads as a market rate.
fn refresh_change_plan(doc: &Document) {
    let note = element::<web_sys::HtmlElement>(doc, CHANGE_NOTE);
    let fee_line = element::<web_sys::HtmlElement>(doc, CHANGE_FEE);
    let amount = element::<web_sys::HtmlInputElement>(doc, CHANGE_AMOUNT);
    let confirm = element::<web_sys::HtmlButtonElement>(doc, CHANGE_CONFIRM);
    let address = text_of(doc, CHANGE_ADDRESS);
    if address.is_empty() {
        amount.set_value("");
        fee_line.set_text_content(Some(""));
        note.set_text_content(Some("Enter the change address first."));
        confirm.set_disabled(true);
        confirm.set_text_content(Some("Add as change"));
        return;
    }
    let input_rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let output_rows = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    let (Ok(inputs), Ok(outputs)) = (
        anvil_wasm::build::parse_input_rows(&input_rows),
        anvil_wasm::build::parse_output_rows(&output_rows),
    ) else {
        note.set_text_content(Some(
            "Check the input and output details first; the plan needs complete rows.",
        ));
        confirm.set_disabled(true);
        return;
    };
    match anvil_wasm::build::change_plan_typed(
        &inputs,
        &outputs,
        &address,
        &chain_profile_id(doc),
        selected_rate(),
    ) {
        Ok(plan) => {
            // The texts and figures are the engine's pure view (the
            // money sentences, the amount, the confirm's state);
            // this only stamps them. The amount renders grouped (the
            // display's thousands separators over the exact sats).
            let texts = anvil_wasm::build::change_editor_texts(&plan);
            match texts.amount_sats {
                Some(sats) => amount.set_value(&anvil_wasm::support::grouped(sats)),
                None => amount.set_value(""),
            }
            fee_line.set_text_content(Some(&texts.fee_line));
            note.set_text_content(Some(&texts.note));
            confirm.set_text_content(Some(&texts.confirm_label));
            confirm.set_disabled(!texts.confirm_enabled);
        }
        Err(error) => {
            amount.set_value("");
            fee_line.set_text_content(Some(""));
            note.set_text_content(Some(&format!(
                "{} Check the change address on the selected chain.",
                error.detail
            )));
            confirm.set_text_content(Some("Add as change"));
            confirm.set_disabled(true);
        }
    }
}

/// The confirm: adds the calculated change as a NORMAL Address output
/// row, visibly tagged "change", through the one shared row pattern.
/// The row's values are the plan's exact numbers; nothing is donated
/// to fees silently and nothing is inferred. The row's add dispatches
/// the change event the shared invalidation and the persistence read,
/// so the strip re-renders to balanced and the draft persists.
fn confirm_change_output(doc: &Document) {
    let address = text_of(doc, CHANGE_ADDRESS);
    if address.is_empty() {
        return;
    }
    let input_rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let output_rows = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    let (Ok(inputs), Ok(outputs)) = (
        anvil_wasm::build::parse_input_rows(&input_rows),
        anvil_wasm::build::parse_output_rows(&output_rows),
    ) else {
        return;
    };
    let plan = anvil_wasm::build::change_plan_typed(
        &inputs,
        &outputs,
        &address,
        &chain_profile_id(doc),
        selected_rate(),
    );
    let Ok(plan) = plan else {
        return;
    };
    // The confirm runs only the addable plan's exact numbers; every
    // other outcome (the fee exceeding the remainder, dust, a refusal)
    // keeps the button disabled with its reason.
    let anvil_wasm::build::ChangePlan::Addable {
        change_sats,
        remainder_before_sats: _,
        estimated_fee_sats: _,
        estimated_fee_delta_sats: _,
        vsize_with_change: _,
        fee_rate_milli: _,
    } = plan
    else {
        return;
    };
    crate::rows::add_tagged_row(
        doc,
        &OUTPUT_GROUP,
        &["Address".into(), address, change_sats.to_string()],
        "change",
    );
    // The same bubbling change event the add button's listener
    // dispatches: the shared invalidation resets the page (a stale
    // build result never survives) and the persistence save runs.
    crate::rows::form_changed(doc, &OUTPUT_GROUP);
    close_change_editor(doc);
    refresh_balance_strip(doc);
}

// --- over-assigned suggestions: the balance strip's second panel -----

/// The suggestions bar's own glyph and state (the fill bar's
/// grammar): the transaction checks summarized at a glance on the
/// closed bar - all passed reads the green check, any failed the
/// red cross, otherwise the muted dash.
fn render_suggest_bar_state(doc: &Document, checks: &anvil_wasm::build::TransactionChecks) {
    let all = [
        checks.input_amounts_known,
        checks.payments_and_fee_covered,
        checks.outputs_meet_dust_limits,
        checks.fee_not_excessive,
    ];
    let (glyph, state) = if all
        .iter()
        .all(|c| *c == anvil_wasm::build::CheckState::Passed)
    {
        ("\u{2713}", "complete")
    } else if all.contains(&anvil_wasm::build::CheckState::Failed) {
        ("\u{2715}", "error")
    } else {
        ("\u{2013}", "partial")
    };
    let bar = element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE);
    bar.set_attribute("data-state", state).ok();
    bar.set_attribute(
        "data-error",
        if state == "error" { "true" } else { "false" },
    )
    .ok();
    element::<web_sys::HtmlElement>(doc, SUGGEST_BAR_GLYPH).set_text_content(Some(glyph));
}

/// Whether the suggestions panel is expanded (the toggle's
/// aria-expanded is the state, the fill bar's pattern).
fn suggestions_expanded(doc: &Document) -> bool {
    element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE)
        .get_attribute("aria-expanded")
        .as_deref()
        == Some("true")
}

/// Opens or closes the suggestions panel; opening renders the
/// current draft's alternatives from ONE fresh balance snapshot at
/// the held selection's basis. Closing resets the derived content:
/// the rows are re-derived on every open, never cached.
fn set_suggest_expanded(doc: &Document, open: bool) {
    element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE)
        .set_attribute("aria-expanded", if open { "true" } else { "false" })
        .ok();
    element::<web_sys::HtmlElement>(doc, SUGGEST_PANEL).set_hidden(!open);
    // The selection is a persisted draft pref: opening projects the
    // HELD rate (never a reset -- the field takes the held rate's
    // canonical text and the parse line re-derives), and closing
    // keeps it (the strip re-renders at the held basis in the same
    // pass). Only the profile change's and the armed clear's
    // invalidation rewinds it. The toggle itself stays put: the
    // panel's premise is the fee figure's existence, and the strip
    // refresh manages the toggle from the snapshot.
    if open {
        // The field's canonical write belongs to the panel's OPENING
        // (the closed -> open transition) and the explicit paths (a
        // step, the reset, the restore). A re-render while ALREADY
        // open (the strip's refresh after a rate edit) must NOT
        // rewrite the field: the user is mid-typing, and the live
        // parse would otherwise canonicalize under their caret (the
        // typing "3.05" -> "3" -> "35" bug).
        let was_closed = element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE)
            .get_attribute("aria-expanded")
            .as_deref()
            != Some("true");
        render_rate_selector(doc);
        if was_closed {
            show_custom_rate_text(doc);
        }
        refresh_custom_rate_line(doc);
        match balance_view(doc, selected_rate()) {
            StripView::Computed(view) => render_suggestions(doc, &view),
            StripView::Unknown(_) => clear_suggestions(doc),
        }
    } else {
        refresh_balance_strip(doc);
    }
}

/// Closes the panel and hides the toggle: every state but
/// over-assigned lacks the premise (the change editor's pattern).
fn close_suggestions(doc: &Document) {
    element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE).set_hidden(true);
    element::<web_sys::HtmlButtonElement>(doc, SUGGEST_TOGGLE)
        .set_attribute("aria-expanded", "false")
        .ok();
    element::<web_sys::HtmlElement>(doc, SUGGEST_PANEL).set_hidden(true);
    clear_suggestions(doc);
    // The chosen basis OUTLIVES the panel now: it is a persisted
    // draft pref, so a close (the toggle's or a dead premise's)
    // keeps it held and stored; the strip's line render in the same
    // pass reads the held rate again. Only the profile change's and
    // the armed clear's invalidation rewinds it (reset_artifacts).
}

fn clear_suggestions(doc: &Document) {
    element::<web_sys::HtmlElement>(doc, SUGGEST_ROWS).set_text_content(Some(""));
    element::<web_sys::HtmlElement>(doc, SUGGEST_PLANS).set_text_content(Some(""));
    element::<web_sys::HtmlElement>(doc, SUGGEST_LAST).set_text_content(Some(""));
    element::<web_sys::HtmlElement>(doc, SUGGEST_NONE).set_hidden(true);
}

/// The expanded panel's content, rendered from the SAME balance
/// snapshot the strip and the checklist render from (one door call,
/// never an independent recalculation). The route branches once,
/// exhaustively, on the snapshot's surface:
/// - Reduce: ONE list, one row per Address output (transaction
///   order, no ranking), each adjustable row carrying the before ->
///   after line and its own Adjust button; beneath the rows, the
///   route's content: nothing (a row covers alone), the combined
///   plans (no single row covers), or the add-input sentence.
/// - NoReductions: the quiet info line, no apply of any kind; the
///   checklist remains.
/// - NotKnown: no reduction surface at all (an input amount still
///   unknown), the checklist carries the state.
///
/// Nothing applies itself: an adjust click is the only write, and it
/// re-validates the proposal against the current rows first (a stale
/// proposal never applies).
/// The assign surface's render: the mirror of the reductions. The
/// draft leaves sats unassigned at the user's rate (the fee they
/// chose sits below the draft's own); each row proposes absorbing
/// the whole excess into one payment, landing the draft balanced.
/// The change-output button on the strip stays: an equal
/// alternative, not replaced.
fn render_assign_suggestions(
    doc: &Document,
    view: &anvil_wasm::build::BalanceView,
    remainder_sats: u64,
    rows: &[anvil_wasm::build::AssignRow],
) {
    let rows_box = element::<web_sys::HtmlElement>(doc, SUGGEST_ROWS);
    let facts = element::<web_sys::HtmlElement>(doc, SUGGEST_FACTS);
    let title = element::<web_sys::HtmlElement>(doc, SUGGEST_TITLE);
    let teach = element::<web_sys::HtmlElement>(doc, SUGGEST_TEACH);
    if rows.is_empty() {
        // Every output is a data output (the OP_RETURN): no payment
        // exists to raise, so the honest line names the change path.
        title.set_hidden(true);
        teach.set_hidden(true);
        let none_line = element::<web_sys::HtmlElement>(doc, SUGGEST_NONE);
        none_line.set_hidden(false);
        none_line.set_class_name(&format!("hint {}", Severity::Info.strip_classes()));
        none_line.set_text_content(Some(
            "No payment output can take the excess: add it as a change output instead.",
        ));
        render_last_output(doc, &None, &view.state);
        return;
    }
    let fee_clause = match view.fee {
        anvil_wasm::build::FeeFigure::ExactWithTarget {
            actual_sats,
            target_sats: _,
        } => format!(
            "The draft's own fee is {} sats",
            anvil_wasm::support::grouped(actual_sats)
        ),
        anvil_wasm::build::FeeFigure::Estimated { fee_sats } => format!(
            "The estimated fee is {} sats",
            anvil_wasm::support::grouped(fee_sats)
        ),
        // The exact figure (the target == the actual) leaves nothing
        // unassigned; the surface never rides it.
        anvil_wasm::build::FeeFigure::Exact { fee_sats: _ }
        | anvil_wasm::build::FeeFigure::Absent => String::from("The draft"),
    };
    facts.set_text_content(Some(&format!(
        "{fee_clause} above the fee at your selected {} sats/vByte rate: the adjustments below add the {}-sat excess to one payment and balance the draft. Adding changes the size, and with it the fee; the strip recomputes on apply.",
        anvil_wasm::build::canonical_rate_text(selected_rate()),
        anvil_wasm::support::grouped(remainder_sats)
    )));
    title.set_text_content(Some("Add the excess to one payment"));
    teach.set_hidden(false);
    teach.set_text_content(Some(
        "Press Adjust on one payment: it takes the whole excess and the draft balances. Nothing changes until you press.",
    ));
    let rows_list = element::<Element>(doc, OUTPUT_GROUP.rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the output rows query");
    let row_elements = crate::dom::nodes(&rows_list);
    let row_values = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    for row in rows {
        let index = usize::try_from(row.index).expect("the door's index is a row position");
        let Some(row_element) = row_elements.get(index) else {
            continue;
        };
        let address = row_values
            .get(index)
            .and_then(|fields| fields.get(1))
            .cloned()
            .unwrap_or_default();
        let entry = crate::dom::el(doc, "div", "suggest-row");
        let label = crate::dom::el(doc, "span", "suggest-label");
        let tag = row_element
            .get_attribute("data-row-tag")
            .filter(|tag| !tag.is_empty());
        label.set_text_content(Some(&anvil_wasm::address::suggestion_label(
            index,
            tag.as_deref(),
            &address,
        )));
        entry.append_child(&label).ok();
        let delta = crate::dom::el(doc, "span", "suggest-delta");
        delta.set_text_content(Some(&format!(
            "{} \u{2192} {} sats (add {} sats)",
            anvil_wasm::support::grouped(row.current_sats),
            anvil_wasm::support::grouped(row.proposed_sats),
            anvil_wasm::support::grouped(row.add_sats)
        )));
        entry.append_child(&delta).ok();
        let adjust = crate::dom::el_text(doc, "button", "secondary suggest-apply", "Adjust");
        adjust.set_attribute("type", "button").ok();
        adjust
            .set_attribute(
                "aria-label",
                &format!(
                    "Add {} sats to output #{}, raising it to {} sats",
                    anvil_wasm::support::grouped(row.add_sats),
                    row.index,
                    anvil_wasm::support::grouped(row.proposed_sats)
                ),
            )
            .ok();
        // The same stale-guarded one write the reductions use: the
        // door re-runs on the rows as they are NOW; only a
        // still-proposed identical proposal applies.
        let row_index = row.index;
        let proposed = row.proposed_sats;
        crate::dom::listen(
            adjust
                .dyn_ref::<web_sys::EventTarget>()
                .expect("a button is an event target"),
            "click",
            move |_: web_sys::Event| {
                let doc = crate::dom::document();
                apply_row_adjustment(&doc, row_index, proposed);
            },
        );
        entry.append_child(&adjust).ok();
        rows_box.append_child(&entry).ok();
    }
    render_last_output(doc, &None, &view.state);
}

fn render_suggestions(doc: &Document, view: &anvil_wasm::build::BalanceView) {
    let rows_box = element::<web_sys::HtmlElement>(doc, SUGGEST_ROWS);
    let plans_box = element::<web_sys::HtmlElement>(doc, SUGGEST_PLANS);
    let none_line = element::<web_sys::HtmlElement>(doc, SUGGEST_NONE);
    let figures = element::<web_sys::HtmlElement>(doc, SUGGEST_RATE_FIGURES);
    let title = element::<web_sys::HtmlElement>(doc, SUGGEST_TITLE);
    rows_box.set_text_content(Some(""));
    plans_box.set_text_content(Some(""));
    element::<web_sys::HtmlElement>(doc, SUGGEST_LAST).set_text_content(Some(""));
    element::<web_sys::HtmlElement>(doc, SUGGEST_FACTS).set_text_content(Some(""));
    figures.set_text_content(Some(""));
    none_line.set_hidden(true);
    none_line.set_class_name("hint");
    title.set_hidden(false);
    let teach = element::<web_sys::HtmlElement>(doc, SUGGEST_TEACH);
    // The figures line: the snapshot's own fee figures - the actual
    // ("Fee:", the draft's own truth) with its OWN effective rate
    // (the loaded transaction's real rate, never the selected
    // editing rate) and the diverging target beside them, or the
    // estimate-only label while an amount is unknown. The size is
    // always estimated.
    let effective = |view: &anvil_wasm::build::BalanceView| {
        view.effective_rate_milli
            .map(|rate| {
                format!(
                    " - {} sats/vByte effective",
                    anvil_wasm::build::canonical_rate_text(rate)
                )
            })
            .unwrap_or_default()
    };
    match view.fee {
        anvil_wasm::build::FeeFigure::Exact { fee_sats } => {
            figures.set_text_content(Some(&format!(
                "Fee: {} sats{} - Size: {} vB",
                anvil_wasm::support::grouped(fee_sats),
                effective(view),
                view.vsize_unsigned
            )));
        }
        anvil_wasm::build::FeeFigure::ExactWithTarget {
            actual_sats,
            target_sats,
        } => {
            figures.set_text_content(Some(&format!(
                "Fee: {} sats{} - Target fee at {} sats/vByte: {} sats - Size: {} vB",
                anvil_wasm::support::grouped(actual_sats),
                effective(view),
                anvil_wasm::build::canonical_rate_text(selected_rate()),
                anvil_wasm::support::grouped(target_sats),
                view.vsize_unsigned
            )));
        }
        anvil_wasm::build::FeeFigure::Estimated { fee_sats } => {
            figures.set_text_content(Some(&format!(
                "Estimated fee: {} sats - Estimated size: {} vB",
                anvil_wasm::support::grouped(fee_sats),
                view.vsize_unsigned
            )));
        }
        anvil_wasm::build::FeeFigure::Absent => {}
    }
    let (shortfall_sats, rows, route, last_output) = match &view.suggestion {
        anvil_wasm::build::SuggestionSurface::Assign {
            remainder_sats,
            rows,
        } => {
            render_assign_suggestions(doc, view, *remainder_sats, rows);
            return;
        }
        anvil_wasm::build::SuggestionSurface::Reduce {
            shortfall_sats,
            rows,
            route,
            last_output,
        } => (*shortfall_sats, rows, route, last_output),
        anvil_wasm::build::SuggestionSurface::NoReductions => {
            title.set_hidden(true);
            teach.set_hidden(true);
            none_line.set_hidden(false);
            none_line.set_class_name(&format!("hint {}", Severity::Info.strip_classes()));
            none_line.set_text_content(Some("No output reductions needed."));
            render_last_output(doc, &None, &view.state);
            return;
        }
        anvil_wasm::build::SuggestionSurface::NotKnown => {
            title.set_hidden(true);
            teach.set_hidden(true);
            render_last_output(doc, &None, &view.state);
            return;
        }
    };
    // The shortfall sentence: the deficit names the outputs' own gap
    // (no fee exists there); at the estimate basis the reductions
    // also cover the estimated fee, and the sentence names it at the
    // selected rate; the exact figures' gap is the outputs alone.
    let facts = element::<web_sys::HtmlElement>(doc, SUGGEST_FACTS);
    if let anvil_wasm::build::BalanceState::Deficit { sats: deficit_sats } = &view.state {
        let sentence = match view.fee {
            anvil_wasm::build::FeeFigure::Estimated { fee_sats } => format!(
                "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected {} sats/vByte rate.",
                anvil_wasm::support::grouped(*deficit_sats),
                anvil_wasm::support::grouped(fee_sats),
                anvil_wasm::build::canonical_rate_text(selected_rate())
            ),
            anvil_wasm::build::FeeFigure::Exact { fee_sats: _ }
            | anvil_wasm::build::FeeFigure::ExactWithTarget {
                actual_sats: _,
                target_sats: _,
            }
            | anvil_wasm::build::FeeFigure::Absent => format!(
                "The outputs exceed the inputs by {} sats: the reductions below cover the gap.",
                anvil_wasm::support::grouped(*deficit_sats)
            ),
        };
        facts.set_text_content(Some(&sentence));
    } else {
        // The over-assigned gap: the payments plus the fee at the
        // selected rate above the inputs. The fee figure is the
        // estimate itself (the Estimated figure) or the diverging
        // target (ExactWithTarget); the exact and absent figures
        // cannot ride an over-assignment (the exact basis balances
        // or deficits), so their arm repeats the honest gap wording.
        let fee_figure = match view.fee {
            anvil_wasm::build::FeeFigure::Estimated { fee_sats } => fee_sats,
            anvil_wasm::build::FeeFigure::ExactWithTarget {
                actual_sats: _,
                target_sats,
            } => target_sats,
            anvil_wasm::build::FeeFigure::Exact { fee_sats: _ }
            | anvil_wasm::build::FeeFigure::Absent => {
                facts.set_text_content(Some(&format!(
                    "The outputs exceed the inputs by {} sats: the reductions below cover the gap.",
                    anvil_wasm::support::grouped(shortfall_sats)
                )));
                return;
            }
        };
        facts.set_text_content(Some(&format!(
            "The shortfall is {} sats: the payments plus the estimated fee ({} sats at your selected {} sats/vByte rate, {} vbytes) above the inputs.",
            anvil_wasm::support::grouped(shortfall_sats),
            anvil_wasm::support::grouped(fee_figure),
            anvil_wasm::build::canonical_rate_text(selected_rate()),
            view.vsize_unsigned
        )));
    }
    // The reduction area: ONE list, one row per Address output, each
    // with its own adjust. The title names the act; the teach line
    // names the one-press balance.
    title.set_text_content(Some("Subtract the shortfall from one payment"));
    teach.set_hidden(false);
    teach.set_text_content(Some(
        "Press Adjust on one payment: it gives the whole shortfall and the draft balances. Nothing changes until you press.",
    ));
    // The rows once, in order: the entries read the row they edit
    // (its element for the tag, its values for the address), the same
    // parallel read the fill's apply uses.
    let rows_list = element::<Element>(doc, OUTPUT_GROUP.rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the output rows query");
    let row_elements = crate::dom::nodes(&rows_list);
    let row_values = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    for row in rows {
        // The door's index is an output row position (bounded by the
        // rows the DOM itself holds), so the widening is an
        // invariant, not a data conversion.
        let index = usize::try_from(row.index).expect("the door's index is a row position");
        let Some(row_element) = row_elements.get(index) else {
            continue;
        };
        let address = row_values
            .get(index)
            .and_then(|fields| fields.get(1))
            .cloned()
            .unwrap_or_default();
        let entry = crate::dom::el(doc, "div", "suggest-row");
        let label = crate::dom::el(doc, "span", "suggest-label");
        let tag = row_element
            .get_attribute("data-row-tag")
            .filter(|tag| !tag.is_empty());
        label.set_text_content(Some(&anvil_wasm::address::suggestion_label(
            index,
            tag.as_deref(),
            &address,
        )));
        entry.append_child(&label).ok();
        if row.adjustable {
            let delta = crate::dom::el(doc, "span", "suggest-delta");
            delta.set_text_content(Some(&format!(
                "{} \u{2192} {} sats (subtract {} sats)",
                anvil_wasm::support::grouped(row.current_sats),
                anvil_wasm::support::grouped(row.proposed_sats),
                anvil_wasm::support::grouped(row.subtract_sats)
            )));
            entry.append_child(&delta).ok();
            let adjust = crate::dom::el_text(doc, "button", "secondary suggest-apply", "Adjust");
            adjust.set_attribute("type", "button").ok();
            adjust
                .set_attribute(
                    "aria-label",
                    &format!(
                        "Reduce output #{} to {} sats",
                        row.index,
                        anvil_wasm::support::grouped(row.proposed_sats)
                    ),
                )
                .ok();
            // The one write a row can perform: the ordinary row edit,
            // committed only after the stale-click recompute (the
            // door re-runs on the rows as they are NOW; only a
            // still-proposed identical proposal applies). One quiet
            // write, one change event, one strip refresh.
            let row_index = row.index;
            let proposed = row.proposed_sats;
            crate::dom::listen(
                adjust
                    .dyn_ref::<web_sys::EventTarget>()
                    .expect("a button is an event target"),
                "click",
                move |_: web_sys::Event| {
                    let doc = crate::dom::document();
                    apply_row_adjustment(&doc, row_index, proposed);
                },
            );
            entry.append_child(&adjust).ok();
        } else if row.max_give_sats == 0 {
            // The clamp fired: the output is already at or below its
            // own dust floor, its own honest line (distinct from a
            // row that merely cannot cover the full shortfall).
            let note = crate::dom::el(doc, "span", "suggest-cannot");
            note.set_text_content(Some(
                "Already at or below its dust floor: it cannot give anything.",
            ));
            entry.append_child(&note).ok();
        } else {
            let note = crate::dom::el(doc, "span", "suggest-cannot");
            note.set_text_content(Some(&format!(
                "Cannot give the full shortfall while staying above dust (it can give at most {} sats).",
                anvil_wasm::support::grouped(row.max_give_sats)
            )));
            entry.append_child(&note).ok();
        }
        rows_box.append_child(&entry).ok();
    }
    // The route's content BENEATH the rows: nothing when one row
    // covers alone, the combined plans when no single row can cover,
    // the add-input sentence when even every row maxed falls short.
    match route {
        anvil_wasm::build::OverAssignRoute::Single => {}
        anvil_wasm::build::OverAssignRoute::Plans { plans } => {
            let lead = crate::dom::el_text(
                doc,
                "p",
                "hint",
                "No single payment can give the whole shortfall: the combined plans below reduce several payments at once, each covering it in full.",
            );
            plans_box.append_child(&lead).ok();
            for plan in plans {
                let card = render_plan_card(doc, shortfall_sats, plan);
                plans_box.append_child(&card).ok();
            }
        }
        anvil_wasm::build::OverAssignRoute::NeedsInput { uncovered_sats } => {
            title.set_text_content(Some("Add another input"));
            teach.set_hidden(true);
            none_line.set_hidden(false);
            none_line.set_text_content(Some(&format!(
                "Reducing every eligible payment to its dust limit would still leave a shortfall of {} sats. Add another input to cover the remaining amount and any additional fee.",
                anvil_wasm::support::grouped(*uncovered_sats)
            )));
        }
    };
    render_last_output(doc, last_output, &view.state);
}

/// The last output's end-state surface: the only outcomes the rows
/// cannot express. The one-press cards are gone (every output is
/// directly adjustable now); what stays is the honest
/// payments-exceed sentence with the add-input text, and the
/// no-payment note. None carries no end state: the rows carry the
/// story.
fn render_last_output(
    doc: &Document,
    last_output: &Option<anvil_wasm::build::LastOutputAdjustment>,
    state: &anvil_wasm::build::BalanceState,
) {
    let last_box = element::<web_sys::HtmlElement>(doc, SUGGEST_LAST);
    match last_output {
        Some(anvil_wasm::build::LastOutputAdjustment::PaymentsExceedInputs { uncovered_sats }) => {
            if let anvil_wasm::build::BalanceState::Deficit { sats: _ } = state {
                let sentence = crate::dom::el(doc, "p", "hint");
                sentence.set_text_content(Some(
                    "The payments alone exceed the inputs: add an input or reduce a payment.",
                ));
                last_box.append_child(&sentence).ok();
            }
            let add_input = crate::dom::el(doc, "p", "hint");
            add_input.set_text_content(Some(&format!(
                "If the last payment were removed, the remaining payments and fee would still exceed the inputs by {} sats.",
                anvil_wasm::support::grouped(*uncovered_sats)
            )));
            last_box.append_child(&add_input).ok();
        }
        Some(anvil_wasm::build::LastOutputAdjustment::NoEligibleOutput) => {
            let line = crate::dom::el(doc, "p", "hint");
            line.set_text_content(Some(
                "This draft has no Address payment, so there is no last output to adjust.",
            ));
            last_box.append_child(&line).ok();
        }
        None => {}
    }
}

/// One row's adjust: the click re-validates against the CURRENT
/// rows first -- the door re-runs at the held rate basis, and only
/// the still-proposed identical proposal (the same output, the same
/// figure, still adjustable) applies. The commit is the ordinary row
/// edit as ONE batched state transition: one quiet write, then the
/// single change event -- one shared invalidation, one persistence
/// save, one fee/balance recompute. A value edit changes no size, so
/// the fee figure never moves.
fn apply_row_adjustment(doc: &Document, index: u64, proposed_sats: u64) {
    let input_rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let output_rows = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    let (Ok(mut inputs), Ok(outputs)) = (
        anvil_wasm::build::parse_balance_inputs(&input_rows),
        anvil_wasm::build::parse_output_rows(&output_rows),
    ) else {
        return;
    };
    // The recompute must see what the strip saw: the loaded inputs'
    // own spend facts ride along, and the basis is the strip's (the
    // exact size for a loaded unedited draft). Without them the
    // fresh view diverges and the stale-click guard eats the click.
    apply_loaded_spend_weights(doc, &mut inputs);
    let fresh = match anvil_wasm::build::balance_view_typed(
        &inputs,
        &outputs,
        &chain_profile_id(doc),
        selected_rate(),
        current_fee_basis(doc),
    ) {
        Ok(view) => view,
        Err(_) => return,
    };
    let fresh_row = match &fresh.suggestion {
        anvil_wasm::build::SuggestionSurface::Reduce {
            shortfall_sats: _,
            rows,
            route: _,
            last_output: _,
        } => rows
            .iter()
            .find(|row| row.index == index)
            .map(|row| (row.adjustable, row.proposed_sats)),
        // A raise never lands below the floor, so every assign row
        // is applicable.
        anvil_wasm::build::SuggestionSurface::Assign {
            remainder_sats: _,
            rows,
        } => rows
            .iter()
            .find(|row| row.index == index)
            .map(|row| (true, row.proposed_sats)),
        anvil_wasm::build::SuggestionSurface::NoReductions
        | anvil_wasm::build::SuggestionSurface::NotKnown => None,
    };
    let Some((adjustable, fresh_proposed)) = fresh_row else {
        return;
    };
    if !adjustable || fresh_proposed != proposed_sats {
        return;
    }
    let rows_list = element::<Element>(doc, OUTPUT_GROUP.rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the output rows query");
    let row_elements = crate::dom::nodes(&rows_list);
    // The door's index is an output row position (bounded by the
    // rows the DOM itself holds), so the widening is an invariant.
    let index = usize::try_from(index).expect("the door's index is a row position");
    let Some(row) = row_elements.get(index) else {
        return;
    };
    write_row_input(row, 2, &proposed_sats.to_string());
    // The ONE batched signal: the same bubbling change event a row
    // edit dispatches, so the shared invalidation, the persistence
    // save, and the strip's recompute all run once over the finished
    // edit.
    crate::rows::form_changed(doc, &OUTPUT_GROUP);
    refresh_balance_strip(doc);
}

/// One combined plan's card: the payments it reduces (transaction
/// order, exact sats, tabular numerals), the total reduction, and
/// the ONE Apply button. Every card is an equal alternative: no
/// badge, no preselection, nothing applies itself.
fn render_plan_card(
    doc: &Document,
    shortfall_sats: u64,
    plan: &anvil_wasm::build::ReductionPlan,
) -> web_sys::Element {
    // The card's strings are the engine's pure view (the step cuts,
    // the total, the Apply label); this only stamps them.
    let view = anvil_wasm::build::plan_card_view(shortfall_sats, plan);
    let card = crate::dom::el(doc, "div", "suggest-plan");
    let head = crate::dom::el_text(doc, "p", "suggest-plan-title", &view.title);
    card.append_child(&head).ok();
    for step in &view.steps {
        let line = crate::dom::el(doc, "div", "suggest-step");
        let label = crate::dom::el_text(doc, "span", "suggest-step-label", &step.label);
        line.append_child(&label).ok();
        let delta = crate::dom::el(doc, "span", "suggest-delta");
        delta.set_text_content(Some(&step.delta));
        line.append_child(&delta).ok();
        let cut = crate::dom::el(doc, "span", "suggest-step-cut");
        cut.set_text_content(Some(&step.cut));
        line.append_child(&cut).ok();
        card.append_child(&line).ok();
    }
    let total = crate::dom::el_text(doc, "p", "suggest-plan-total", &view.total);
    card.append_child(&total).ok();
    let apply = crate::dom::el_text(doc, "button", "secondary suggest-plan-apply", "Apply plan");
    apply.set_attribute("type", "button").ok();
    apply.set_attribute("aria-label", &view.apply_aria).ok();
    // The atomic apply: the captured plan re-validates against the
    // CURRENT rows at click time (apply_plan), and one click commits
    // every reduction as one batched state transition.
    let captured = plan.clone();
    crate::dom::listen(
        apply
            .dyn_ref::<web_sys::EventTarget>()
            .expect("a button is an event target"),
        "click",
        move |_: web_sys::Event| {
            let doc = crate::dom::document();
            apply_plan(&doc, &captured);
        },
    );
    card.append_child(&apply).ok();
    card
}

/// One plan's atomic apply: the click validates the COMPLETE plan
/// against the CURRENT rows first -- the door recomputes from the
/// rows as they are NOW, and only a plan the fresh door still
/// proposes applies (a stale plan never does; the panel's own
/// re-render on every change already shows the fresh cards). The
/// commit goes through the ordinary per-row edit path as ONE batched
/// state transition: the amounts land quietly, then a single change
/// event signals the batch -- one shared invalidation, one
/// persistence save, one fee/balance recompute. No partial plan ever
/// lands, no intermediate edit ever renders: the browser paints
/// after the handler, and the recompute runs inside it.
fn apply_plan(doc: &Document, plan: &anvil_wasm::build::ReductionPlan) {
    let input_rows = crate::rows::values(doc, INPUT_GROUP.rows_id);
    let output_rows = crate::rows::values(doc, OUTPUT_GROUP.rows_id);
    let fresh = match (
        anvil_wasm::build::parse_balance_inputs(&input_rows),
        anvil_wasm::build::parse_output_rows(&output_rows),
    ) {
        (Ok(mut inputs), Ok(outputs)) => {
            // The strip's OWN basis and spend facts: an exact-basis
            // loaded draft's plan figures are the loaded truth, not a
            // hardcoded estimate's (which diverged and no-op'd the
            // apply).
            apply_loaded_spend_weights(doc, &mut inputs);
            anvil_wasm::build::balance_view_typed(
                &inputs,
                &outputs,
                &chain_profile_id(doc),
                selected_rate(),
                current_fee_basis(doc),
            )
        }
        _ => return,
    };
    let fresh = match fresh {
        Ok(view) => view,
        Err(_) => return,
    };
    let anvil_wasm::build::SuggestionSurface::Reduce {
        shortfall_sats: _,
        rows: _,
        route,
        last_output: _,
    } = fresh.suggestion
    else {
        return;
    };
    let anvil_wasm::build::OverAssignRoute::Plans { plans } = route else {
        return;
    };
    if !plans.iter().any(|fresh_plan| fresh_plan == plan) {
        return;
    }
    // Every target row resolved BEFORE any write: a missing row
    // aborts the batch with nothing changed.
    let rows_list = element::<Element>(doc, OUTPUT_GROUP.rows_id)
        .query_selector_all(&format!(".{}", crate::rows::ROW_CLASS))
        .expect("the output rows query");
    let row_elements = crate::dom::nodes(&rows_list);
    let targets: Vec<(usize, String)> = plan
        .steps
        .iter()
        .filter_map(|step| {
            usize::try_from(step.index)
                .ok()
                .and_then(|index| row_elements.get(index).map(|_row| index))
                .map(|index| (index, step.proposed_sats.to_string()))
        })
        .collect();
    if targets.len() != plan.steps.len() {
        return;
    }
    for (index, value) in &targets {
        let row = row_elements
            .get(*index)
            .expect("the row resolved in the same pass");
        write_row_input(row, 2, value);
    }
    // The ONE batched signal: the same bubbling change event a row
    // edit dispatches, so the shared invalidation, the persistence
    // save, and the strip's recompute all run once over the finished
    // batch.
    crate::rows::form_changed(doc, &OUTPUT_GROUP);
    refresh_balance_strip(doc);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The captured signed-mainnet fixture's transaction hex, copied
    /// from demo/fixtures/tx-decode/signed-mainnet.json (the Coinbin
    /// capture at cda4559): a P2PKH spend of one prevout worth
    /// 100,000,000 sats (the lane brief's stated prevout; the parent
    /// carries it) to one output of 99,900,000 sats (the
    /// transaction's own truth, decoded below). The contains check
    /// pins the copy to the fixture file.
    const SIGNED_MAINNET_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

    /// The strip's exact line over the captured REAL transaction at
    /// the exact basis: the load view decodes the fixture, the rows
    /// carry the decoded outpoint plus the fixture's prevout amount,
    /// and the balance door at Exact reads the signed transaction's
    /// own fee: balanced, "Fee: 100,000 sats" on the line.
    #[test]
    fn the_strip_line_over_the_captured_signed_fixture_is_exact() {
        let fixture = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../demo/fixtures/tx-decode/signed-mainnet.json"
        ))
        .expect("the captured signed-mainnet fixture is readable");
        assert!(
            fixture.contains(SIGNED_MAINNET_HEX),
            "the copied hex is the fixture's own"
        );
        let view = anvil_wasm::build::tx_load_view_typed(
            SIGNED_MAINNET_HEX,
            anvil_chain::ChainProfile::Mainnet,
        )
        .expect("the fixture transaction loads");
        assert_eq!(view.version, 1);
        assert_eq!(view.locktime, 0);
        assert_eq!(view.inputs.len(), 1);
        assert_eq!(view.outputs.len(), 1);
        assert_eq!(view.outputs[0].value_sats, 99_900_000);
        assert_eq!(view.outputs[0].kind, "Address");
        // The builder rows the load creates: the outpoint and
        // sequence from the decode, the prevout amount the fixture
        // brief states, the destination the decode's own address
        // form.
        let inputs = vec![anvil_wasm::build::BalanceInput {
            previous_txid: view.inputs[0].previous_txid.clone(),
            previous_vout: view.inputs[0].previous_vout,
            sequence: view.inputs[0].sequence,
            value_sats: Some(100_000_000),
            script_pubkey_hex: String::new(),
            spend_weight_wu: None,
        }];
        let outputs = vec![anvil_wasm::build::OutputRow {
            value_sats: view.outputs[0].value_sats,
            destination: anvil_wasm::build::DestinationSpec::Address {
                address: view.outputs[0].destination.clone(),
            },
        }];
        let balance = anvil_wasm::build::balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            anvil_wasm::build::DUST_POLICY_RATE_MILLI,
            anvil_wasm::build::FeeBasis::Exact {
                // The captured fixture's own vsize (the explorer's
                // 100,000-sat fee over it is the pinned truth).
                actual_vsize: anvil_wasm::tx::tx_decode_typed(SIGNED_MAINNET_HEX)
                    .expect("the fixture decodes")
                    .vsize
                    .try_into()
                    .expect("the vsize fits in u64"),
            },
        )
        .expect("the loaded rows balance");
        assert_eq!(
            balance_strip_line(&balance, anvil_wasm::build::DUST_POLICY_RATE_MILLI),
            // The fixture's own vsize (223, its full serialization)
            // over the pinned 100,000-sat fee: 448.43 effective - the
            // figure the skeleton math (85 vB) understated to 1,176
            // vB-worth of wrong rate. The user's rate rides beside
            // them: the 669-sat target at 3, and the remainder the
            // planning figure against THAT target.
            "Remaining: 99,331 sats (unassigned) \u{b7} Fee: 100,000 sats \u{b7} 448.43 sats/vByte effective \u{b7} Target fee at 3 sats/vByte: 669 sats",
        );
    }

    /// The custom rate field's parse: a decimal string of at most
    /// three fractional digits, positive, capped at the door's own
    /// bound. Every refusal carries the shared bounds sentence (the
    /// field and the door agree); a valid text lands on the milli
    /// basis the doors compute at.
    #[rstest]
    #[case("0")]
    #[case("0.000")]
    #[case("abc")]
    #[case("")]
    #[case("   ")]
    #[case("0.0001")]
    #[case("1,5")]
    #[case("1,000")]
    #[case("1001")]
    #[case("-3")]
    #[case("3 sats")]
    fn the_custom_rate_parse_refuses_everything_outside_the_decimal_rule(#[case] text: &str) {
        let error = parse_custom_rate(text).expect_err("the text is not a valid rate");
        assert_eq!(error.detail, anvil_wasm::build::rate_bounds_message());
    }

    #[rstest]
    #[case("0.1", 100)]
    #[case("0.001", 1)]
    #[case("2.35", 2_350)]
    #[case("2.5", 2_500)]
    #[case("7", 7_000)]
    #[case(" 7 ", 7_000)]
    #[case("1000", 1_000_000)]
    fn the_custom_rate_parse_accepts_the_decimal_forms(#[case] text: &str, #[case] want: u64) {
        assert_eq!(parse_custom_rate(text).expect("a valid rate"), want);
    }

    /// The chosen rate's canonical display text (the strip label's
    /// and the facts line's rendering): trailing zeros trimmed, whole
    /// rates bare.
    #[rstest]
    #[case(100, "0.1")]
    #[case(3_000, "3")]
    #[case(2_500, "2.5")]
    fn a_chosen_rate_renders_canonically(#[case] rate_milli: u64, #[case] want: &str) {
        assert_eq!(anvil_wasm::build::canonical_rate_text(rate_milli), want);
    }

    /// A computed strip view for the line tests: the state and fee
    /// figure the line renders, the rest inert.
    fn strip_view(
        state: anvil_wasm::build::BalanceState,
        fee: anvil_wasm::build::FeeFigure,
    ) -> anvil_wasm::build::BalanceView {
        anvil_wasm::build::BalanceView {
            state,
            total_in_sats: 0,
            total_out_sats: 0,
            fee,
            vsize_unsigned: 0,
            estimated_effective_rate_milli: None,
            effective_rate_milli: None,
            excessive_fee_warning: None,
            checks: anvil_wasm::build::TransactionChecks {
                input_amounts_known: anvil_wasm::build::CheckState::NotYetKnown,
                payments_and_fee_covered: anvil_wasm::build::CheckState::NotYetKnown,
                outputs_meet_dust_limits: anvil_wasm::build::CheckState::NotYetKnown,
                fee_not_excessive: anvil_wasm::build::CheckState::NotYetKnown,
            },
            suggestion: anvil_wasm::build::SuggestionSurface::NotKnown,
        }
    }

    /// The strip's over-assigned line at the estimate basis: the
    /// policy basis's standing unlabeled form (the policy rate is
    /// the strip's assumption, so it names no rate).
    #[test]
    fn the_over_assigned_strip_line_at_the_policy_basis_is_unlabeled() {
        let view = strip_view(
            anvil_wasm::build::BalanceState::OverAssigned { sats: 8_459 },
            anvil_wasm::build::FeeFigure::Estimated { fee_sats: 459 },
        );
        assert_eq!(
            balance_strip_line(&view, anvil_wasm::build::DUST_POLICY_RATE_MILLI),
            "Remaining: -8,459 sats (over-assigned) \u{b7} Estimated fee so far: 459 sats",
        );
    }

    /// The strip's over-assigned line at a chosen non-policy estimate
    /// basis carries the door's echoed figures and names the rate:
    /// the honest label that keeps the strip and the panel one truth.
    /// The rates arrive on the milli basis and render canonically
    /// ("10" bare, "0.1" trimmed).
    #[rstest]
    #[case::the_rate_ten_chip(10_000, "10")]
    #[case::a_custom_rate(7_000, "7")]
    #[case::a_decimal_rate(100, "0.1")]
    fn the_over_assigned_strip_line_labels_a_chosen_non_policy_basis(
        #[case] rate_milli: u64,
        #[case] want_rate_text: &str,
    ) {
        let view = strip_view(
            anvil_wasm::build::BalanceState::OverAssigned { sats: 9_530 },
            anvil_wasm::build::FeeFigure::Estimated { fee_sats: 1_530 },
        );
        assert_eq!(
            balance_strip_line(&view, rate_milli),
            format!(
                "Remaining: -9,530 sats (over-assigned) \u{b7} Estimated fee so far: 1,530 sats at {want_rate_text} sats/vByte",
            ),
        );
    }

    /// The apply-at-custom-rate defect's draft: one input of 90,000
    /// sats, two P2PKH payments of 70,000 + 20,333 sats (119 vB: the
    /// policy fee 357, over-assigned 690 at policy; at 0.1 sats/vByte
    /// the fee is 12 and the shortfall 345). The rows are the wasm
    /// doors' own shapes.
    fn the_adjustment_draft() -> (
        Vec<anvil_wasm::build::BalanceInput>,
        Vec<anvil_wasm::build::OutputRow>,
    ) {
        (
            vec![anvil_wasm::build::BalanceInput {
                previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
                previous_vout: 0,
                value_sats: Some(90_000),
                sequence: 0xff_ff_ff_ff,
                script_pubkey_hex: String::new(),
                spend_weight_wu: None,
            }],
            vec![
                anvil_wasm::build::OutputRow {
                    value_sats: 70_000,
                    destination: anvil_wasm::build::DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                    },
                },
                anvil_wasm::build::OutputRow {
                    value_sats: 20_333,
                    destination: anvil_wasm::build::DestinationSpec::Address {
                        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".into(),
                    },
                },
            ],
        )
    }

    /// The apply-at-custom-rate case: the adjustment writes the
    /// door's 19,988-sat proposal (the last row's remainder figure:
    /// the inputs minus the other payment minus the fee at the chosen
    /// rate), and the strip's post-apply line reads the CHOSEN basis
    /// (balanced, fee 12, labeled "0.1"), never the policy basis's
    /// stale over-assignment (-345 at 357). The line comes from the
    /// balance door at the held selection's rate -- the exact figures
    /// the defect reverted to policy.
    #[test]
    fn the_post_apply_strip_line_reads_the_chosen_rate_not_the_policy_basis() {
        const CHOSEN_RATE_MILLI: u64 = 100;
        let (inputs, mut outputs) = the_adjustment_draft();
        let view = anvil_wasm::build::balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            CHOSEN_RATE_MILLI,
            anvil_wasm::build::FeeBasis::Estimated,
        )
        .expect("the draft is over-assigned at the chosen rate");
        let anvil_wasm::build::SuggestionSurface::Reduce {
            shortfall_sats: _,
            rows,
            route: _,
            last_output: _,
        } = view.suggestion
        else {
            panic!("expected the reduce surface");
        };
        let last = rows.last().expect("the Address row exists");
        let proposed = last.proposed_sats;
        assert!(last.adjustable, "the row can give at the chosen rate");
        assert_eq!(proposed, 19_988);
        // The apply: the ordinary row write the Adjust click performs.
        outputs[1].value_sats = proposed;
        // The strip at the held selection: the chosen basis's
        // balanced figures, labeled with the rate.
        let chosen = anvil_wasm::build::balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            CHOSEN_RATE_MILLI,
            anvil_wasm::build::FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        assert_eq!(chosen.state, anvil_wasm::build::BalanceState::Balanced);
        // The actual fee (inputs minus outputs) IS the chosen target
        // here: the single "Fee:" figure, no divergence line.
        assert_eq!(
            chosen.fee,
            anvil_wasm::build::FeeFigure::Exact { fee_sats: 12 }
        );
        assert_eq!(
            balance_strip_line(&chosen, CHOSEN_RATE_MILLI),
            "Remaining: 0 sats (balanced) \u{b7} Fee: 12 sats",
        );
        // The policy basis is the figure the strip must NOT show
        // after the apply: the stale over-assignment the defect
        // rendered.
        let policy = anvil_wasm::build::balance_view_typed(
            &inputs,
            &outputs,
            "Mainnet",
            anvil_wasm::build::DUST_POLICY_RATE_MILLI,
            anvil_wasm::build::FeeBasis::Estimated,
        )
        .expect("the rows assemble");
        assert_eq!(
            policy.fee,
            anvil_wasm::build::FeeFigure::ExactWithTarget {
                actual_sats: 12,
                target_sats: 357
            }
        );
        assert_eq!(
            balance_strip_line(&policy, anvil_wasm::build::DUST_POLICY_RATE_MILLI),
            "Remaining: -345 sats (over-assigned) \u{b7} Fee: 12 sats \u{b7} Target fee at 3 sats/vByte: 357 sats",
        );
    }

    /// The strip line's balanced state at a chosen basis: the zero
    /// remainder labeled with the rate (the post-apply line's shape).
    #[test]
    fn the_strip_line_labels_a_chosen_basis_on_the_balanced_state() {
        let view = strip_view(
            anvil_wasm::build::BalanceState::Balanced,
            anvil_wasm::build::FeeFigure::Estimated { fee_sats: 12 },
        );
        assert_eq!(
            balance_strip_line(&view, 100),
            "Remaining: 0 sats (balanced) \u{b7} Estimated fee so far: 12 sats at 0.1 sats/vByte",
        );
    }

    /// The strip line's unassigned state at a chosen basis: the
    /// remainder labeled with the rate.
    #[test]
    fn the_strip_line_labels_a_chosen_basis_on_the_unassigned_state() {
        let view = strip_view(
            anvil_wasm::build::BalanceState::Unassigned { sats: 49 },
            anvil_wasm::build::FeeFigure::Estimated { fee_sats: 51 },
        );
        assert_eq!(
            balance_strip_line(&view, 1_000),
            "Remaining: 49 sats (unassigned) \u{b7} Estimated fee so far: 51 sats at 1 sats/vByte",
        );
    }

    /// The strip line's unknown state: the reason, no figures, no
    /// rate label.
    #[test]
    fn the_strip_line_names_the_unknown_reason() {
        let view = strip_view(
            anvil_wasm::build::BalanceState::Unknown {
                reason: "fill input details first".into(),
            },
            anvil_wasm::build::FeeFigure::Absent,
        );
        assert_eq!(
            balance_strip_line(&view, anvil_wasm::build::DUST_POLICY_RATE_MILLI),
            "Remaining: unknown (fill input details first)",
        );
    }

    /// The rate choice's persistence round trip (the draft pref):
    /// the stored form is the milli figure's string (custom 0.1
    /// stores "100"), the parse gate restores it, and the restored
    /// figure drives the strip's own line at the chosen basis -- the
    /// exact figures a reload restores.
    #[test]
    fn the_stored_rate_choice_restores_the_strip_at_the_chosen_basis() {
        let restored = crate::persist::parsed_rate_choice("100")
            .expect("the custom 0.1's stored milli figure restores");
        assert_eq!(restored, 100);
        let view = strip_view(
            anvil_wasm::build::BalanceState::OverAssigned { sats: 4_812 },
            anvil_wasm::build::FeeFigure::Estimated { fee_sats: 12 },
        );
        assert_eq!(
            balance_strip_line(&view, restored),
            "Remaining: -4,812 sats (over-assigned) \u{b7} Estimated fee so far: 12 sats at 0.1 sats/vByte",
        );
    }

    /// A garbage stored rate choice prunes to the policy rate: the
    /// parse gate refuses it, the selection stands at the policy 3,
    /// and the strip's line at the policy basis names no rate.
    #[test]
    fn a_garbage_stored_rate_choice_prunes_to_the_policy_rate() {
        assert_eq!(crate::persist::parsed_rate_choice("garbage"), None);
        let view = strip_view(
            anvil_wasm::build::BalanceState::OverAssigned { sats: 8_459 },
            anvil_wasm::build::FeeFigure::Estimated { fee_sats: 459 },
        );
        assert_eq!(
            balance_strip_line(&view, anvil_wasm::build::DUST_POLICY_RATE_MILLI),
            "Remaining: -8,459 sats (over-assigned) \u{b7} Estimated fee so far: 459 sats",
        );
    }

    /// The strip line's exact basis: the balanced state names the
    /// transaction's own fee with the bare "Fee:" label (no rate,
    /// no "estimated" -- the signed transaction's truth).
    #[test]
    fn the_strip_line_labels_the_exact_basis_fee_bare() {
        let view = strip_view(
            anvil_wasm::build::BalanceState::Balanced,
            anvil_wasm::build::FeeFigure::Exact { fee_sats: 25_000 },
        );
        assert_eq!(
            balance_strip_line(&view, 100),
            "Remaining: 0 sats (balanced) \u{b7} Fee: 25,000 sats",
        );
    }

    /// The checklist's icon per state: the green check, the red
    /// cross, and the muted dash with their accessible labels. The
    /// dash is the ONLY icon a not-yet-known fact can wear; no state
    /// renders a green check for an unknown fact.
    #[rstest]
    #[case::passed(
        anvil_wasm::build::CheckState::Passed,
        "\u{2713}",
        "check-icon check-passed",
        "Passed"
    )]
    #[case::failed(
        anvil_wasm::build::CheckState::Failed,
        "\u{2715}",
        "check-icon check-failed",
        "Failed"
    )]
    #[case::not_yet_known(
        anvil_wasm::build::CheckState::NotYetKnown,
        "\u{2013}",
        "check-icon check-unknown",
        "Not yet known"
    )]
    fn the_check_icons_carry_the_state(
        #[case] state: anvil_wasm::build::CheckState,
        #[case] want_glyph: &str,
        #[case] want_class: &str,
        #[case] want_label: &str,
    ) {
        assert_eq!(check_icon(state), (want_glyph, want_class, want_label));
    }

    /// The in-flight guard on every completion path: the controls go
    /// dark at the guard's start and the drop re-enables them,
    /// whichever exit the round takes (each case name names an exit
    /// the awaited round can take; the guard's drop runs on all of
    /// them).
    #[rstest]
    #[case("success")]
    #[case("error reply")]
    #[case("transport failure")]
    #[case("timeout")]
    #[case("malformed reply")]
    fn the_in_flight_guard_re_enables_on_every_path(#[case] path: &str) {
        let dark = std::cell::Cell::new(false);
        {
            let _in_flight = FillRoundGuard::start(|disabled| dark.set(disabled));
            assert!(dark.get(), "{path}: the controls go dark on start");
        }
        assert!(!dark.get(), "{path}: the drop re-enables the controls");
    }

    /// The stale-announcement reset's structural pin (the DOM behavior
    /// itself runs in the e2e legs): both arrangeable groups announce
    /// into ONE live region, so the shared reset seam's clears through
    /// the groups' own ReorderSpec wiring cover every move note the
    /// page can hold -- a profile change, a load, any draft reset all
    /// land in reset_artifacts, and no second region exists to miss.
    #[test]
    fn the_arrangeable_groups_share_one_move_note_region() {
        let input = INPUT_GROUP
            .reorder
            .as_ref()
            .expect("the inputs are arrangeable");
        let output = OUTPUT_GROUP
            .reorder
            .as_ref()
            .expect("the outputs are arrangeable");
        assert_eq!(input.status_id, output.status_id);
    }
}
