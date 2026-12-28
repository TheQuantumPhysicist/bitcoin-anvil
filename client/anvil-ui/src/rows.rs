//! The ONE repeatable row-group component (DESIGN.md D-2-10): every
//! repeatable row group on every page -- transaction inputs,
//! transaction outputs, multisig keys, trace stack items -- renders
//! through this module, so the grid, the remove control (a small
//! cross at the row's end), and the add control (one button under the
//! group, labeled "Add <noun>") are identical everywhere.
//!
//! Rows start at zero on every load (D-2-8); while a group is empty
//! it shows its teaching sentence (D-2-3). A group's state lives in
//! the DOM (the pages' own pattern), addressed by the rows container's
//! id; the build paths and the persistence layer read the same DOM.

use crate::dom::{document, el, el_text, element, listen, nodes};
use anvil_chain::ChainProfile;
use anvil_wasm::address::address_from_pubkey_typed;
use wasm_bindgen::JsCast;
use web_sys::{Document, Element};

/// The row element's class: also the selector the over-spend focus
/// path reads rows by.
pub const ROW_CLASS: &str = "row-grid";

/// The persistence encoding's separators (record, then field):
/// control characters a single-line field cannot legitimately hold,
/// stripped on save, keep the encoding lossless for accepted values.
const ROW_SEP: &str = "\u{1e}";
const FIELD_SEP: &str = "\u{1f}";

/// Marks a meaningful group's stored rows: the mark prefixes the
/// plain encoding, so a group whose every cell is blank (the trace
/// stack's empty byte vectors) still stores a key that reads as
/// content and decodes back to its rows. A control character no
/// field value can hold (values strip controls), so typed text never
/// collides with it.
const MEANINGFUL_MARK: char = '\u{2}';

/// One column of a row: the label, the teaching hint (D-2-3), and the
/// control kind. Secret fields have no kind here: a row field is a
/// text field, a whole-number field, or a choice.
pub struct RowField {
    pub name: &'static str,
    pub hint: &'static str,
    pub kind: FieldKind,
}

/// One row field's control kind.
pub enum FieldKind {
    Text,
    /// A whole number of satoshis or an index; min="0" semantics are
    /// the field's own hint's job, this is only the input type.
    Number,
    Choice(&'static [&'static str]),
}

/// One number cell's own refusal (D-2-6 at the field): a negative, a
/// fraction, or junk text never sits silently -- the cell's hint
/// names the refusal while it stands, `aria-invalid` says so to
/// assistive tech, and both restore the moment the cell is legal
/// again. The browser's own validity check is the rule (an empty
/// field is legal; junk typed into a number input reads as badInput
/// even though its sanitized value is empty), and the mark runs once
/// at wire time so a restored draft's saved amount is judged like a
/// typed one. The followed-hint's text (a choice-driven swap) is
/// saved aside on the first mark and restored on the clean; the
/// choice itself must never target a Number field while this mark
/// can hold saved text (sync_followed_hints would overwrite the
/// hint and strand the saved restore).
fn wire_number_cell_refusal(field: &web_sys::Element) {
    let field_for_listen = field.clone();
    let field = field.clone();
    paint_number_cell(&field);
    let mark = move |_: web_sys::Event| {
        paint_number_cell(&field);
    };
    crate::dom::listen(&field_for_listen, "input", mark);
}

/// The one paint the cell's listener and the wire-time check share.
fn paint_number_cell(field: &web_sys::Element) {
    let Some(input) = field
        .query_selector("input")
        .ok()
        .flatten()
        .and_then(|node| node.dyn_into::<web_sys::HtmlInputElement>().ok())
    else {
        return;
    };
    // `check_validity` runs the browser's whole rule set (min, step,
    // bad input) without the ValidityState feature surface.
    let illegal = !input.check_validity();
    let hint = field.query_selector(".hint").ok().flatten();
    let Some(hint) = hint else { return };
    let hint = hint
        .dyn_ref::<web_sys::HtmlElement>()
        .expect("a hint is an element");
    if illegal {
        if !field.has_attribute("data-error-hint") {
            let current = hint.text_content().unwrap_or_default();
            field.set_attribute("data-error-hint", &current).ok();
        }
        hint.set_text_content(Some(
            "Enter a whole number: no minus sign, no decimals, no separators.",
        ));
        hint.set_class_name(&format!(
            "hint {}",
            crate::severity::Severity::Error.strip_classes()
        ));
        input.set_attribute("aria-invalid", "true").ok();
    } else {
        if let Some(saved) = field.get_attribute("data-error-hint") {
            hint.set_text_content(Some(&saved));
            field.remove_attribute("data-error-hint").ok();
        }
        hint.set_class_name("hint");
        input.remove_attribute("aria-invalid").ok();
    }
}

/// A followed hint inside one row: one field's teaching follows
/// another field's choice (D-2-3). The output row's Destination
/// instructions follow the row's Output type: the omnibus sentence
/// asked for four things at once, the selection asks for one.
pub struct HintFollow {
    /// The choice control's index within the row (the control that
    /// drives the hint; its selected option label indexes `hints`).
    pub source: usize,
    /// The followed field's index (whose hint span updates).
    pub target: usize,
    /// Option label → the hint the followed field shows.
    pub hints: &'static [(&'static str, &'static str)],
    /// Option label → the followed field's LABEL override (a choice
    /// whose column means something else: OP_RETURN's "Destination"
    /// is hex data). A non-matching choice restores the field's own
    /// default name.
    pub labels: &'static [(&'static str, &'static str)],
}

/// A row cell's persistence gate (the round-20 secret-persistence
/// fix, D-2-9): the parse a cell's stored value must pass first, so
/// private-key-shaped material (a WIF, an xprv, a mnemonic) and
/// unparseable text never reach the group's storage key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CellGate {
    /// No gate: the group's cells are not key-shaped by design (see
    /// the spec's field note), so every cell persists as typed.
    None,
    /// The cell must parse as a hexadecimal public key (the engine's
    /// address door, the same acceptance the multisig page's verdicts
    /// run) before its value stores.
    PubkeyHex,
}

impl CellGate {
    /// The gate's storage decision for one cell value. The parse is
    /// the engine's own, profile-independent (the door's profile
    /// argument only labels the derived addresses, so any profile
    /// decides for every profile).
    pub fn keeps_value(self, value: &str) -> bool {
        match self {
            CellGate::None => true,
            CellGate::PubkeyHex => address_from_pubkey_typed(value, ChainProfile::Mainnet).is_ok(),
        }
    }
}

/// The row-reordering wires (the up/down arrow pair a row's action
/// cluster carries when the group's rows may be arranged): where the
/// move announcements land, and the note a moved row earns when it
/// lands in the group's LAST slot. Static: the specs are consts.
#[derive(Clone, Copy)]
pub struct ReorderSpec {
    /// The polite live region (role="status") the move announcement
    /// is written to.
    pub status_id: &'static str,
    /// The announcement's note when the moved row lands in the
    /// group's last slot, before the closing period. The last OUTPUT
    /// receives the fee and remainder adjustments, so the move names
    /// the slot (", now last"); the inputs' last slot carries no
    /// such meaning, so their note is empty.
    pub last_note: &'static str,
}

/// One row group's wiring facts: where the rows live, which button
/// adds them, the group's noun (for the "Add input" / "Remove this
/// input" labels), and the teaching sentence shown while the group is
/// empty. All static: the specs are consts the pages and the
/// persistence table share.
pub struct GroupSpec {
    /// The page section the group lives in: adding, removing, or
    /// replacing a row resets that page (the shared invalidation).
    pub page: &'static str,
    pub rows_id: &'static str,
    pub add_id: &'static str,
    pub noun: &'static str,
    pub empty_text: &'static str,
    pub fields: &'static [RowField],
    /// The rows' column template (without the trailing remove column,
    /// which the component always appends). Empty: the uniform
    /// `repeat(N, minmax(0, 1fr))` grid.
    pub columns: &'static str,
    /// A field whose hint follows a sibling choice (see HintFollow).
    pub hint_follows: Option<HintFollow>,
    /// What a fully-blank row means at persistence time: a placeholder (no content) for the multisig keys and the transaction inputs and outputs, but CONTENT for the trace stack (a blank cell is an empty byte vector, the result renders "<empty vector>"), so only the stack's rows persist and restore when every cell is blank.
    pub empty_cells_meaningful: bool,
    /// The field indexes whose edit clears a tagged row's tag (the
    /// change output's "change" mark): the designation describes what
    /// the confirmed plan computed, so replacing an identifying field
    /// ends it. The outputs' type (0) and destination (1) identify;
    /// the amount does not (a re-amount'd change row stays the change
    /// output it was confirmed as). Groups without tagged rows declare
    /// nothing.
    pub tag_clearing_fields: &'static [usize],
    /// The per-cell persistence gate (the round-20 fix; see
    /// CellGate). SCOPE, stated: exactly one group gates -- the
    /// multisig participants' rows, whose documented input is a
    /// PUBLIC key. The transaction input/output rows and the trace
    /// stack accept hex, numbers, and arbitrary script text by design
    /// (txids, sat counts, byte vectors): none of those cells is
    /// key-shaped, so a key parse would wrongly empty their values
    /// and the gate would break their documented persistence.
    pub cell_gate: CellGate,
    /// The up/down arrow pair: Some for the groups whose rows the
    /// user may arrange (the transaction inputs and outputs), None
    /// for the groups whose order is fixed (the multisig
    /// participants' quorum is order-independent; the trace stack's
    /// order is the script's own).
    pub reorder: Option<ReorderSpec>,
}

/// Wires one group: the add button's label and listener, and the
/// zero-row teaching state. No row is added at wire time (D-2-8).
pub fn wire_group(doc: &Document, spec: &'static GroupSpec) {
    element::<web_sys::HtmlButtonElement>(doc, spec.add_id)
        .set_text_content(Some(&format!("Add {}", spec.noun)));
    sync_empty(doc, spec);
    listen(
        &element::<web_sys::HtmlButtonElement>(doc, spec.add_id),
        "click",
        move |_: web_sys::Event| {
            let doc = document();
            add_row(&doc, spec, &[]);
            form_changed(&doc, spec);
        },
    );
}

/// The row group changed (a row was added, removed, or replaced):
/// signal it the way a user's edit does: a bubbling change event the
/// document-level listeners read (the shared invalidation and the
/// persistence save; the boot-time restore holds both off). The
/// programmatic add paths (the change output's confirm) call this too:
/// one signal, the same listeners.
pub fn form_changed(doc: &Document, spec: &GroupSpec) {
    let container = element::<Element>(doc, spec.rows_id);
    let init = web_sys::EventInit::new();
    init.set_bubbles(true);
    let event = web_sys::Event::new_with_event_init_dict("change", &init)
        .expect("a bubbling change event builds");
    container.dispatch_event(&event).ok();
}

/// Adds one row at the group's end, prefilled with `values` (the
/// persistence and load paths; empty for the add button's fresh row).
/// Does not save: the callers that change state through this path
/// save once when they are done.
pub fn add_row(doc: &Document, spec: &'static GroupSpec, values: &[String]) {
    let container = element::<Element>(doc, spec.rows_id);
    take_empty(&container);
    let row = el(doc, "div", ROW_CLASS);
    // The row's column count rides inline (any field count works; a
    // per-count CSS ladder would cap the shape). A group's column
    // template override (the output row's wider Destination column)
    // replaces the count: the explicit template wins.
    let style = if spec.columns.is_empty() {
        format!("--row-cols: {}", spec.fields.len())
    } else {
        format!(
            "--row-cols: {}; --row-template: {}",
            spec.fields.len(),
            spec.columns
        )
    };
    row.set_attribute("style", &style).ok();
    // The row's visible index: first child (a full-width stamp above
    // the fields), text stamped by renumber below. The verdicts'
    // "input N" references name the same numbers the row cards show.
    row.append_child(&el(doc, "span", "row-index")).ok();
    for (index, field) in spec.fields.iter().enumerate() {
        let value = values.get(index).cloned().unwrap_or_default();
        row.append_child(&field_el(doc, field, &value)).ok();
    }
    sync_followed_hints(&row, spec);
    // The followed hint re-derives whenever the driving choice edits
    // (the select bubbles the change to the document too, where the
    // shared invalidation reads it).
    if let Some(follow) = &spec.hint_follows {
        let list = row
            .query_selector_all("input, select")
            .expect("the row's controls query");
        if let Some(source) = nodes(&list).into_iter().nth(follow.source) {
            let row_handle = row.clone();
            listen(
                source
                    .dyn_ref::<web_sys::EventTarget>()
                    .expect("selects are event targets"),
                "change",
                move |_: web_sys::Event| {
                    sync_followed_hints(&row_handle, spec);
                },
            );
        }
    }
    // The action cluster: the move pair (where the group declares
    // reordering) and the remove cross, one compact icon group at the
    // row's end (D-2-10: one pattern, every group). The move pair's
    // labels and disabled states re-stamp with the row's position on
    // every renumber below.
    let actions = el(doc, "div", "row-actions");
    if let Some(reorder) = spec.reorder {
        for (class, glyph, direction) in [
            ("row-move-up", "\u{2191}", MoveDirection::Up),
            ("row-move-down", "\u{2193}", MoveDirection::Down),
        ] {
            let button = el_text(doc, "button", &format!("row-move {class}"), glyph);
            button.set_attribute("type", "button").ok();
            {
                let row = row.clone();
                let handle = button
                    .dyn_ref::<web_sys::HtmlButtonElement>()
                    .expect("the move arrows are buttons")
                    .clone();
                listen(
                    button
                        .dyn_ref::<web_sys::HtmlButtonElement>()
                        .expect("the move arrows are buttons"),
                    "click",
                    move |_: web_sys::Event| {
                        let doc = document();
                        move_row(&doc, spec, reorder, &row, &handle, direction);
                    },
                );
            }
            actions.append_child(&button).ok();
        }
    }
    // The remove control: the same small cross at every row's end,
    // in every group (D-2-10).
    let remove = el_text(doc, "button", "row-remove", "\u{2715}");
    remove.set_attribute("type", "button").ok();
    remove
        .set_attribute("aria-label", &format!("Remove this {}", spec.noun))
        .ok();
    {
        let row = row.clone();
        listen(
            remove
                .dyn_ref::<web_sys::HtmlButtonElement>()
                .expect("the remove control is a button"),
            "click",
            move |_: web_sys::Event| {
                let doc = document();
                remove_row(&doc, spec, &row);
            },
        );
    }
    actions.append_child(&remove).ok();
    row.append_child(&actions).ok();
    container.append_child(&row).ok();
    renumber(&container, spec);
}

/// Adds one row prefilled with `values`, visibly tagged (the change
/// output's "change" mark): the tag rides the row as a data attribute,
/// so every renumber re-stamps the tag with the row's current index.
/// Calls the same add path (D-2-10's one row pattern); the dispatching
/// of the change event stays the caller's job, like `add_row`.
pub fn add_tagged_row(doc: &Document, spec: &'static GroupSpec, values: &[String], tag: &str) {
    add_row(doc, spec, values);
    let container = element::<Element>(doc, spec.rows_id);
    if let Some(row) = rows_in(&container).last() {
        row.set_attribute("data-row-tag", tag).ok();
        renumber(&container, spec);
    }
}

/// The shared invalidation's tag half (the round-14 finding): an edit
/// to a tagged row's identifying field clears the tag the moment the
/// edit lands, on the same input-event path the page's reset runs.
/// The tag describes what the confirmed plan computed (the change
/// output's address and type); replacing either ends that identity,
/// and re-adding requires the confirmation flow again. Re-stamps the
/// row so the tag leaves the visible card with the attribute.
pub fn clear_edited_row_tag(node: &Element) {
    let Some(row) = node.closest(&format!(".{ROW_CLASS}")).ok().flatten() else {
        return;
    };
    let Some(container) = row.parent_element() else {
        return;
    };
    let Some(spec) = crate::persist::row_groups()
        .into_iter()
        .find(|spec| spec.rows_id == container.id())
    else {
        return;
    };
    if spec.tag_clearing_fields.is_empty() || row.get_attribute("data-row-tag").is_none() {
        return;
    }
    let controls = row
        .query_selector_all("input, select")
        .expect("the row's controls query");
    let node_value = wasm_bindgen::JsValue::from(node);
    let Some(position) = crate::dom::nodes(&controls)
        .iter()
        .position(|control| wasm_bindgen::JsValue::from(control) == node_value)
    else {
        return;
    };
    if !spec.tag_clearing_fields.contains(&position) {
        return;
    }
    row.remove_attribute("data-row-tag").ok();
    renumber(&container, spec);
}

/// Removes one row through the shared removal path: the row leaves
/// the group, the empty state and the per-position stamps resync,
/// and the ONE change signal fires (one shared invalidation, one
/// persistence save, one recompute). The row's own remove cross and
/// the suggestions panel's change-removal apply share it, so a
/// removed row behaves the same however the removal was asked for.
pub fn remove_row(doc: &Document, spec: &'static GroupSpec, row: &Element) {
    row.remove();
    sync_empty(doc, spec);
    renumber(&element::<Element>(doc, spec.rows_id), spec);
    form_changed(doc, spec);
}

/// Re-stamps every row's per-position state after the group's rows
/// changed (an add, a remove, a move): the visible index, the move
/// pair's labels, and the move pair's disabled states. The Nth row
/// reads "<Noun> N" (zero-based, Bitcoin convention: the first row
/// is 0), so a removal or a swap shifts the numbers with the rows
/// and a verdict's input reference names the row the user sees. A
/// row tagged via `add_tagged_row` keeps its tag after the stamp
/// ("Output 2 \u{b7} change").
fn renumber(container: &Element, spec: &GroupSpec) {
    let rows = rows_in(container);
    let count = rows.len();
    for (position, row) in rows.iter().enumerate() {
        if let Some(stamp) = row
            .query_selector(".row-index")
            .expect("the row-index query")
        {
            let tag = row.get_attribute("data-row-tag");
            stamp.set_text_content(Some(&row_stamp_text(spec, position, tag.as_deref())));
        }
        sync_move_buttons(row, spec, position, count);
    }
}

/// One row's stamp text: the group's noun, capitalized, with its
/// zero-based position in the explicit # form ("Input #0"), plus the
/// row's tag when it carries one ("Output #1 \u{b7} change"). Pure, so
/// the numbering is testable without a DOM.
fn row_stamp_text(spec: &GroupSpec, position: usize, tag: Option<&str>) -> String {
    match tag {
        Some(tag) => format!("{} #{position} \u{b7} {tag}", capitalized_noun(spec.noun)),
        None => format!("{} #{position}", capitalized_noun(spec.noun)),
    }
}

/// The noun's capitalized form ("input" -> "Input"), shared by the
/// stamp and the move announcement.
fn capitalized_noun(noun: &str) -> String {
    let mut chars = noun.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// One row position's move-button disabled states (the pure half,
/// natively tested): up dies on the first row, down on the last, and
/// both die when the group holds a single row. The buttons stay
/// VISIBLE while disabled -- the impossible move is shown, not
/// hidden.
fn move_disabled(position: usize, count: usize) -> (bool, bool) {
    (position == 0, position + 1 == count)
}

/// The move's live-region announcement (the pure half, natively
/// tested): the group's noun with the moved row's new zero-based
/// position of the group's count, plus the group's last-slot note
/// when the row landed there (the outputs'; see ReorderSpec).
fn move_announcement(noun: &str, position: usize, count: usize, last_note: &str) -> String {
    let mut text = format!(
        "{} moved to position {position} of {count}",
        capitalized_noun(noun)
    );
    if position + 1 == count {
        text.push_str(last_note);
    }
    text.push('.');
    text
}

/// The move pair's re-stamp for one row position: the disabled
/// states (the impossible move shows, dimmed), and the dynamic
/// aria-labels naming the row's current zero-based position ("Move
/// input 1 up"). Rows without the pair (the non-reorderable groups)
/// have nothing to stamp.
fn sync_move_buttons(row: &Element, spec: &GroupSpec, position: usize, count: usize) {
    let (up_disabled, down_disabled) = move_disabled(position, count);
    for (class, arrow, disabled) in [
        ("row-move-up", "up", up_disabled),
        ("row-move-down", "down", down_disabled),
    ] {
        let Some(button) = row
            .query_selector(&format!(".{class}"))
            .expect("the move-button query")
        else {
            // The group declares no reorder: no arrows were built.
            continue;
        };
        let button = button
            .dyn_ref::<web_sys::HtmlButtonElement>()
            .expect("the move arrows are buttons");
        button.set_disabled(disabled);
        let noun = spec.noun;
        button
            .set_attribute("aria-label", &format!("Move {noun} #{position} {arrow}"))
            .ok();
    }
}

/// One row's move direction: the swap with its adjacent neighbor.
#[derive(Clone, Copy)]
enum MoveDirection {
    Up,
    Down,
}

/// The move: ONE adjacent swap, immediate, no confirmation
/// (reversible through the opposite arrow). The WHOLE row element
/// moves -- every cell, its raw text, incomplete values, the row's
/// tag and its listeners ride along -- the group renumbers, and ONE
/// change event signals the change (the shared invalidation and the
/// persistence save follow it; the persisted row order remaps
/// because the save reads the rows in their new order). Focus stays
/// with the moved row: the activated arrow, or its opposite when the
/// move just disabled it. The announcement lands in the group's
/// polite live region.
fn move_row(
    doc: &Document,
    spec: &'static GroupSpec,
    reorder: ReorderSpec,
    row: &Element,
    activated: &web_sys::HtmlButtonElement,
    direction: MoveDirection,
) {
    // An enabled move button always has its neighbor (the disabled
    // states kill the impossible moves): a missing one is a wiring
    // bug, not a user input.
    let neighbor = match direction {
        MoveDirection::Up => row.previous_element_sibling(),
        MoveDirection::Down => row.next_element_sibling(),
    }
    .expect("the adjacent row exists");
    let container = element::<Element>(doc, spec.rows_id);
    match direction {
        // Both directions are the same one-slot exchange: the other
        // row jumps across the moved one.
        MoveDirection::Up => container
            .insert_before(row, Some(&neighbor))
            .expect("the swap inserts"),
        MoveDirection::Down => container
            .insert_before(&neighbor, Some(row))
            .expect("the swap inserts"),
    };
    renumber(&container, spec);
    let rows = rows_in(&container);
    let count = rows.len();
    let new_position = rows
        .iter()
        .position(|current| {
            wasm_bindgen::JsValue::from(current) == wasm_bindgen::JsValue::from(row)
        })
        .expect("the moved row is in its group");
    form_changed(doc, spec);
    // The announcement lands after the move's own invalidation (the
    // change event's shared reset runs synchronously and empties the
    // region's stale text): the fresh announcement survives its own
    // move, a reset only ever clears an OLDER one.
    element::<Element>(doc, reorder.status_id).set_text_content(Some(&move_announcement(
        spec.noun,
        new_position,
        count,
        reorder.last_note,
    )));
    if activated.disabled() {
        let arrows = nodes(
            &row.query_selector_all(".row-move")
                .expect("the move pair query"),
        );
        let opposite = match direction {
            MoveDirection::Up => arrows.get(1),
            MoveDirection::Down => arrows.first(),
        }
        .expect("the moved row's opposite arrow exists")
        .dyn_ref::<web_sys::HtmlElement>()
        .expect("the move arrows are elements")
        .clone();
        opposite.focus().ok();
    } else {
        activated.focus().ok();
    }
}

/// Empties the group's move-announcement region: the note describes
/// the LAST arrangement edit, and a state reset rewound that draft
/// (the profile change, the load flow, any draft reset), so the
/// stale text would announce a move the rows no longer show. The
/// shared reset seam calls this; groups without the move pair have
/// no region and clear nothing.
pub fn clear_move_note(doc: &Document, spec: &GroupSpec) {
    let Some(reorder) = &spec.reorder else {
        return;
    };
    element::<Element>(doc, reorder.status_id).set_text_content(Some(""));
}

/// Applies the group's followed hint (D-2-3): the source choice's
/// selected label decides the target field's hint text. Runs when a
/// row is built (so a restored or loaded row's hint matches its
/// values) and whenever the choice changes.
fn sync_followed_hints(row: &Element, spec: &'static GroupSpec) {
    let Some(follow) = &spec.hint_follows else {
        return;
    };
    let list = row
        .query_selector_all("input, select")
        .expect("the row's controls query");
    let controls = nodes(&list);
    let Some(source) = controls.get(follow.source) else {
        return;
    };
    let Some(selected) = source
        .dyn_ref::<web_sys::HtmlSelectElement>()
        .map(|select| select.value())
    else {
        return;
    };
    let Some(target) = controls.get(follow.target) else {
        return;
    };
    // The hint span is a sibling of the control inside the field's
    // label; the control itself has no children to query.
    let Some(hint) = target
        .closest(".field")
        .ok()
        .flatten()
        .and_then(|field| field.query_selector(".hint").ok().flatten())
    else {
        return;
    };
    for (label, text) in follow.hints {
        if *label == selected {
            hint.set_text_content(Some(text));
        }
    }
    // The label rides the same selection: the override when the
    // choice renames the column, the field's own default name
    // otherwise.
    let field_name = target
        .closest(".field")
        .ok()
        .flatten()
        .and_then(|field| field.query_selector(".field-name").ok().flatten());
    let Some(name_slot) = field_name else {
        return;
    };
    let overridden = follow
        .labels
        .iter()
        .find(|(label, _)| *label == selected)
        .map(|(_, text)| *text);
    name_slot.set_text_content(Some(overridden.unwrap_or(spec.fields[follow.target].name)));
}

/// Every row's field values, in creation order -- the single read the
/// build paths, the over-spend focus, and persistence share.
pub fn values(doc: &Document, rows_id: &str) -> Vec<Vec<String>> {
    let container = element::<Element>(doc, rows_id);
    rows_in(&container).iter().map(row_fields).collect()
}

/// Removes every row, back to the teaching empty state.
pub fn clear(doc: &Document, spec: &'static GroupSpec) {
    let container = element::<Element>(doc, spec.rows_id);
    for row in rows_in(&container) {
        row.remove();
    }
    sync_empty(doc, spec);
}

/// Rebuilds the group from the persistence encoding's row values
/// (D-2-9's restore and the load control's populate).
///
/// A stored row whose cell count no longer matches the group's field
/// count is a dead shape (a column set changed across versions):
/// restoring it positionally would pour an old cell into a new
/// column -- a saved sequence landing in a hex cell. Such rows are
/// dropped, never reshaped; the group starts from the rows that
/// still match.
pub fn restore(doc: &Document, spec: &'static GroupSpec, rows: &[Vec<String>]) {
    clear(doc, spec);
    let mut restored = 0;
    for row in rows {
        if row.len() != spec.fields.len() {
            continue;
        }
        add_row(doc, spec, row);
        restored += 1;
    }
    // Rows were dropped above: the empty/complete states resync (a
    // clear already synced, an addRow does not).
    if restored < rows.len() {
        sync_empty(doc, spec);
    }
}

/// The persistence encoding of the group's rows: every cell first
/// passes the group's cell gate (the round-20 fix), then the ordinary
/// encoding rules.
pub fn encode(doc: &Document, spec: &'static GroupSpec) -> String {
    encode_rows(
        &gated_rows(&values(doc, spec.rows_id), spec.cell_gate),
        spec.empty_cells_meaningful,
    )
}

/// The gate applied to a group's rows (the pure half, the native
/// test's seam): a cell that fails the group's gate is replaced by an
/// EMPTY cell. The structure choice documented at `cell_gate`: the
/// row and field positions survive verbatim (the plain encoding
/// already round-trips blank cells beside filled ones), the refused
/// bytes store nothing, and no new encoding exists to maintain.
fn gated_rows(rows: &[Vec<String>], gate: CellGate) -> Vec<Vec<String>> {
    match gate {
        CellGate::None => rows.to_vec(),
        CellGate::PubkeyHex => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| {
                        if gate.keeps_value(cell) {
                            cell.clone()
                        } else {
                            String::new()
                        }
                    })
                    .collect()
            })
            .collect(),
    }
}

/// The boot prune's pure half (the round-20 fix): the replacement
/// raw for one stored group key. `None`: the stored raw already
/// passes (a non-gated group's key is never touched). `Some(raw)`: a
/// raw with every gate-refused cell emptied -- an empty raw removes
/// the key outright. The save path stores only gated cells, so this
/// purges what a pre-fix session (or any other writer) left behind.
pub fn pruned_raw(stored: &str, spec: &GroupSpec) -> Option<String> {
    if spec.cell_gate == CellGate::None {
        return None;
    }
    let gated = gated_rows(&decode(stored), spec.cell_gate);
    let reencoded = encode_rows(&gated, spec.empty_cells_meaningful);
    (reencoded != stored).then_some(reencoded)
}

/// The boot prune's secret count for one stored group (the round-23
/// boot note): how many of the stored cells the gate refuses AND
/// classify secret-shaped -- the values the redaction purges. The
/// count is reported, never the values; a refused non-secret cell
/// (ordinary junk) stays silent, like every other arm's junk purge.
pub fn purged_secret_cell_count(stored: &str, spec: &GroupSpec) -> usize {
    if spec.cell_gate == CellGate::None {
        return 0;
    }
    decode(stored)
        .iter()
        .flatten()
        .filter(|cell| {
            !cell.trim().is_empty()
                && !spec.cell_gate.keeps_value(cell)
                && anvil_wasm::key::is_secret_shaped_key(cell)
        })
        .count()
}

/// The pure half of the encoding (the native test's seam).
fn encode_rows(rows: &[Vec<String>], empty_cells_meaningful: bool) -> String {
    let plain: String = rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|value| strip_controls(value))
                .collect::<Vec<_>>()
                .join(FIELD_SEP)
        })
        .collect::<Vec<_>>()
        .join(ROW_SEP);
    // The blank cells are content (the trace stack's empty byte
    // vectors): any set of rows, even an all-blank one, stores a
    // marked key; only a zero-row group is no content.
    if empty_cells_meaningful {
        if rows.is_empty() {
            return String::new();
        }
        return format!("{MEANINGFUL_MARK}{plain}");
    }
    // A group whose every cell is empty holds no user content (the
    // round-11 finding: "Add Input" with nothing typed stored a key
    // of bare separators and counted as a draft): it encodes as the
    // no-content form, so persistence prunes the key and the Saved
    // Data count never sees it. A blank row BESIDE a filled one
    // keeps its place in the encoding.
    if rows
        .iter()
        .all(|row| row.iter().all(|cell| cell.trim().is_empty()))
    {
        return String::new();
    }
    plain
}

/// Whether a stored group's raw holds content: a meaningful group's
/// marked raw always does, and anything beyond the separators'
/// control characters does otherwise. A raw of bare separators (an
/// all-empty placeholder group's stale key from an older session)
/// reads as absent, so the restore and the Saved Data count skip it.
pub fn raw_holds_content(raw: &str) -> bool {
    raw.starts_with(MEANINGFUL_MARK) || raw.chars().any(|c| !c.is_control())
}

/// Decodes a saved group; a raw without content decodes to no rows
/// (the key reads as absent). A marked raw is content even when the
/// rows it names are blank (a lone mark is one blank row).
pub fn decode(raw: &str) -> Vec<Vec<String>> {
    if let Some(rows) = raw.strip_prefix(MEANINGFUL_MARK) {
        return split_rows(rows);
    }
    if !raw_holds_content(raw) {
        return Vec::new();
    }
    split_rows(raw)
}

fn split_rows(raw: &str) -> Vec<Vec<String>> {
    raw.split(ROW_SEP)
        .map(|record| record.split(FIELD_SEP).map(str::to_string).collect())
        .collect()
}

/// Shows the group's teaching sentence while it has no rows (D-2-3's
/// empty state), removes it once a row exists.
fn sync_empty(doc: &Document, spec: &'static GroupSpec) {
    let container = element::<Element>(doc, spec.rows_id);
    if rows_in(&container).is_empty() {
        if container
            .query_selector(".row-empty")
            .expect("the empty-state query")
            .is_none()
        {
            container
                .append_child(&el_text(doc, "div", "row-empty", spec.empty_text))
                .ok();
        }
    } else {
        take_empty(&container);
    }
}

fn take_empty(container: &Element) {
    if let Some(empty) = container
        .query_selector(".row-empty")
        .expect("the empty-state query")
    {
        empty.remove();
    }
}

fn rows_in(container: &Element) -> Vec<Element> {
    let list = container
        .query_selector_all(&format!(".{ROW_CLASS}"))
        .expect("the group's rows query");
    nodes(&list)
}

/// One row's field values, in the order the fields were created.
fn row_fields(row: &Element) -> Vec<String> {
    let list = row
        .query_selector_all("input, select")
        .expect("the row's controls query");
    nodes(&list)
        .iter()
        .filter_map(|node| {
            node.dyn_ref::<web_sys::HtmlInputElement>()
                .map(|input| input.value().trim().to_string())
                .or_else(|| {
                    node.dyn_ref::<web_sys::HtmlSelectElement>()
                        .map(|select| select.value().trim().to_string())
                })
        })
        .collect()
}

fn field_el(doc: &Document, field: &RowField, value: &str) -> Element {
    let label = el(doc, "label", "field");
    label
        .append_child(&el_text(doc, "span", "field-name", field.name))
        .ok();
    match field.kind {
        FieldKind::Choice(options) => {
            let select = doc.create_element("select").expect("select creates");
            for option in options {
                let node = doc.create_element("option").expect("option creates");
                node.set_text_content(Some(option));
                select.append_child(&node).ok();
            }
            if !value.is_empty() {
                select
                    .dyn_ref::<web_sys::HtmlSelectElement>()
                    .expect("selects are selects")
                    .set_value(value);
            }
            label.append_child(&select).ok();
        }
        FieldKind::Number => {
            let input = doc.create_element("input").expect("input creates");
            input.set_attribute("type", "number").ok();
            // A negative, a fraction, or junk is refused at the cell
            // (D-2-6 at the field): min and step give the browser the
            // rule, the listener paints the refusal, the strip and
            // build gates stay as the second line.
            input.set_attribute("min", "0").ok();
            input.set_attribute("step", "1").ok();
            input.set_class_name("mono");
            input.set_attribute("spellcheck", "false").ok();
            if !value.is_empty() {
                input.set_attribute("value", value).ok();
            }
            label.append_child(&input).ok();
            wire_number_cell_refusal(&label);
        }
        FieldKind::Text => {
            let input = doc.create_element("input").expect("input creates");
            input.set_attribute("type", "text").ok();
            input.set_class_name("mono");
            input.set_attribute("spellcheck", "false").ok();
            if !value.is_empty() {
                input.set_attribute("value", value).ok();
            }
            label.append_child(&input).ok();
        }
    }
    if !field.hint.is_empty() {
        label
            .append_child(&el_text(doc, "span", "hint", field.hint))
            .ok();
    }
    label
}

fn strip_controls(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// BIP 32 official test vector 1's master xprv (the published
    /// string; the same pin persist.rs's gate tests carry).
    const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    /// BIP 39's published vector 1: twelve "abandon" words ending
    /// "about" (trezor's official vector set).
    const BIP39_VECTOR1_WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn an_all_blank_group_encodes_as_no_content() {
        // Every cell empty: the no-content form, so persistence
        // prunes the key and Saved Data never counts the group.
        let blank = vec![vec![String::new()]];
        assert_eq!(encode_rows(&blank, false), "");
        assert_eq!(encode_rows(&[], false), "");
        assert_eq!(encode_rows(&[vec![" ".into(), " ".into()]], false), "");
        // A blank row beside a filled one keeps its place.
        let mixed = vec![vec!["a".into()], vec![String::new()]];
        assert_eq!(encode_rows(&mixed, false), "a\u{1e}");
        assert_eq!(decode(&encode_rows(&mixed, false)), mixed);
    }

    /// The trace stack's blank cells are CONTENT (the round-12
    /// finding): a blank cell is an empty byte vector the result
    /// renders as "<empty vector>", so a meaningful group's blank
    /// rows persist and restore, and a restored draft runs the same
    /// trace. Zero rows still stores no key.
    #[test]
    fn a_meaningful_blank_group_keeps_its_blank_rows() {
        let one_blank = vec![vec![String::new()]];
        let encoded = encode_rows(&one_blank, true);
        assert!(raw_holds_content(&encoded));
        assert_eq!(decode(&encoded), one_blank);
        let two_blank = vec![vec![String::new()], vec![String::new()]];
        assert_eq!(decode(&encode_rows(&two_blank, true)), two_blank);
        let mixed = vec![vec!["aa".into()], vec![String::new()]];
        assert_eq!(decode(&encode_rows(&mixed, true)), mixed);
        // The mark itself carries no user text: values strip control
        // characters, so a typed value can never forge it.
        assert_eq!(encode_rows(&[], true), "");
        // The placeholder groups' semantics are unchanged.
        assert_eq!(encode_rows(&one_blank, false), "");
        assert_eq!(decode(""), Vec::<Vec<String>>::new());
    }

    /// A stale separator-only key (an all-empty group from an older
    /// session) reads as absent: no rows are restored from it.
    #[test]
    fn a_separator_only_key_reads_as_absent() {
        assert_eq!(decode(""), Vec::<Vec<String>>::new());
        assert_eq!(decode("\u{1d}"), Vec::<Vec<String>>::new());
        assert_eq!(decode("\u{1e}\u{1f}"), Vec::<Vec<String>>::new());
        assert!(!raw_holds_content("\u{1e}\u{1f}"));
        assert!(raw_holds_content("a\u{1e}"));
    }

    /// The visible row index: zero-based (Bitcoin convention), the
    /// group's noun capitalized, re-stamped on every add/remove so a
    /// verdict's "input N" names the number the row card shows. A
    /// tagged row's stamp carries the tag ("Output #1 \u{b7} change").
    #[test]
    fn row_stamps_are_zero_based_capitalized() {
        assert_eq!(row_stamp_text(&INPUT_SPEC_STAND_IN, 0, None), "Input #0");
        assert_eq!(row_stamp_text(&INPUT_SPEC_STAND_IN, 1, None), "Input #1");
        assert_eq!(
            row_stamp_text(&stack_spec_stand_in(), 2, None),
            "Stack item #2"
        );
        assert_eq!(
            row_stamp_text(&INPUT_SPEC_STAND_IN, 0, Some("change")),
            "Input #0 \u{b7} change"
        );
    }

    /// A stand-in spec for the stamp's noun (the real specs live in
    /// the page modules, which the native test's crate graph keeps
    /// DOM-wired); only `noun` matters here.
    const INPUT_SPEC_STAND_IN: GroupSpec = GroupSpec {
        page: "create-tx",
        rows_id: "tx-input-rows",
        add_id: "tx-add-input",
        noun: "input",
        empty_text: "",
        fields: &[],
        columns: "",
        hint_follows: None,
        empty_cells_meaningful: false,
        tag_clearing_fields: &[],
        cell_gate: CellGate::None,
        reorder: None,
    };

    fn stack_spec_stand_in() -> GroupSpec {
        GroupSpec {
            noun: "stack item",
            ..INPUT_SPEC_STAND_IN
        }
    }

    /// The gated group's stand-in (the multisig keys' shape; the real
    /// spec lives in the page module, which the native test's crate
    /// graph keeps DOM-wired).
    const KEY_SPEC_STAND_IN: GroupSpec = GroupSpec {
        page: "multisig",
        rows_id: "multisig-key-rows",
        add_id: "multisig-add-key",
        noun: "key",
        empty_text: "",
        fields: &[],
        columns: "",
        hint_follows: None,
        empty_cells_meaningful: false,
        tag_clearing_fields: &[],
        cell_gate: CellGate::PubkeyHex,
        reorder: None,
    };

    /// The separators are structural: encode then decode round-trips
    /// multi-row, multi-field values exactly (minus control
    /// characters, which no single-line field legitimately holds).
    #[test]
    fn row_encoding_round_trips() {
        let rows = vec![
            vec!["abc".into(), "1234".into()],
            vec!["a1b2c3".into(), "0".into()],
        ];
        let encoded = encode_rows(&rows, false);
        assert_eq!(encoded, "abc\u{1f}1234\u{1e}a1b2c3\u{1f}0");
        assert_eq!(decode(&encoded), rows);
        assert_eq!(encode_rows(&[], false), "");
        assert_eq!(
            encode_rows(&[vec!["a\u{1e}b".into(), "c\u{1f}d".into()]], false),
            "ab\u{1f}cd"
        );
    }

    /// The round-20 row-cell gate, pinned at the pure seam: the
    /// published canon for every refused class (the secret-key-1 WIF
    /// from anvil-keys' own suite, the BIP 32 vector 1 master xprv,
    /// BIP 39's published twelve-word vector) and the compressed
    /// secp256k1 generator as the accepted participant key.
    #[rstest]
    #[case::the_valid_pubkey_keeps(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        true
    )]
    #[case::a_wif_cell_never_stores("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn", false)]
    #[case::an_xprv_cell_never_stores(V1_XPRV, false)]
    #[case::a_mnemonic_cell_never_stores(BIP39_VECTOR1_WORDS, false)]
    #[case::garbage_never_stores("private-sentinel", false)]
    #[case::an_empty_cell_stays_empty("", false)]
    fn the_pubkey_cell_gate_keeps_only_a_parsed_pubkey(#[case] value: &str, #[case] want: bool) {
        assert_eq!(
            CellGate::PubkeyHex.keeps_value(value),
            want,
            "the cell gate's decision for {:.24}...",
            value
        );
    }

    /// The gated group's stored structure: refused cells store EMPTY
    /// while every row position survives, so a mixed valid/invalid
    /// group reloads with its shape intact and the secret bytes in no
    /// stored value. An ungated group persists as typed (the scope:
    /// tx/stack cells are not key-shaped).
    #[test]
    fn gated_rows_preserve_positions_and_drop_refused_bytes() {
        let pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let rows = vec![
            vec![pubkey.to_string()],
            vec!["KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn".to_string()],
            vec![V1_XPRV.to_string()],
            vec![BIP39_VECTOR1_WORDS.to_string()],
        ];
        let encoded = encode_rows(&gated_rows(&rows, CellGate::PubkeyHex), false);
        assert_eq!(
            decode(&encoded),
            vec![
                vec![pubkey.to_string()],
                vec![String::new()],
                vec![String::new()],
                vec![String::new()],
            ],
            "the refused cells store empty at their own positions"
        );
        // The ungated groups' cells persist as typed, WIF text and all
        // (their shapes are not key-shaped; the scope note at
        // cell_gate).
        assert_eq!(gated_rows(&rows, CellGate::None), rows);
    }

    /// The boot prune's pure half: a stored raw whose cells were
    /// written before the gate existed is rewritten with the refused
    /// cells emptied, a raw left with no content yields the empty raw
    /// (the key goes), and an already-clean raw is returned unchanged
    /// (None: idempotent).
    #[test]
    fn pruned_raw_purges_refused_cells_from_a_stored_group() {
        let pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let spec = KEY_SPEC_STAND_IN;
        // A pre-fix session's stored WIF beside valid keys: the WIF's
        // bytes leave the raw, both rows keep their positions.
        let stored = format!("{pubkey}\u{1e}KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
        let pruned = pruned_raw(&stored, &spec).expect("the raw changes");
        assert_eq!(
            decode(&pruned),
            vec![vec![pubkey.to_string()], vec![String::new()]]
        );
        // A stored secret alone holds no content once refused: the
        // key goes (the empty raw).
        let alone = pruned_raw(
            "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
            &spec,
        )
        .expect("the raw changes");
        assert_eq!(alone, "");
        // Idempotent: a clean raw prunes to itself (None).
        let clean = format!("{pubkey}\u{1e}");
        assert_eq!(pruned_raw(&clean, &spec), None);
        // A non-gated group's key is never touched.
        assert_eq!(pruned_raw(&stored, &INPUT_SPEC_STAND_IN), None);
    }

    /// The move pair's disabled matrix (the pure half): the first
    /// row cannot move up, the last cannot move down, a lone row
    /// cannot move at all -- and the buttons stay visible while
    /// disabled.
    #[rstest]
    #[case::the_lone_row_cannot_move(0, 1, true, true)]
    #[case::the_first_row_cannot_move_up(0, 2, true, false)]
    #[case::the_last_row_cannot_move_down(1, 2, false, true)]
    #[case::a_three_row_first(0, 3, true, false)]
    #[case::a_three_row_middle(1, 3, false, false)]
    #[case::a_three_row_last(2, 3, false, true)]
    fn the_move_buttons_disable_at_the_group_ends(
        #[case] position: usize,
        #[case] count: usize,
        #[case] up_disabled: bool,
        #[case] down_disabled: bool,
    ) {
        assert_eq!(move_disabled(position, count), (up_disabled, down_disabled));
    }

    /// The move's live-region announcement: the group's noun, the
    /// moved row's new zero-based position of the group's count, and
    /// the last-slot note ONLY where the group declares one (the
    /// outputs'; a false "now last" would be noise on a middle row,
    /// and the inputs' last slot carries no fee semantics).
    #[rstest]
    #[case::an_output_to_the_middle(
        "output",
        1,
        3,
        ", now last",
        "Output moved to position 1 of 3."
    )]
    #[case::an_output_now_last(
        "output",
        2,
        3,
        ", now last",
        "Output moved to position 2 of 3, now last."
    )]
    #[case::the_first_of_one_is_position_zero(
        "output",
        0,
        1,
        ", now last",
        "Output moved to position 0 of 1, now last."
    )]
    #[case::an_input_to_the_middle("input", 0, 3, "", "Input moved to position 0 of 3.")]
    #[case::an_input_now_last_has_no_note("input", 2, 3, "", "Input moved to position 2 of 3.")]
    fn the_move_announcement_names_the_position_and_the_last_note(
        #[case] noun: &str,
        #[case] position: usize,
        #[case] count: usize,
        #[case] last_note: &str,
        #[case] want: &str,
    ) {
        assert_eq!(move_announcement(noun, position, count, last_note), want);
    }

    /// The move's persistence contract, the load-bearing half: the
    /// persisted draft is ONE key per group keyed by the group's id,
    /// and the move remaps it by writing the rows in their NEW order
    /// (the save reads the DOM; the encoding is the seam here). Every
    /// cell moves with its row -- raw text, incomplete values,
    /// invalid partial text included -- so a reload reproduces the
    /// reordered rows exactly. Two-row and three-row cases.
    #[test]
    fn a_move_remaps_the_persisted_rows_under_the_groups_one_key() {
        // The output rows' shape: type, destination, amount. The
        // partial destination (typed, not yet a valid address) and
        // the incomplete amount are exactly the draft a move must
        // not lose, clean, or mix.
        // Two rows: the only move swaps them.
        let two = vec![
            vec!["Address".into(), "bc1qexample".into(), "1000".into()],
            vec!["Address".into(), "1BgGZ9tcN4rm".into(), "20".into()],
        ];
        let mut moved = two.clone();
        moved.swap(0, 1);
        let before = encode_rows(&two, false);
        let after = encode_rows(&moved, false);
        assert_ne!(before, after, "the move rewrote the key's value");
        assert_eq!(decode(&after), moved, "no cell lost, mixed, or trimmed");
        // The reversal (the opposite arrow) restores the draft byte
        // for byte.
        let mut reverted = moved.clone();
        reverted.swap(0, 1);
        assert_eq!(encode_rows(&reverted, false), before);
        // Three rows: the middle row moves down, its partial text
        // riding along; the outer rows keep their places.
        let three = vec![
            vec!["Address".into(), "bc1qexample".into(), "1000".into()],
            vec!["Address".into(), "1BgGZ9tcN4rm".into(), "20".into()],
            vec!["Address".into(), "3EktnHQD7bf".into(), "3000".into()],
        ];
        let mut moved_three = three;
        moved_three.swap(1, 2);
        assert_eq!(
            decode(&encode_rows(&moved_three, false)),
            moved_three,
            "the middle row's cells land intact at the last position"
        );
        assert_eq!(moved_three[2][1], "1BgGZ9tcN4rm");
        assert_eq!(moved_three[2][2], "20");
    }
}
