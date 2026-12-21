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
use wasm_bindgen::JsCast;
use web_sys::{Document, Element};

/// The row element's class: also the selector the over-spend focus
/// path reads rows by.
pub const ROW_CLASS: &str = "row-grid";

/// The persistence encoding's separators (record, then field):
/// control characters a single-line field cannot legitimately hold,
/// stripped on save, keep the encoding lossless for accepted values.
// Storage skips empty strings. Reserve a stripped control for one blank item.
const EMPTY_ITEM: &str = "\u{1d}";
const ROW_SEP: &str = "\u{1e}";
const FIELD_SEP: &str = "\u{1f}";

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
/// persistence save; the boot-time restore holds both off).
fn form_changed(doc: &Document, spec: &GroupSpec) {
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
    let row = el(
        doc,
        "div",
        &format!("{ROW_CLASS} cols-{}", spec.fields.len()),
    );
    // A group's column template override (the output row's wider
    // Destination column): a CSS variable, so the narrow-viewport
    // override of grid-template-columns in the stylesheet still wins.
    if !spec.columns.is_empty() {
        row.set_attribute("style", &format!("--row-template: {}", spec.columns))
            .ok();
    }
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
                row.remove();
                let doc = document();
                sync_empty(&doc, spec);
                form_changed(&doc, spec);
            },
        );
    }
    row.append_child(&remove).ok();
    container.append_child(&row).ok();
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
pub fn restore(doc: &Document, spec: &'static GroupSpec, rows: &[Vec<String>]) {
    clear(doc, spec);
    for row in rows {
        add_row(doc, spec, row);
    }
}

/// The persistence encoding of the group's rows.
pub fn encode(doc: &Document, rows_id: &str) -> String {
    encode_rows(&values(doc, rows_id))
}

/// The pure half of the encoding (the native test's seam).
fn encode_rows(rows: &[Vec<String>]) -> String {
    let encoded = rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|value| strip_controls(value))
                .collect::<Vec<_>>()
                .join(FIELD_SEP)
        })
        .collect::<Vec<_>>()
        .join(ROW_SEP);
    if encoded.is_empty() && !rows.is_empty() {
        EMPTY_ITEM.into()
    } else {
        encoded
    }
}

/// Decodes a saved group; storage skips the zero-row encoding.
pub fn decode(raw: &str) -> Vec<Vec<String>> {
    if raw == EMPTY_ITEM {
        return vec![vec![String::new()]];
    }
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
            input.set_class_name("mono");
            input.set_attribute("spellcheck", "false").ok();
            if !value.is_empty() {
                input.set_attribute("value", value).ok();
            }
            label.append_child(&input).ok();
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
    label
        .append_child(&el_text(doc, "span", "hint", field.hint))
        .ok();
    label
}

fn strip_controls(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_stack_row_survives_storage() {
        let blank = vec![vec![String::new()]];
        let encoded = encode_rows(&blank);
        assert_ne!(encoded, encode_rows(&[]));
        assert_eq!(decode(&encoded), blank);
    }

    /// The separators are structural: encode then decode round-trips
    /// multi-row, multi-field values exactly (minus control
    /// characters, which no single-line field legitimately holds).
    #[test]
    fn row_encoding_round_trips() {
        let rows = vec![
            vec!["abc".into(), "1234".into()],
            vec!["a1b2c3".into(), "0".into()],
        ];
        let encoded = encode_rows(&rows);
        assert_eq!(encoded, "abc\u{1f}1234\u{1e}a1b2c3\u{1f}0");
        assert_eq!(decode(&encoded), rows);
        assert_eq!(decode(""), vec![vec![String::new()]]);
        assert_eq!(encode_rows(&[]), "");
        assert_eq!(
            encode_rows(&[vec!["a\u{1e}b".into(), "c\u{1f}d".into()]]),
            "ab\u{1f}cd"
        );
    }
}
