//! The report renderer (DESIGN.md D-2-4, D-2-5): heading, labeled
//! rows, expandable evidence, four-layer verdict. One component
//! renders every capability's report; no per-page DOM code repeats
//! it. The verdict's severity treatment (the grammar's four
//! surfaces) comes from the severity module's one mapping of the
//! report's own badge kind, never from styling guesses; the verdict's
//! Evidence and Next action layers collapse under one disclosure.

use crate::dom::{el, el_text};
use crate::severity::Severity;
use anvil_wasm::report::{BadgeKind, InspectionReport, Row, RowValue};
use wasm_bindgen::JsCast;
use web_sys::{Document, Element, HtmlElement};

/// Renders one report into the panel (replacing its content) and
/// shows the panel.
pub fn render(panel: &Element, report: &InspectionReport) {
    let doc = panel.owner_document().expect("the panel has a document");
    panel.set_text_content(None);

    panel
        .append_child(&el_text(&doc, "h3", "", &report.heading))
        .ok();

    let rows = build_rows(&doc, &report.rows);
    panel.append_child(&rows).ok();

    if !report.evidence.is_empty() {
        let details = el(&doc, "details", "evidence");
        let summary = el_text(&doc, "summary", "", "Evidence");
        details.append_child(&summary).ok();
        for group in &report.evidence {
            let group_node = el(&doc, "div", "group");
            group_node
                .append_child(&el_text(&doc, "p", "", &group.label))
                .ok();
            group_node.append_child(&build_rows(&doc, &group.rows)).ok();
            details.append_child(&group_node).ok();
        }
        panel.append_child(&details).ok();
    }

    panel.append_child(&build_verdict(&doc, report)).ok();

    panel
        .dyn_ref::<HtmlElement>()
        .expect("result panels are HtmlElements")
        .set_hidden(false);
}

/// The four-layer verdict box (D-2-5), rendered as one severity
/// surface: the badge kind's severity (the one mapping in
/// `crate::severity`) picks the surface class set, and the badge
/// rides the box inline before the Conclusion. Conclusion and Reason
/// stay visible; Evidence and Next action collapse by default under
/// one native disclosure (the same details/summary pattern the
/// evidence groups use).
fn build_verdict(doc: &Document, report: &InspectionReport) -> Element {
    let severity = Severity::from(report.badge.kind);
    let verdict = el(
        doc,
        "div",
        &format!("verdict {}", severity.surface_classes()),
    );
    verdict
        .append_child(&el_text(
            doc,
            "span",
            &format!("badge {}", severity.badge_classes()),
            &report.badge.label,
        ))
        .ok();
    emit_layer(
        doc,
        &verdict,
        "Conclusion",
        &report.verdict.conclusion,
        "conclusion",
    );
    emit_layer(doc, &verdict, "Reason", &report.verdict.reason, "reason");

    let more = el(doc, "details", "verdict-more");
    let summary = el_text(doc, "summary", "", "Show more details");
    more.append_child(&summary).ok();
    if report.verdict.evidence.is_empty() {
        emit_layer(
            doc,
            &more,
            "Evidence",
            &format!(
                "{}: {}. No additional observations reported.",
                report.heading, report.badge.label
            ),
            "evidence-line",
        );
    } else {
        more.append_child(&el_text(doc, "p", "layer", "Evidence"))
            .ok();
        for fact in &report.verdict.evidence {
            more.append_child(&el_text(doc, "p", "evidence-line", fact))
                .ok();
        }
    }
    emit_layer(
        doc,
        &more,
        "Next action",
        &report.verdict.next_action,
        "next-action",
    );
    verdict.append_child(&more).ok();
    verdict
}

/// One verdict layer: the layer's name, then its line.
fn emit_layer(doc: &Document, container: &Element, name: &str, text: &str, class: &str) {
    container
        .append_child(&el_text(doc, "p", "layer", name))
        .ok();
    container.append_child(&el_text(doc, "p", class, text)).ok();
}

/// The offending field's visible human label: the `.field-name` span
/// of the label the control sits in ("Previous transactions (hex)"
/// style). Internal ids never reach the visible layers (the round-14
/// finding); the id itself stays in the collapsed evidence. A control
/// without a field label (the header's chain profile) has none.
fn field_display_label(doc: &Document, control_id: &str) -> Option<String> {
    let name = doc
        .get_element_by_id(control_id)?
        .closest("label.field")
        .ok()??
        .query_selector(".field-name")
        .ok()??;
    let label = name
        .dyn_ref::<web_sys::Element>()?
        .text_content()?
        .trim()
        .to_string();
    (!label.is_empty()).then_some(label)
}

/// Renders an error as the same report shape (D-2-6): what failed,
/// why nothing was computed, and the corrective action. The visible
/// layers carry the actionable plain text and the offending field's
/// HUMAN label (no internal ids); the technical evidence -- the
/// engine's raw rejection and the internal field id -- stays in the
/// collapsed details (the round-14 finding). The strong treatment
/// rides the verdict box (the badge kind's data), not the panel.
pub fn render_error(
    panel: &Element,
    detail: &str,
    corrective: &str,
    offending_field: Option<&str>,
) {
    let doc = panel.owner_document().expect("the panel has a document");
    let label = offending_field.and_then(|id| field_display_label(&doc, id));
    let report = InspectionReport {
        heading: "The request could not run".into(),
        badge: anvil_wasm::report::Badge::new(BadgeKind::Rejected, "Needs attention"),
        rows: match &label {
            Some(label) => vec![Row::text("Refused field", label.clone())],
            None => vec![],
        },
        evidence: vec![],
        verdict: anvil_wasm::report::Verdict {
            conclusion: match &label {
                Some(label) => format!(
                    "The {label} field's input was refused before anything was computed; everything you entered is still in place."
                ),
                None => {
                    "The engine refused the request before anything was computed; everything you entered is still in place.".into()
                }
            },
            // The visible Reason is the actionable plain text (the
            // page's own corrective sentence), never the engine's raw
            // rejection and never a generic refusal.
            reason: corrective.to_string(),
            evidence: vec![match offending_field {
                Some(field) => format!(
                    "Input refusal. Check field: {field}. The engine's rejection: {detail}"
                ),
                None => format!("The engine's rejection: {detail}"),
            }],
            next_action: corrective.into(),
        },
    };
    render(panel, &report);
    if let Some(field) = offending_field {
        crate::dom::focus(&doc, field);
    }
}

/// Appends a second report block to a panel (the composed decode +
/// validity view on the Verify page).
pub fn render_append(panel: &Element, report: &InspectionReport) {
    let doc = panel.owner_document().expect("the panel has a document");
    let block = el(&doc, "div", "report-block");
    render(&block, report);
    panel.append_child(&block).ok();
}

fn build_rows(doc: &Document, rows: &[Row]) -> Element {
    let list = el(doc, "dl", "rows");
    for row in rows {
        // The kind decides the row's rendering class; exhaustive so a
        // new RowValue must be given a rendering decision here.
        let classes: Vec<&str> = match row.kind {
            RowValue::Text => vec![],
            RowValue::Hex | RowValue::Asm | RowValue::Address => vec!["mono"],
            RowValue::Sats => vec!["sats"],
            RowValue::Number => vec![],
        };
        let dt = el_text(doc, "dt", "", &row.label);
        let dd = el_text(doc, "dd", &classes.join(" "), &row.value);
        list.append_child(&dt).ok();
        list.append_child(&dd).ok();
    }
    list
}
