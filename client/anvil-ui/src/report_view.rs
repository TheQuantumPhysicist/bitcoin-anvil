//! The report renderer (DESIGN.md D-2-4, D-2-5): heading, badge,
//! labeled rows, expandable evidence, four-layer verdict. One
//! component renders every capability's report; no per-page DOM code
//! repeats it.

use crate::dom::{el, el_text};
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
    panel
        .append_child(&el_text(
            &doc,
            "span",
            &format!("badge {}", badge_class(&report.badge.kind)),
            &report.badge.label,
        ))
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

    let verdict = el(&doc, "div", "verdict");
    let layer = |name: &str, text: &str, class: &str| {
        verdict
            .append_child(&el_text(&doc, "p", "layer", name))
            .ok();
        verdict.append_child(&el_text(&doc, "p", class, text)).ok();
    };
    layer("Conclusion", &report.verdict.conclusion, "conclusion");
    layer("Reason", &report.verdict.reason, "reason");
    if !report.verdict.evidence.is_empty() {
        verdict
            .append_child(&el_text(&doc, "p", "layer", "Evidence"))
            .ok();
        for fact in &report.verdict.evidence {
            verdict
                .append_child(&el_text(&doc, "p", "evidence-line", fact))
                .ok();
        }
    }
    layer("Next action", &report.verdict.next_action, "next-action");
    panel.append_child(&verdict).ok();

    panel
        .dyn_ref::<HtmlElement>()
        .expect("result panels are HtmlElements")
        .set_hidden(false);
}

/// Renders an error as the same report shape (D-2-6): what failed,
/// why nothing was computed, and the corrective action.
pub fn render_error(
    panel: &Element,
    detail: &str,
    corrective: &str,
    offending_field: Option<&str>,
) {
    let doc = panel.owner_document().expect("the panel has a document");
    let report = InspectionReport {
        heading: "The request could not run".into(),
        badge: anvil_wasm::report::Badge::new(BadgeKind::Rejected, "Needs attention"),
        rows: vec![Row::text("What failed", detail)],
        evidence: vec![],
        verdict: anvil_wasm::report::Verdict {
            conclusion: detail.to_string(),
            reason: "The engine refused the request; nothing was computed, and everything you entered is still in place.".into(),
            evidence: vec![],
            next_action: corrective.into(),
        },
    };
    panel.set_class_name("result error-report");
    render(panel, &report);
    panel.set_class_name("result");
    if let Some(field) = offending_field {
        crate::dom::focus(&doc, field);
    }
}

/// Appends a second report block to a panel (the composed decode +
/// validity view on the Verify page).
pub fn render_append(panel: &Element, report: &InspectionReport) {
    let doc = panel.owner_document().expect("the panel has a document");
    let block = el(&doc, "div", "report-block");
    block
        .append_child(&el_text(&doc, "h3", "", &report.heading))
        .ok();
    block
        .append_child(&el_text(
            &doc,
            "span",
            &format!("badge {}", badge_class(&report.badge.kind)),
            &report.badge.label,
        ))
        .ok();
    block.append_child(&build_rows(&doc, &report.rows)).ok();
    let verdict = el(&doc, "div", "verdict");
    verdict
        .append_child(&el_text(
            &doc,
            "p",
            "conclusion",
            &report.verdict.conclusion,
        ))
        .ok();
    verdict
        .append_child(&el_text(
            &doc,
            "p",
            "next-action",
            &report.verdict.next_action,
        ))
        .ok();
    block.append_child(&verdict).ok();
    panel.append_child(&block).ok();
}

fn badge_class(kind: &BadgeKind) -> &'static str {
    match kind {
        BadgeKind::Decoded => "decoded",
        BadgeKind::Verified => "verified",
        BadgeKind::Unknown => "unknown",
        BadgeKind::Rejected => "rejected",
    }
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
