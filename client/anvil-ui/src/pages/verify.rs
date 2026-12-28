//! Card 5, Verify: decode an artifact before trusting it. The kind
//! select dispatches to the right engine seam; a WIF switches to a
//! secret input (D-1-6).

use super::{
    ClassifiedRefusal, chain_profile_id, next_state, on_submit_and_click, run, run_classified,
    run_two, state_of, text_of, wif_refusal,
};
use crate::dom::{element, result_panel};
use crate::report_view::render;
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use wasm_bindgen::JsCast;
use web_sys::Document;

pub fn wire(doc: &Document) {
    // WIF switches to secret input: the password field replaces the
    // visible textarea while WIF is selected.
    let kind = element::<web_sys::HtmlSelectElement>(doc, "verify-kind");
    let doc_handle = doc.clone();
    crate::dom::listen(&kind, "change", move |_: web_sys::Event| {
        let doc = &doc_handle;
        let secret_kind = super::text_of(doc, "verify-kind") == "WIF";
        element::<web_sys::HtmlElement>(doc, "verify-data").set_hidden(secret_kind);
        element::<web_sys::HtmlElement>(doc, "verify-data-secret").set_hidden(!secret_kind);
        // The reveal's span (the button with it) dies with the field:
        // a Reveal control over an invisible field is a dead control.
        if let Some(span) = element::<web_sys::HtmlElement>(doc, "verify-data-secret")
            .closest("span.field-with-button")
            .ok()
            .flatten()
            .and_then(|span| span.dyn_into::<web_sys::HtmlElement>().ok())
        {
            span.set_hidden(!secret_kind);
        }
        element::<web_sys::HtmlElement>(doc, "verify-secret-panel").set_hidden(!secret_kind);
    });
    on_submit_and_click(doc, "verify", move |doc| {
        match state_of(doc, "verify").as_str() {
            "unsigned" | "incomplete" => {
                let artifact = text_of(doc, "verify-result-artifact");
                super::carry_typed(doc, "sign", "sign-artifact", &artifact, None);
            }
            "signed" => {
                let artifact = text_of(doc, "verify-result-artifact");
                super::carry_typed(doc, "broadcast", "broadcast-tx", &artifact, None);
            }
            _ => verify(doc),
        }
    });
}

/// The kind-swap refusal (the round-21 finding), wired AFTER the
/// shared invalidation (wire_all calls it there, the multisig
/// refusal's ordering) and at the DOCUMENT level like it: the
/// verdict must survive the invalidation's hide on the same event
/// (a select-attached listener would run in the target phase, before
/// the invalidation, and its render would be erased). The kind just
/// switched to the secret one while the Data field holds
/// secret-shaped text -- the paste must never ride the field's
/// persistence (the kind-aware storage gate already refuses it), and
/// the helping verdict names the situation and focuses the field's
/// visible control.
pub fn wire_kind_refusal(doc: &Document) {
    for event in ["input", "change"] {
        let doc_handle = doc.clone();
        let target: web_sys::EventTarget = doc.clone().into();
        crate::dom::listen(&target, event, move |raw: web_sys::Event| {
            let doc = &doc_handle;
            // The boot-time restore dispatches the restored kind's
            // change; it renders no verdicts.
            if crate::persist::restoring() {
                return;
            }
            let Some(node) = raw.target() else {
                return;
            };
            let Some(edited) = node.dyn_ref::<web_sys::Element>() else {
                return;
            };
            // The kind select is the only switch that can re-class the
            // Data field.
            if edited.get_attribute("id").as_deref() != Some("verify-kind") {
                return;
            }
            if super::text_of(doc, "verify-kind") != "WIF" {
                return;
            }
            let data = super::text_of(doc, "verify-data");
            if !data.is_empty() && anvil_wasm::key::is_secret_shaped_key(&data) {
                refuse_secret_data(doc);
            }
        });
    }
}

/// The Data field's helping verdict for a secret-shaped paste (D-2-6):
/// the text stays in the field so it can be cleared or moved, the
/// verdict promises nothing was stored, and the field's visible
/// control (the password-style twin under the secret kind) takes the
/// focus.
fn refuse_secret_data(doc: &Document) {
    let panel = result_panel(doc, "verify");
    panel.set_class_name("result");
    render(
        &panel,
        &InspectionReport {
            heading: "The Data field holds a private key".into(),
            badge: Badge::new(BadgeKind::Rejected, "Needs attention"),
            rows: vec![Row::text("Refused field", "Data")],
            evidence: vec![],
            verdict: Verdict {
                conclusion: "This looks like a private key in a field that may persist.".into(),
                reason: "It will not be saved.".into(),
                evidence: vec![
                    "The text stays in the field so you can clear or move it; nothing from it was stored."
                        .into(),
                ],
                next_action: "Clear it, or move it to the password-style field.".into(),
            },
        },
    );
    crate::dom::focus(doc, "verify-data-secret");
}

fn verify(doc: &Document) {
    let kind = text_of(doc, "verify-kind");
    let data = if kind == "WIF" {
        text_of(doc, "verify-data-secret")
    } else {
        text_of(doc, "verify-data")
    };
    let profile_id = chain_profile_id(doc);
    // The corrective names the expected encoding for the selected
    // artifact type (D-2-6: the error's fix is type-specific). The
    // transaction sentence states the hex RULE in plain words first
    // (the round-14 finding: the visible reason must be actionable,
    // not the engine's raw rejection), then the retry.
    let corrective = match kind.as_str() {
        "Transaction" => {
            "Transaction hex must contain only 0-9 and a-f (or A-F), with two characters per byte. Paste the transaction's complete hexadecimal encoding, then verify again."
        }
        "Address" => "Enter the address exactly as generated, then verify again.",
        "Redeem script" => "Enter the script's hexadecimal encoding, then verify again.",
        "Public key" => "Enter the public key's hexadecimal encoding, then verify again.",
        _ => "Check the key's chain prefix, then verify again.",
    };
    match kind.as_str() {
        "Transaction" => {
            run_two(doc, "verify", "verify-data", corrective, move |_doc| {
                // The profile is explicit: the decode report derives
                // every address-form output's address under it (D-2-2).
                let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
                let decoded = anvil_wasm::tx::tx_decode_typed(&data)?;
                let validity = anvil_wasm::tx::tx_validity_typed(&data);
                // The artifact travels to Sign or Broadcast through the
                // hidden carry field.
                set_carry(_doc, &data);
                let (state, label) = anvil_wasm::tx::signature_action(&validity.signatures);
                next_state(_doc, "verify", state, label);
                Ok((
                    anvil_wasm::tx::tx_decode_report(&decoded, profile),
                    anvil_wasm::tx::tx_validity_report(&validity),
                ))
            });
        }
        "Address" => {
            run(doc, "verify", "verify-data", corrective, move |doc| {
                let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
                let decoded = anvil_wasm::address::address_decode_typed(&data, profile)?;
                next_state(doc, "verify", "other", "Inspect another");
                Ok(anvil_wasm::address::address_decode_report(&decoded))
            });
        }
        "Redeem script" => {
            run(doc, "verify", "verify-data", corrective, move |doc| {
                let disassembly = anvil_wasm::script::script_disassemble_typed(&data)?;
                next_state(doc, "verify", "other", "Inspect another");
                Ok(anvil_wasm::script::script_disassemble_report(&disassembly))
            });
        }
        "Public key" => {
            run(doc, "verify", "verify-data", corrective, move |doc| {
                let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
                let addresses = anvil_wasm::address::address_from_pubkey_typed(&data, profile)?;
                next_state(doc, "verify", "other", "Inspect another");
                Ok(anvil_wasm::address::address_from_pubkey_report(&addresses))
            });
        }
        _ => {
            // WIF: key inspection with the profile's network check. The
            // refusal's cause decides the corrective (D-2-5): a
            // malformed encoding, another chain's prefix, and impossible
            // key bytes have different fixes.
            run_classified(doc, "verify", move |doc| {
                let profile = anvil_wasm::profile::parse_profile(&profile_id).map_err(|error| {
                    ClassifiedRefusal {
                        error,
                        field: "verify-data-secret",
                        corrective: "Check the chain profile, then verify again.",
                    }
                })?;
                let view = anvil_wasm::key::key_wif_inspect_typed(&data, profile)
                    .map_err(|refusal| wif_refusal(refusal, "verify-data-secret"))?;
                next_state(doc, "verify", "other", "Inspect another");
                Ok(anvil_wasm::key::key_wif_report(&view))
            });
        }
    }
}

fn set_carry(doc: &Document, artifact: &str) {
    if let Some(field) = doc.get_element_by_id("verify-result-artifact") {
        field
            .dyn_into::<web_sys::HtmlInputElement>()
            .expect("the artifact carry field is an input")
            .set_value(artifact);
    }
}
