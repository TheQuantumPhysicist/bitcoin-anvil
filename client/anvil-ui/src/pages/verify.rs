//! Card 5, Verify: decode an artifact before trusting it. The kind
//! select dispatches to the right engine seam; a WIF switches to a
//! secret input (D-1-6).

use super::{
    ClassifiedRefusal, chain_profile_id, next_state, on_submit_and_click, run, run_classified,
    run_two, state_of, text_of, wif_refusal,
};
use crate::dom::element;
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
        element::<web_sys::HtmlElement>(doc, "verify-secret-panel").set_hidden(!secret_kind);
    });
    on_submit_and_click(doc, "verify", move |doc| {
        match state_of(doc, "verify").as_str() {
            "unsigned" => {
                let artifact = text_of(doc, "verify-result-artifact");
                super::carry_to(doc, "sign", "sign-artifact", &artifact);
            }
            "signed" => {
                let artifact = text_of(doc, "verify-result-artifact");
                super::carry_to(doc, "broadcast", "broadcast-tx", &artifact);
            }
            _ => verify(doc),
        }
    });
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
    // artifact type (D-2-6: the error's fix is type-specific).
    let corrective = match kind.as_str() {
        "Transaction" => {
            "Paste the transaction's complete hexadecimal encoding, then verify again."
        }
        "Address" => "Enter the address exactly as generated, then verify again.",
        "Redeem script" => "Enter the script's hexadecimal encoding, then verify again.",
        "Public key" => "Enter the public key's hexadecimal encoding, then verify again.",
        _ => "Check the key's chain prefix, then verify again.",
    };
    match kind.as_str() {
        "Transaction" => {
            run_two(doc, "verify", "verify-data", corrective, move |_doc| {
                let decoded = anvil_wasm::tx::tx_decode_typed(&data)?;
                let validity = anvil_wasm::tx::tx_validity_typed(&data);
                // The artifact travels to Sign or Broadcast through the
                // hidden carry field.
                set_carry(_doc, &data);
                match (&validity.signatures, is_unsigned(&validity)) {
                    (_, true) => next_state(_doc, "verify", "unsigned", "Sign transaction"),
                    _ => next_state(_doc, "verify", "signed", "Review broadcast"),
                }
                Ok((
                    anvil_wasm::tx::tx_decode_report(&decoded),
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

/// Unsigned = every input's signature status is Unsigned (or the
/// signature layer never ran). The validity type is the engine's own
/// serde type, re-exported by anvil-wasm.
fn is_unsigned(validity: &anvil_wasm::ValidityReport) -> bool {
    match &validity.signatures {
        anvil_wasm::SignatureLayer::NotReached => true,
        anvil_wasm::SignatureLayer::PerInput(statuses) => statuses.iter().all(|status| {
            match status {
                anvil_wasm::SignatureStatus::Unsigned => true,
                // Any other status means some signing material ran.
                anvil_wasm::SignatureStatus::Signed { evidence: _ }
                | anvil_wasm::SignatureStatus::Unknown { reason: _ } => false,
            }
        }),
    }
}
