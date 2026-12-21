//! Card 6, Sign: review what a signature commits to, then sign one
//! input. The WIF crosses only through the password-style input
//! (D-1-6) into the engine's signer. Each phase's failures focus the
//! field that caused them (D-2-6).

use super::{
    chain_profile_id, fail, next_state, on_submit_and_click, run, state_of, text_of, u64_of,
};
use bitcoin::hex::DisplayHex as _;
use wasm_bindgen::JsCast;
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "sign", move |doc| {
        match state_of(doc, "sign").as_str() {
            "reviewed" => sign(doc),
            "signed" => {
                let artifact = text_of(doc, "sign-result-artifact");
                super::carry_to(doc, "verify", "verify-data", &artifact);
            }
            _ => review(doc),
        }
    });
}

fn prevout_value(
    doc: &Document,
) -> Result<Option<anvil_wasm::tx::TxOutSpec>, anvil_wasm::error::WasmError> {
    let sats = text_of(doc, "sign-prevout-sats");
    let script = text_of(doc, "sign-prevout-script");
    if sats.is_empty() && script.is_empty() {
        return Ok(None);
    }
    Ok(Some(anvil_wasm::tx::TxOutSpec {
        value_sats: sats.parse().map_err(|_| {
            anvil_wasm::error::WasmError::msg(format!(
                "the previous output's amount must be a whole number of satoshis, not {sats:?}."
            ))
        })?,
        script_pubkey_hex: script,
    }))
}

fn key_spec(doc: &Document) -> anvil_wasm::sign::SignKeySpec {
    anvil_wasm::sign::SignKeySpec {
        wif: text_of(doc, "sign-wif"),
        compressed: true,
    }
}

/// The input index and prevout both pre-flight before the engine
/// call, so a parse failure focuses the field that caused it (D-2-6).
fn preflight(doc: &Document) -> Option<(u64, Option<anvil_wasm::tx::TxOutSpec>)> {
    let input_index = match u64_of(doc, "sign-input-index", "Input index") {
        Ok(value) => value,
        Err(error) => {
            fail(
                doc,
                "sign",
                "sign-input-index",
                "Choose the input you intend to sign, then try again.",
                &error,
            );
            return None;
        }
    };
    let prevouts = match prevout_value(doc) {
        Ok(value) => value,
        Err(error) => {
            fail(
                doc,
                "sign",
                "sign-prevout-sats",
                "Enter the previous output's exact value in satoshis, then try again.",
                &error,
            );
            return None;
        }
    };
    Some((input_index, prevouts))
}

fn review(doc: &Document) {
    let artifact = text_of(doc, "sign-artifact");
    let sighash_mode = anvil_wasm::sign::SighashModeName(text_of(doc, "sign-sighash"));
    let Some((input_index, prevouts)) = preflight(doc) else {
        return;
    };
    run(
        doc,
        "sign",
        "sign-artifact",
        "Check the transaction or PSBT and the input's details, then review again.",
        move |doc| {
            let args = anvil_wasm::sighash::SighashExplainArgs {
                tx_hex: artifact.clone(),
                input_index,
                sighash_type: mode_byte(&sighash_mode)?,
                prevouts: vec![prevouts],
            };
            let explanation = anvil_wasm::sighash::sighash_explain_typed(&args)?;
            next_state(doc, "sign", "reviewed", "Sign transaction");
            Ok(anvil_wasm::sighash::sighash_explain_report(
                &explanation,
                &args,
            ))
        },
    );
}

fn sign(doc: &Document) {
    let artifact = text_of(doc, "sign-artifact");
    let sighash_mode = anvil_wasm::sign::SighashModeName(text_of(doc, "sign-sighash"));
    let key = key_spec(doc);
    let profile_id = chain_profile_id(doc);
    let path = text_of(doc, "sign-path");
    let leaf = text_of(doc, "sign-leaf-script");
    let control = text_of(doc, "sign-control-block");
    let Some((input_index, prevouts)) = preflight(doc) else {
        return;
    };
    // Script path: the leaf and control block are hex material; their
    // encoding failures focus their own fields before the engine call.
    if path == "Script path" {
        for (value, field, corrective) in [
            (
                &leaf,
                "sign-leaf-script",
                "Enter the Taproot leaf script in hex, then sign again.",
            ),
            (
                &control,
                "sign-control-block",
                "Enter the control block in hex, then sign again.",
            ),
        ] {
            if let Err(error) = anvil_wasm::support::hex_bytes(value) {
                return fail(doc, "sign", field, corrective, &error);
            }
        }
    }
    run(
        doc,
        "sign",
        "sign-wif",
        "Check the key and its spending script, then sign again.",
        move |doc| {
            let profile = anvil_wasm::profile::parse_profile(&profile_id)?;
            let index = anvil_wasm::support::narrow(input_index)?;
            let mode = &sighash_mode;
            let mut prevout_slots: Vec<Option<anvil_wasm::tx::TxOutSpec>> = vec![None; index];
            prevout_slots.push(prevouts);
            if path == "Script path" {
                let signature = anvil_wasm::sign::sign_input_script_path_typed(
                    &artifact,
                    input_index,
                    mode,
                    &prevout_slots,
                    &anvil_wasm::sign::ScriptPathSpec {
                        leaf_script_hex: leaf.clone(),
                        control_block_hex: control.clone(),
                    },
                    &key,
                    profile,
                )?;
                signed_state(doc, &signature.encoded.as_hex().to_string());
                return Ok(anvil_wasm::sign::signature_report(
                    &signature.sighash_hex,
                    &signature.encoded.as_hex().to_string(),
                    "(script path: the leaf's key)",
                    input_index,
                ));
            }
            let signature = anvil_wasm::sign::sign_input_ecdsa_typed(
                &artifact,
                input_index,
                mode,
                &prevout_slots,
                &key,
                profile,
            )?;
            signed_state(doc, &artifact);
            Ok(anvil_wasm::sign::signature_report(
                &signature.sighash_hex,
                &signature.encoded.as_hex().to_string(),
                &signature.pubkey.as_hex().to_string(),
                input_index,
            ))
        },
    );
}

fn signed_state(doc: &Document, artifact: &str) {
    if let Some(field) = doc.get_element_by_id("sign-result-artifact") {
        field
            .dyn_ref::<web_sys::HtmlInputElement>()
            .expect("the artifact carry field is an input")
            .set_value(artifact);
    }
    // Signed: the next click carries the artifact to the Verify page.
    next_state(doc, "sign", "signed", "Verify signatures");
}

/// The selected mode's consensus value for the explain args.
fn mode_byte(
    mode: &anvil_wasm::sign::SighashModeName,
) -> Result<u32, anvil_wasm::error::WasmError> {
    Ok(anvil_wasm::sign::parse_mode(mode)?.to_consensus_u32())
}
