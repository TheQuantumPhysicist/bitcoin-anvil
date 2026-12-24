//! Review and sign one input. Only assembled transactions travel to Verify.
use super::{
    chain_profile_id, fail, next_state, on_submit_and_click, run, run_two, state_of, text_of,
    u64_of,
};
use crate::dom::element;
use anvil_wasm::{
    error::WasmError,
    psbt,
    report::{BadgeKind, InspectionReport, Row},
    sighash, sign, support, tx,
};
use bitcoin::hex::DisplayHex as _;
use web_sys::{Document, HtmlInputElement, HtmlSelectElement};

pub fn wire(doc: &Document) {
    sync_path_fields(doc);
    let source = element::<web_sys::HtmlTextAreaElement>(doc, "sign-artifact");
    let handle = doc.clone();
    crate::dom::listen(&source, "input", move |_: web_sys::Event| {
        replace_artifact(&handle)
    });
    let mode_wif = element::<HtmlInputElement>(doc, "sign-key-mode-wif");
    let mode_derived = element::<HtmlInputElement>(doc, "sign-key-mode-derived");
    let handle = doc.clone();
    crate::dom::listen(&mode_wif, "change", move |_: web_sys::Event| {
        sync_key_mode(&handle)
    });
    let handle = doc.clone();
    crate::dom::listen(&mode_derived, "change", move |_: web_sys::Event| {
        sync_key_mode(&handle)
    });
    sync_key_mode(doc);
    let index = element::<HtmlInputElement>(doc, "sign-input-index");
    let handle = doc.clone();
    crate::dom::listen(&index, "input", move |_: web_sys::Event| {
        clear_spend(&handle)
    });
    let path = element::<HtmlSelectElement>(doc, "sign-path");
    let handle = doc.clone();
    crate::dom::listen(&path, "change", move |_: web_sys::Event| {
        sync_path_fields(&handle)
    });
    on_submit_and_click(doc, "sign", |doc| match state_of(doc, "sign").as_str() {
        "psbt" => {
            element::<HtmlSelectElement>(doc, "psbt-operation").set_value("Inspect");
            crate::dom::set_field_hidden(doc, "psbt-second", true);
            super::carry_typed(
                doc,
                "psbt",
                "psbt-artifact",
                &text_of(doc, "sign-result-artifact"),
                None,
            );
        }
        "assembled" => super::carry_typed(
            doc,
            "verify",
            "verify-data",
            &text_of(doc, "sign-result-artifact"),
            Some("Transaction"),
        ),
        "reviewed" => authorize(doc, true),
        _ => authorize(doc, false),
    });
}

pub fn replace_artifact(doc: &Document) {
    use anvil_wasm::SignatureStatus;
    let artifact = text_of(doc, "sign-artifact");
    let index = if artifact.starts_with("cHNidP") {
        psbt::psbt_finalizability_typed(&artifact)
            .ok()
            .and_then(|r| match psbt::readiness(&r) {
                psbt::Readiness::Sign(indices) => indices.first().copied(),
                psbt::Readiness::Finalize | psbt::Readiness::Blocked(_) => None,
            })
    } else if let anvil_wasm::SignatureLayer::PerInput(inputs) =
        tx::tx_validity_typed(&artifact).signatures
    {
        inputs.iter().position(|status| match status {
            SignatureStatus::Unsigned => true,
            SignatureStatus::Signed { evidence: _ } | SignatureStatus::Unknown { reason: _ } => {
                false
            }
        })
    } else {
        None
    };
    element::<HtmlInputElement>(doc, "sign-input-index")
        .set_value(&index.unwrap_or_default().to_string());
    clear_spend(doc);
}

fn clear_spend(doc: &Document) {
    for id in [
        "sign-wif",
        "sign-prevout-sats",
        "sign-prevout-script",
        "sign-leaf-script",
        "sign-control-block",
    ] {
        element::<HtmlInputElement>(doc, id).set_value("");
    }
    element::<HtmlSelectElement>(doc, "sign-path").set_value("Key path");
    element::<HtmlSelectElement>(doc, "sign-sighash").set_value("All");
    sync_path_fields(doc);
}

/// Whether the derived-key (session) entry mode is selected.
fn derived_mode(doc: &Document) -> bool {
    element::<HtmlInputElement>(doc, "sign-key-mode-derived").checked()
}

/// The key-entry mode's sync (the derived-key handoff, round-21): the
/// WIF field shows for the WIF mode; the derived panel shows for the
/// session mode, its provenance rows read from the session-carry
/// fields. The carry fields are read-only session state: nothing here
/// dispatches events (the handoff calls this directly after its
/// writes), so the shared invalidation's page reset never races the
/// panel's fill.
pub fn sync_key_mode(doc: &Document) {
    let derived = derived_mode(doc);
    crate::dom::set_field_hidden(doc, "sign-wif", derived);
    element::<web_sys::HtmlElement>(doc, "sign-derived-panel").set_hidden(!derived);
    if !derived {
        return;
    }
    let carried = !text_of(doc, "sign-carry-xprv").is_empty();
    let path = if carried {
        text_of(doc, "sign-carry-path")
    } else {
        "(none carried in this session)".to_string()
    };
    let address = if carried {
        match text_of(doc, "sign-carry-address") {
            address if address.is_empty() => "(none: the path ends at an account node)".to_string(),
            address => address,
        }
    } else {
        "(none carried in this session)".to_string()
    };
    let profile = if carried {
        text_of(doc, "sign-carry-profile")
    } else {
        "(none carried in this session)".to_string()
    };
    element::<web_sys::HtmlElement>(doc, "sign-derived-path").set_text_content(Some(&path));
    element::<web_sys::HtmlElement>(doc, "sign-derived-address").set_text_content(Some(&address));
    element::<web_sys::HtmlElement>(doc, "sign-derived-profile").set_text_content(Some(&profile));
}

/// The profile change's explicit session-carry clear (the round-21
/// finding's invalidation clause): the carry survives page EDITS by
/// the skip in reset_page, so it lives outside the form reset's
/// reach there; the one path a profile change takes clears it here,
/// the seed workbench's own reset's pattern. The carried key is dead
/// the moment the profile changes: its address and provenance were
/// derived under the OLD profile.
pub fn clear_session_carry(doc: &Document) {
    for id in [
        "sign-carry-xprv",
        "sign-carry-path",
        "sign-carry-address",
        "sign-carry-profile",
    ] {
        element::<HtmlInputElement>(doc, id).set_value("");
    }
    sync_key_mode(doc);
}

/// The Seed Generation page's "Send this key to Sign" handoff (the
/// round-21 finding): the derived leaf's xprv, its full path, the
/// address, and the profile id travel in the sign form's session-carry
/// fields (`input[type=hidden]` marked `data-session-carry`: the same
/// mechanism the PSBT/verify handoffs use, structurally absent from
/// persistence, D-2-9), and the page opens in the derived-key mode
/// with the provenance shown. Session-only by construction: the
/// fields are DOM state, so a refresh drops them, and the profile
/// change's form reset clears them (the standard invalidation).
pub fn carry_derived_key(doc: &Document, xprv: &str, path: &str, address: &str, profile_id: &str) {
    // The shared invalidation first: any previous authorization review
    // describes the OLD key's artifact and is dead the moment a new
    // carry lands (the same stale-invalidation an edit triggers).
    super::reset_page(doc, "sign");
    for (id, value) in [
        ("sign-carry-xprv", xprv),
        ("sign-carry-path", path),
        ("sign-carry-address", address),
        ("sign-carry-profile", profile_id),
    ] {
        element::<HtmlInputElement>(doc, id).set_value(value);
    }
    // Every carry overwrite is a NEW key proposal: the deliberate
    // confirmation is the user's acknowledgment of ONE carried key
    // (leaf, path, address, profile together), so any overwrite --
    // including one whose provenance differs only in the path,
    // address, or profile -- unticks it. The next sign attempt refuses
    // until the box is ticked again for the key now shown.
    element::<HtmlInputElement>(doc, "sign-derived-confirm").set_checked(false);
    // Set without dispatching: the mode radio's own listener would
    // run the invalidation's reset against the fresh carry. The sync
    // call below applies the mode's visibilities directly.
    element::<HtmlInputElement>(doc, "sign-key-mode-wif").set_checked(false);
    element::<HtmlInputElement>(doc, "sign-key-mode-derived").set_checked(true);
    sync_key_mode(doc);
    crate::persist::save_all(doc);
    crate::nav::show_page(doc, "sign");
    crate::dom::focus(doc, "sign-artifact");
}

fn sync_path_fields(doc: &Document) {
    let artifact = text_of(doc, "sign-artifact");
    let no_raw = artifact.is_empty() || artifact.starts_with("cHNidP");
    element::<web_sys::HtmlElement>(doc, "sign-prevouts").set_hidden(no_raw);
    crate::dom::set_field_hidden(doc, "sign-path", no_raw);
    let hidden = no_raw || text_of(doc, "sign-path") != "Script path";
    crate::dom::set_field_hidden(doc, "sign-leaf-script", hidden);
    crate::dom::set_field_hidden(doc, "sign-control-block", hidden);
}

fn authorize(doc: &Document, signing: bool) {
    let index = match u64_of(
        doc,
        "sign-input-index",
        "Input index",
        0..=u64::from(u32::MAX),
    ) {
        Ok(index) => index,
        Err(error) => {
            return fail(
                doc,
                "sign",
                "sign-input-index",
                "Choose the input to sign.",
                &error,
            );
        }
    };
    let artifact = text_of(doc, "sign-artifact");
    let mode = sign::SighashModeName(text_of(doc, "sign-sighash"));
    let script_path = text_of(doc, "sign-path") == "Script path";
    let is_psbt = artifact.starts_with("cHNidP");
    if is_psbt && script_path {
        return fail(
            doc,
            "sign",
            "sign-path",
            "Select Key path for PSBT signing.",
            &WasmError::msg("PSBT signing supports ECDSA key spends only."),
        );
    }
    if is_psbt {
        let status = match psbt::psbt_finalizability_typed(&artifact) {
            Ok(status) => status,
            Err(error) => {
                return fail(
                    doc,
                    "sign",
                    "sign-artifact",
                    "Enter a complete Base64 PSBT.",
                    &error,
                );
            }
        };
        let Some(selected) = usize::try_from(index)
            .ok()
            .filter(|i| *i < status.inputs.len())
        else {
            return fail(
                doc,
                "sign",
                "sign-input-index",
                "Choose an existing zero-based input index.",
                &WasmError::msg(format!(
                    "Input {index} is outside this PSBT's {} inputs.",
                    status.inputs.len()
                )),
            );
        };
        let decision = psbt::readiness(&status);
        let failure = match &decision {
            psbt::Readiness::Sign(indices) if indices.contains(&selected) => None,
            psbt::Readiness::Sign(_) => Some("sign-input-index"),
            psbt::Readiness::Blocked(_) | psbt::Readiness::Finalize => Some("sign-artifact"),
        };
        if let Some(field) = failure {
            return fail(
                doc,
                "sign",
                field,
                &decision.action(),
                &WasmError::msg(format!(
                    "Input {index} does not need a supported PSBT signature."
                )),
            );
        }
    }
    if is_psbt && !signing {
        return run_two(
            doc,
            "sign",
            "sign-artifact",
            "Check the Base64 PSBT and selected input.",
            |doc| {
                let profile = anvil_wasm::profile::parse_profile(&chain_profile_id(doc))?;
                let (inspection, view) =
                    psbt::psbt_inspect_view_typed(&artifact, psbt::PsbtEncoding::Base64, profile)?;
                let readiness = psbt::psbt_finalizability_typed(&artifact)?;
                let mut report = psbt::psbt_inspect_report(&inspection, &view);
                report.heading = "Authorization review".into();
                report.rows = psbt::authorization_rows(&artifact, index, profile)?;
                report
                    .rows
                    .push(Row::text("Requested sighash", text_of(doc, "sign-sighash")));
                report.verdict.next_action = "Check recipients, embedded UTXO and requested sighash before adding a partial signature.".into();
                next_state(doc, "sign", "reviewed", "Sign PSBT");
                Ok((report, psbt::psbt_finalizability_report(&readiness)))
            },
        );
    }
    let args = if is_psbt {
        None
    } else {
        match raw_args(doc, artifact.clone(), index, &mode) {
            Ok(args) => Some(args),
            Err((field, error)) => {
                return fail(
                    doc,
                    "sign",
                    field,
                    "Check the transaction, input index and spent output.",
                    &error,
                );
            }
        }
    };
    let spec = script_path.then(|| sign::ScriptPathSpec {
        leaf_script_hex: text_of(doc, "sign-leaf-script"),
        control_block_hex: text_of(doc, "sign-control-block"),
    });
    if let Some(path) = &spec {
        for (field, value, hint) in [
            (
                "sign-leaf-script",
                &path.leaf_script_hex,
                "Enter the tapleaf script in hex.",
            ),
            (
                "sign-control-block",
                &path.control_block_hex,
                "Enter the control block in hex.",
            ),
        ] {
            if value.is_empty() || support::hex_bytes(value).is_err() {
                return fail(
                    doc,
                    "sign",
                    field,
                    hint,
                    &WasmError::msg("Missing or invalid hexadecimal data."),
                );
            }
        }
    }
    if !signing {
        return run(
            doc,
            "sign",
            if script_path {
                "sign-control-block"
            } else {
                "sign-artifact"
            },
            "Check the transaction and previous output details.",
            |doc| {
                let args = args.ok_or_else(|| WasmError::msg("Missing transaction."))?;
                let profile = anvil_wasm::profile::parse_profile(&chain_profile_id(doc))?;
                let mut rows =
                    tx::authorization_rows(&args.tx_hex, index, &args.prevouts, profile)?;
                let explanation = if let Some(spec) = &spec {
                    rows.push(Row::hex("Tapleaf script", &spec.leaf_script_hex));
                    rows.push(Row::hex("Control block", &spec.control_block_hex));
                    sign::explain_script_path(&args, spec)?
                } else {
                    sighash::sighash_explain_typed(&args)?
                };
                let mut report = sighash::sighash_explain_report(&explanation, &args);
                report.heading = "Authorization review".into();
                report.rows.splice(..0, rows);
                next_state(doc, "sign", "reviewed", "Sign transaction");
                Ok(report)
            },
        );
    }
    // The derived-key mode's deliberate confirm gates the SIGN step
    // (the one that consumes the key): the review above covers what
    // will be signed, the panel covers where the key came from, and
    // the tick is the user's own acknowledgment that this key can
    // spend (D-2-6: the refusal focuses the field and keeps the
    // state).
    if derived_mode(doc) {
        if !element::<HtmlInputElement>(doc, "sign-derived-confirm").checked() {
            return fail(
                doc,
                "sign",
                "sign-derived-confirm",
                "Review the address and path above, then tick the deliberate confirmation and sign again.",
                &WasmError::msg(
                    "Signing with a carried derived key needs its deliberate confirmation: the key can spend.",
                ),
            );
        }
        if text_of(doc, "sign-carry-xprv").is_empty() {
            return fail(
                doc,
                "sign",
                "sign-key-mode-wif",
                "Derive a key on Seed Generation and choose 'Send this key to Sign', or switch the key entry back to WIF.",
                &WasmError::msg("No derived key is carried in this session."),
            );
        }
    }
    run(
        doc,
        "sign",
        if derived_mode(doc) {
            "sign-key-mode-wif"
        } else {
            "sign-wif"
        },
        "Check the key and its spending script, then sign again.",
        |doc| {
            let profile = anvil_wasm::profile::parse_profile(&chain_profile_id(doc))?;
            // The ONE signing material shape below this point is the
            // WIF spec: the derived-key mode converts its session
            // carry through the engine's seam (the WIF is secret and
            // lives only in this call), the WIF mode reads the
            // password-style field. Neither persists (D-1-6, D-2-9).
            let key = if derived_mode(doc) {
                let wif = anvil_wasm::sign::derived_key_wif_typed(
                    &text_of(doc, "sign-carry-xprv"),
                    profile,
                )?;
                sign::SignKeySpec {
                    wif,
                    compressed: true,
                }
            } else {
                sign::SignKeySpec {
                    wif: text_of(doc, "sign-wif"),
                    compressed: true,
                }
            };
            let Some(args) = args else {
                let (_, updated) =
                    sign::sign_psbt_input_typed(&artifact, index, &mode, &key, profile)?;
                let readiness = psbt::psbt_finalizability_typed(&updated)?;
                let mut report = psbt::psbt_finalizability_report(&readiness);
                report
                    .rows
                    .push(Row::text("PSBT with partial signature", &updated));
                save_result(doc, &updated, "psbt", "Open updated PSBT");
                return Ok(report);
            };
            if let Some(spec) = spec {
                let signature = sign::sign_input_script_path_typed(
                    &artifact,
                    index,
                    &mode,
                    &args.prevouts,
                    &spec,
                    &key,
                    profile,
                )?;
                next_state(doc, "sign", "standalone", "Review authorization");
                return Ok(sign::signature_report(
                    &signature.sighash_hex,
                    &signature.encoded.as_hex().to_string(),
                    "(script path: the leaf's key)",
                    index,
                ));
            }
            let signature = sign::sign_input_ecdsa_typed(
                &artifact,
                index,
                &mode,
                &args.prevouts,
                &key,
                profile,
            )?;
            verify_result(
                doc,
                sighash::SighashVerifyArgs {
                    tx_hex: artifact,
                    input_index: index,
                    sighash_type: args.sighash_type,
                    prevouts: args.prevouts,
                    signature_hex: signature.encoded.as_hex().to_string(),
                    pubkey_hex: signature.pubkey.as_hex().to_string(),
                },
                &signature.sighash_hex,
            )
        },
    );
}

/// Size slots from the parsed transaction, never from an untrusted index.
fn raw_args(
    doc: &Document,
    tx_hex: String,
    input_index: u64,
    mode: &sign::SighashModeName,
) -> Result<sighash::SighashExplainArgs, (&'static str, WasmError)> {
    let tx = support::parse_tx_hex(&tx_hex).map_err(|e| ("sign-artifact", e))?;
    let mut prevouts = vec![None; tx.input.len()];
    let index = support::narrow(input_index).map_err(|e| ("sign-input-index", e))?;
    let slot = prevouts.get_mut(index).ok_or_else(|| {
        (
            "sign-input-index",
            WasmError::msg("Input index out of range."),
        )
    })?;
    let sats = text_of(doc, "sign-prevout-sats");
    let script = text_of(doc, "sign-prevout-script");
    let value_sats = sats.parse().map_err(|_| {
        (
            "sign-prevout-sats",
            WasmError::msg("Enter the exact amount in whole sats."),
        )
    })?;
    if script.is_empty() {
        return Err((
            "sign-prevout-script",
            WasmError::msg("Enter the previous output locking script in hex."),
        ));
    }
    support::hex_bytes(&script).map_err(|e| ("sign-prevout-script", e))?;
    *slot = Some(tx::TxOutSpec {
        value_sats,
        script_pubkey_hex: script,
    });
    let sighash_type = sign::parse_mode(mode)
        .map_err(|e| ("sign-sighash", e))?
        .to_consensus_u32();
    Ok(sighash::SighashExplainArgs {
        tx_hex,
        input_index,
        sighash_type,
        prevouts,
    })
}

fn verify_result(
    doc: &Document,
    args: sighash::SighashVerifyArgs,
    digest: &str,
) -> Result<InspectionReport, WasmError> {
    let validity = sighash::sighash_verify_typed(&args)?;
    let mut report = sighash::sighash_verify_report(&validity, args.input_index);
    report.rows.extend(
        sign::signature_report(
            digest,
            &args.signature_hex,
            &args.pubkey_hex,
            args.input_index,
        )
        .rows,
    );
    next_state(doc, "sign", "standalone", "Review authorization");
    if report.badge.kind == BadgeKind::Verified {
        if let Some(tx) = sign::assemble_ecdsa(&args)? {
            report
                .rows
                .push(Row::hex("Transaction with signature", &tx));
            report.verdict.next_action = "Inspect the assembled transaction. Other inputs and spendability are not verified.".into();
            save_result(doc, &tx, "assembled", "Inspect transaction");
        } else {
            report.verdict.next_action = "Standalone signature only. Check key ownership and assemble unlocking data separately; no spend was verified.".into();
        }
    }
    Ok(report)
}

fn save_result(doc: &Document, value: &str, state: &str, label: &str) {
    element::<HtmlInputElement>(doc, "sign-result-artifact").set_value(value);
    next_state(doc, "sign", state, label);
}
