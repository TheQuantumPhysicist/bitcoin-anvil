//! The Derivation & Addresses tab: the derivation stage the workbench
//! grew (standard presets, the BIP 48 multisig preset, custom paths),
//! the derived keys' table with the purpose's default account
//! encoding, the paginated address list with each address's own WIF,
//! and the derived-key handoff to the Sign page.

use crate::dom::{el, el_text, element, listen};
use crate::pages::{ClassifiedRefusal, chain_profile_id, run_classified, text_of, u64_of};
use crate::report_view::render_error;
use anvil_chain::ChainProfile;
use anvil_wasm::error::WasmError;
use anvil_wasm::report::{Badge, BadgeKind, InspectionReport, Row, Verdict};
use anvil_wasm::seed::{DerivedAddress, PathDerivation, SeedView};
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlButtonElement, HtmlElement, HtmlInputElement};

/// The largest hardened / non-hardened index BIP 32 allows.
const INDEX_MAX: u64 = 2_147_483_647;

/// One "Show more addresses" click: the door's page cap.
const PAGE_COUNT: u32 = 20;

pub fn wire(doc: &Document) {
    // The path fields' edits invalidate the derived artifacts (the
    // stale keys and addresses die; the entered data stays, D-2-6).
    for id in ["seed-path-custom", "seed-account", "seed-start-index"] {
        let doc_handle = doc.clone();
        listen(
            &element::<HtmlInputElement>(doc, id),
            "input",
            move |_: web_sys::Event| clear_derive_artifacts(&doc_handle),
        );
    }
    for id in ["seed-path-preset", "seed-change", "seed-bip48-script"] {
        let doc_handle = doc.clone();
        listen(
            &element::<web_sys::HtmlSelectElement>(doc, id),
            "change",
            move |_: web_sys::Event| clear_derive_artifacts(&doc_handle),
        );
    }
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-more"),
        "click",
        move |_: web_sys::Event| paginate(&doc_handle),
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-derive-action"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            match element::<HtmlButtonElement>(&doc, "seed-derive-action")
                .get_attribute("data-state")
                .unwrap_or_else(|| "derive".into())
                .as_str()
            {
                "derive" => derive_keys(&doc),
                "derived" => {
                    // The derived state's consequence: the first
                    // address travels to the Verify page (the
                    // open-wallet progression).
                    let address = text_of(&doc, "seed-gen-first-address");
                    if !address.is_empty() {
                        crate::pages::carry_typed(
                            &doc,
                            "verify",
                            "verify-data",
                            &address,
                            Some("Address"),
                        );
                    }
                }
                // The blocked state's gate holds the button disabled.
                _ => {}
            }
        },
    );
    wire_reveal_xprv(doc);
    wire_reveal_encoding(doc);
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-send-to-sign"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            send_key_to_sign(&doc);
        },
    );
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-to-multisig"),
        "click",
        move |_: web_sys::Event| {
            crate::nav::show_page(&doc_handle, "multisig");
        },
    );
}

/// The tab's sync pass: the path fields' swap, the resolved path
/// line, and the derive button's gate and label, from the DOM facts.
pub fn sync(doc: &Document) {
    let custom = text_of(doc, "seed-path-preset") == "custom";
    let bip48 = text_of(doc, "seed-path-preset") == "48";
    element::<HtmlElement>(doc, "seed-path-custom-field").set_hidden(!custom);
    element::<HtmlElement>(doc, "seed-bip48-script-field").set_hidden(!bip48);
    element::<HtmlElement>(doc, "seed-account-field").set_hidden(custom);
    element::<HtmlElement>(doc, "seed-change-field").set_hidden(custom || bip48);
    sync_resolved_path(doc);
    let live = super::session_live(doc);
    let button = element::<HtmlButtonElement>(doc, "seed-derive-action");
    let derived = live && !element::<HtmlElement>(doc, "seed-keys").hidden();
    button.set_disabled(!live);
    button
        .set_attribute("data-state", if derived { "derived" } else { "derive" })
        .ok();
    button.set_text_content(Some(if derived {
        "Verify first address"
    } else {
        "Derive"
    }));
}

/// The resolved path line: the exact path the next derive runs,
/// rebuilt from the DOM facts on every edit. The engine's BIP 48 door
/// annotates a custom path that parses as the multisig shape.
fn sync_resolved_path(doc: &Document) {
    let line = element::<HtmlElement>(doc, "seed-resolved-path");
    let profile_id = chain_profile_id(doc);
    let Ok(profile) = anvil_wasm::profile::parse_profile(&profile_id) else {
        line.set_text_content(None);
        return;
    };
    let mut path = current_path(doc, profile);
    if text_of(doc, "seed-path-preset") == "custom"
        && let Ok(view) = anvil_wasm::seed::bip48_path_parse_typed(&path)
    {
        path.push_str(&format!(" (BIP 48 multisig, {})", view.script));
    }
    line.set_text_content(Some(&path));
}

/// The derive action: the engine doors run at the session's words and
/// APPLIED passphrase (the draft pair gates only the apply, mod.rs).
fn derive_keys(doc: &Document) {
    run_classified(doc, "seed-gen", derive_view);
}

/// The derive button's own view: the fields' start index, one address.
pub fn derive_view(doc: &Document) -> Result<InspectionReport, ClassifiedRefusal> {
    let start = u64_of(
        doc,
        "seed-start-index",
        "First address index",
        0..=INDEX_MAX,
    )
    .map_err(|error| ClassifiedRefusal {
        error,
        field: "seed-start-index",
        corrective: "Enter the first address index as a whole number, then derive again.",
    })?;
    let start = u32::try_from(start).expect("the bounds hold the index below 2^31");
    derive_and_render(doc, start)
}

/// The all-kinds preset's derive: the four standard purpose chains
/// side by side, the page of addresses as a table (the iancoleman
/// spread, extended with taproot). The account's xpub cards do not
/// apply (no single chain key exists to name), so the keys block
/// stays hidden and the table IS the derive's output.
const KIND_LABELS: [&str; 4] = [
    "Legacy (BIP 44)",
    "Nested segwit (BIP 49)",
    "Native segwit (BIP 84)",
    "Taproot (BIP 86)",
];

fn derive_all_kinds(
    doc: &Document,
    start: u32,
    profile: ChainProfile,
) -> Result<InspectionReport, ClassifiedRefusal> {
    let account = u64_of(doc, "seed-account", "Account", 0..=INDEX_MAX).map_err(|error| {
        ClassifiedRefusal {
            error,
            field: "seed-account",
            corrective: "Enter the account as a whole number, then derive again.",
        }
    })?;
    let account = u32::try_from(account).expect("the bounds hold the account below 2^31");
    let change = text_of(doc, "seed-change")
        .parse::<u32>()
        .expect("the change select ships the branches 0 and 1");
    let words = super::current_words(doc).ok_or_else(|| ClassifiedRefusal {
        error: WasmError::msg("No mnemonic words are present."),
        field: "seed-import-words",
        corrective: "Generate or enter the mnemonic words first.",
    })?;
    let passphrase = super::passphrase_of(doc);
    let table = anvil_wasm::seed::derive_address_kinds_typed(
        words, passphrase, account, change, start, 1, profile,
    )
    .map_err(super::seed_refusal)?;
    let list = element::<HtmlElement>(doc, "seed-addresses");
    super::clear_secret_rows(&list);
    append_kind_rows(doc, &list, &table);
    element::<HtmlElement>(doc, "seed-keys").set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-more").set_hidden(false);
    element::<HtmlElement>(doc, "seed-addresses-honesty").set_hidden(false);
    if let Some(carry) = doc
        .get_element_by_id("seed-gen-first-address")
        .and_then(|node| node.dyn_into::<HtmlInputElement>().ok())
    {
        carry.set_value(&table[0].addresses[2]);
    }
    let button = element::<HtmlButtonElement>(doc, "seed-derive-action");
    button.set_attribute("data-state", "derived").ok();
    button.set_text_content(Some("Verify first address"));
    let row = &table[0];
    Ok(InspectionReport {
        heading: "Address table derived".into(),
        badge: Badge::new(BadgeKind::Decoded, "Derived"),
        rows: vec![
            Row::text("Kinds", KIND_LABELS.join(", ")),
            Row::text("Native segwit address (first)", row.addresses[2].clone()),
            Row::text("Taproot address (first)", row.addresses[3].clone()),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: format!(
                "The four standard chains derived at account {account}, change {change}; the table lists them per index."
            ),
            reason: "Each kind follows its own BIP: 44 to P2PKH, 49 to P2SH-P2WPKH, 84 to P2WPKH, 86 to P2TR. The seed was folded once; every leaf derives from the same master.".into(),
            evidence: vec![],
            next_action: "Pick the address kind your spending tool expects; each row's keys sit behind its evidence.".into(),
        },
    })
}

/// The table's rows: the index stamp, the four addresses side by
/// side, and the per-kind keys (the WIFs) masked behind the row's
/// evidence details.
fn append_kind_rows(
    doc: &Document,
    list: &HtmlElement,
    table: &[anvil_wasm::seed::DerivedAddressKinds],
) {
    for row in table {
        let row_el = el(doc, "div", "seed-address-row kind-row");
        row_el
            .set_attribute("data-index", &row.index.to_string())
            .ok();
        row_el
            .append_child(&el_text(
                doc,
                "span",
                "seed-address-label",
                &format!("Index {}", row.index),
            ))
            .ok();
        for (slot, address) in row.addresses.iter().enumerate() {
            let cell = el(doc, "div", "kind-cell");
            cell.append_child(&el_text(doc, "span", "kind-label", KIND_LABELS[slot]))
                .ok();
            cell.append_child(&el_text(doc, "code", "mono kind-address", address))
                .ok();
            row_el.append_child(&cell).ok();
        }
        let details = el(doc, "details", "seed-address-evidence kind-keys");
        details
            .append_child(&el_text(doc, "summary", "", "Keys"))
            .ok();
        for (slot, wif) in row.wifs.iter().enumerate() {
            let field_label = el(doc, "label", "field seed-row-wif-field");
            field_label
                .append_child(&el_text(
                    doc,
                    "span",
                    "field-name",
                    &format!("{} private key (WIF)", KIND_LABELS[slot]),
                ))
                .ok();
            let input = doc
                .create_element("input")
                .expect("an input creates")
                .dyn_into::<HtmlInputElement>()
                .expect("an input is an input");
            input.set_type("password");
            input.set_class_name("seed-row-wif");
            input.set_read_only(true);
            input.set_autocomplete("off");
            input.set_attribute("spellcheck", "false").ok();
            input.set_value(wif);
            field_label.append_child(&input).ok();
            let reveal = doc
                .create_element("button")
                .expect("a button creates")
                .dyn_into::<HtmlButtonElement>()
                .expect("a button is a button");
            reveal.set_class_name("secondary");
            reveal.set_text_content(Some("Reveal"));
            let input_handle = input.clone();
            let reveal_handle = reveal.clone();
            listen(
                reveal
                    .dyn_ref::<web_sys::EventTarget>()
                    .expect("a button is an event target"),
                "click",
                move |_: web_sys::Event| {
                    let masked = input_handle.get_attribute("data-masked").is_none();
                    input_handle.set_type(if masked { "text" } else { "password" });
                    reveal_handle.set_text_content(Some(if masked { "Mask" } else { "Reveal" }));
                    if masked {
                        input_handle.set_attribute("data-masked", "").ok();
                    } else {
                        input_handle.remove_attribute("data-masked").ok();
                    }
                },
            );
            field_label.append_child(&reveal).ok();
            details.append_child(&field_label).ok();
        }
        for (slot, pubkey) in row.pubkeys.iter().enumerate() {
            details
                .append_child(&el_text(
                    doc,
                    "p",
                    "",
                    &format!("{} public key: {}", KIND_LABELS[slot], pubkey),
                ))
                .ok();
        }
        row_el.append_child(&details).ok();
        list.append_child(&row_el).ok();
    }
}

/// One preset's resolved pieces: the path the derive runs, the account
/// node above it (the default encoding's subject), the BIP 48
/// door's view when the preset is the multisig one, and the purpose
/// component (the encoding's key; custom paths carry none).
struct Preset {
    path: String,
    account_path: Option<String>,
    bip48: Option<anvil_wasm::seed::Bip48PathView>,
    purpose: Option<u32>,
}

/// Resolves the selected preset from the DOM facts. The paths and
/// version names come from the engine's preset home; this reads the
/// fields and carries the refusals.
fn resolve_preset(doc: &Document, profile: ChainProfile) -> Result<Preset, ClassifiedRefusal> {
    let preset = text_of(doc, "seed-path-preset");
    if preset == "custom" {
        let custom = text_of(doc, "seed-path-custom");
        if custom.is_empty() {
            return Err(ClassifiedRefusal {
                error: WasmError::msg("No custom derivation path was entered."),
                field: "seed-path-custom",
                corrective: "Enter the full path, for example m/84'/0'/0'/0, then derive again.",
            });
        }
        return Ok(Preset {
            path: custom,
            account_path: None,
            bip48: None,
            purpose: None,
        });
    }
    let account = u64_of(doc, "seed-account", "Account", 0..=INDEX_MAX).map_err(|error| {
        ClassifiedRefusal {
            error,
            field: "seed-account",
            corrective: "Enter the account as a whole number, then derive again.",
        }
    })?;
    let account = u32::try_from(account).expect("the bounds hold the account below 2^31");
    if preset == "48" {
        // The BIP 48 preset resolves through the engine's own door:
        // the exact path spelling, the script kind, the level's
        // registered account versions.
        let script =
            u64_of(doc, "seed-bip48-script", "Script version", 0..=2).map_err(|error| {
                ClassifiedRefusal {
                    error,
                    field: "seed-bip48-script",
                    corrective: "Choose the script version 0', 1' or 2', then derive again.",
                }
            })?;
        let script = u32::try_from(script).expect("the bounds hold the script version");
        let coin = anvil_wasm::seed::preset::coin_type_component(profile);
        let view = anvil_wasm::seed::bip48_path_typed(coin, account, script)
            .map_err(super::seed_refusal)?;
        Ok(Preset {
            path: view.path.clone(),
            account_path: None,
            bip48: Some(view),
            purpose: Some(48),
        })
    } else {
        // The single-sig presets: the paths compose in the engine's
        // preset home; the account node one level up carries the
        // default account encoding.
        let purpose = preset
            .parse::<u32>()
            .expect("the preset select ships the numeric purposes 44, 49, 84 and 86; custom and 48 are handled above");
        let change = text_of(doc, "seed-change")
            .parse::<u32>()
            .expect("the change select ships the branches 0 and 1");
        let paths =
            anvil_wasm::seed::preset::standard_preset_paths(purpose, profile, account, change);
        Ok(Preset {
            path: paths.chain,
            account_path: Some(paths.account_node),
            bip48: None,
            purpose: Some(purpose),
        })
    }
}

/// One rendered account encoding: the versions, the account path, and
/// the re-serialized pair (the xprv is SECRET).
struct AccountEncoding {
    path: String,
    priv_version: String,
    pub_version: String,
    xprv: String,
    xpub: String,
}

/// Re-serializes the account node's keys under the purpose's default
/// encoding (y for 49, z for 84; the testnet cousins u/v) through the
/// engine's account-versions door. The version names come from the
/// engine's preset home (the registered set). The private half stays
/// SECRET.
fn encode_account(
    derivation: &PathDerivation,
    account_path: &str,
    priv_version: &'static str,
    pub_version: &'static str,
) -> Result<AccountEncoding, ClassifiedRefusal> {
    let private =
        anvil_wasm::key::account_key_serialize_typed(&derivation.xprv, priv_version, account_path)
            .map_err(|error| ClassifiedRefusal {
                error: WasmError::from(error),
                field: "seed-account",
                corrective: "The account encoding refused; derive again.",
            })?;
    let public =
        anvil_wasm::key::account_key_serialize_typed(&derivation.xpub, pub_version, account_path)
            .map_err(|error| ClassifiedRefusal {
            error: WasmError::from(error),
            field: "seed-account",
            corrective: "The account encoding refused; derive again.",
        })?;
    Ok(AccountEncoding {
        path: account_path.to_owned(),
        priv_version: priv_version.to_owned(),
        pub_version: pub_version.to_owned(),
        xprv: private.key,
        xpub: public.key,
    })
}

fn derive_and_render(doc: &Document, start: u32) -> Result<InspectionReport, ClassifiedRefusal> {
    let profile_id = chain_profile_id(doc);
    let profile =
        anvil_wasm::profile::parse_profile(&profile_id).map_err(|error| ClassifiedRefusal {
            error,
            field: "chain-profile",
            corrective: "Check the chain profile, then derive again.",
        })?;
    if text_of(doc, "seed-path-preset") == "all" {
        return derive_all_kinds(doc, start, profile);
    }
    let preset = resolve_preset(doc, profile)?;
    let words = super::current_words(doc).ok_or_else(|| ClassifiedRefusal {
        error: WasmError::msg("No mnemonic words are present."),
        field: "seed-import-words",
        corrective: "Generate or enter the mnemonic words first.",
    })?;
    let passphrase = super::passphrase_of(doc);
    let mut paths = vec![preset.path.clone()];
    paths.extend(preset.account_path.clone());
    let view = anvil_wasm::seed::derive_from_mnemonic_typed(
        words.clone(),
        passphrase.clone(),
        paths,
        profile,
    )
    .map_err(super::seed_refusal)?;
    // What the path ENDS AT decides the render (the round-17 finding:
    // the custom door accepts any valid BIP 32 path, so the page must
    // distinguish): an address chain lists its addresses; an account
    // node renders its keys only, with the note.
    let first = match anvil_wasm::seed::path_class_typed(&preset.path)
        .expect("the keys door accepted the same path")
    {
        anvil_wasm::seed::PathClass::AccountLevel => None,
        anvil_wasm::seed::PathClass::AddressChain => {
            let mut listed = anvil_wasm::seed::derive_addresses_typed(
                words,
                passphrase,
                &preset.path,
                profile,
                start,
                1,
            )
            .map_err(super::seed_refusal)?;
            Some((
                listed
                    .pop()
                    .expect("an address page holds at least one address"),
                start,
            ))
        }
    };
    // The account node's derivation sits behind the chain path in
    // request order (when the preset carries one); only the presets
    // with a registered account encoding (49/84) render the rows.
    let encoding = match (preset.account_path.as_deref(), preset.purpose) {
        (Some(account_path), Some(purpose)) => {
            anvil_wasm::seed::preset::standard_account_versions(purpose, profile)
                .map(|(priv_version, pub_version)| {
                    let derivation = view
                        .chain_paths
                        .get(1)
                        .expect("the account path derives in request order");
                    encode_account(derivation, account_path, priv_version, pub_version)
                })
                .transpose()?
        }
        _ => None,
    };
    render_keys(
        doc,
        &view,
        &preset.path,
        preset.bip48.is_some(),
        first.as_ref().map(|(first, _)| first),
        encoding.as_ref(),
    );
    let button = element::<HtmlButtonElement>(doc, "seed-derive-action");
    button.set_attribute("data-state", "derived").ok();
    button.set_text_content(Some("Verify first address"));
    Ok(derive_report(
        &view,
        &preset,
        first.as_ref(),
        encoding.as_ref(),
    ))
}

/// Fills the derived key material: the xprv masked (fresh results
/// render masked), the xpub visible, each labeled with its exact path
/// scope (the round-17 finding), the default account encoding's rows
/// when the preset carries one, the first address when the path is an
/// address chain, and the account note (the BIP 48 quorum's sentence
/// plus its MultiSig handoff on the multisig preset).
fn render_keys(
    doc: &Document,
    view: &SeedView,
    path: &str,
    bip48: bool,
    first: Option<&DerivedAddress>,
    encoding: Option<&AccountEncoding>,
) {
    let derivation = view.chain_paths.first().expect("one path was requested");
    let xprv = element::<HtmlInputElement>(doc, "seed-xprv");
    xprv.set_type("password");
    xprv.set_value(&derivation.xprv);
    element::<HtmlButtonElement>(doc, "seed-xprv-reveal").set_text_content(Some("Reveal xprv"));
    element::<HtmlInputElement>(doc, "seed-xpub").set_value(&derivation.xpub);
    element::<HtmlElement>(doc, "seed-xprv-name")
        .set_text_content(Some(&format!("Extended private key (xprv) at {path}")));
    element::<HtmlElement>(doc, "seed-xpub-name")
        .set_text_content(Some(&format!("Extended public key (xpub) at {path}")));
    element::<HtmlElement>(doc, "seed-xpub-hint").set_text_content(Some(&xpub_scope(path)));
    element::<HtmlElement>(doc, "seed-keys").set_hidden(false);
    element::<HtmlButtonElement>(doc, "seed-send-to-sign").set_hidden(false);
    render_encoding_rows(doc, encoding);
    let note = element::<HtmlElement>(doc, "seed-account-note");
    let to_multisig = element::<HtmlButtonElement>(doc, "seed-to-multisig");
    let list = element::<HtmlElement>(doc, "seed-addresses");
    super::clear_secret_rows(&list);
    match first {
        Some(first) => {
            // The addresses render; the account note would lie here.
            note.set_hidden(true);
            to_multisig.set_hidden(true);
            append_address(doc, &list, first, 1, &derivation.xprv, view_profile(doc));
            element::<HtmlButtonElement>(doc, "seed-more").set_hidden(false);
            element::<HtmlElement>(doc, "seed-addresses-honesty").set_hidden(false);
            if let Some(carry) = doc
                .get_element_by_id("seed-gen-first-address")
                .and_then(|node| node.dyn_into::<HtmlInputElement>().ok())
            {
                carry.set_value(&first.address);
            }
        }
        None => {
            // The account level: the note names the absence of
            // addresses. The BIP 48 preset's note is the honest
            // quorum sentence, and its action hands the account key
            // to the MultiSig page.
            note.set_text_content(Some(if bip48 {
                "Addresses for 48' need the full quorum: take the account key to the MultiSig page."
            } else {
                "Account level: this path ends at an account node, so it names no addresses. Pick a leaf chain (a path whose last component is not hardened) to list addresses."
            }));
            note.set_hidden(false);
            to_multisig.set_hidden(!bip48);
            element::<HtmlButtonElement>(doc, "seed-more").set_hidden(true);
            element::<HtmlElement>(doc, "seed-addresses-honesty").set_hidden(true);
            if let Some(carry) = doc
                .get_element_by_id("seed-gen-first-address")
                .and_then(|node| node.dyn_into::<HtmlInputElement>().ok())
            {
                carry.set_value("");
            }
        }
    }
}

/// The profile the derive ran under (the header select's current
/// value; the row keys encode for it).
fn view_profile(doc: &Document) -> ChainProfile {
    anvil_wasm::profile::parse_profile(&chain_profile_id(doc))
        .expect("the derive validated the same profile")
}

/// The default account encoding's rows: the re-serialized private
/// half masked with its own reveal, the public half visible. Hidden
/// entirely when the preset names no account encoding.
fn render_encoding_rows(doc: &Document, encoding: Option<&AccountEncoding>) {
    let block = element::<HtmlElement>(doc, "seed-encoding-rows");
    let Some(encoding) = encoding else {
        block.set_hidden(true);
        element::<HtmlInputElement>(doc, "seed-account-enc-priv").set_value("");
        element::<HtmlInputElement>(doc, "seed-account-enc-pub").set_value("");
        return;
    };
    block.set_hidden(false);
    let field = element::<HtmlInputElement>(doc, "seed-account-enc-priv");
    field.set_type("password");
    field.set_value(&encoding.xprv);
    element::<HtmlButtonElement>(doc, "seed-account-enc-priv-reveal")
        .set_text_content(Some("Reveal key"));
    element::<HtmlInputElement>(doc, "seed-account-enc-pub").set_value(&encoding.xpub);
    element::<HtmlElement>(doc, "seed-account-enc-priv-name").set_text_content(Some(&format!(
        "Account key serialization ({}) at {}",
        encoding.priv_version, encoding.path
    )));
    element::<HtmlElement>(doc, "seed-account-enc-pub-name").set_text_content(Some(&format!(
        "Account key serialization ({}) at {}",
        encoding.pub_version, encoding.path
    )));
}

/// The xpub warning with the xpub's exact scope (the round-17
/// finding): the generic "entire history" claim becomes the concrete
/// branch the derivation produced.
fn xpub_scope(path: &str) -> String {
    match anvil_wasm::seed::path_class_typed(path) {
        Ok(anvil_wasm::seed::PathClass::AccountLevel) => {
            format!("This xpub exposes every address in every chain under {path} (and only those).")
        }
        Ok(anvil_wasm::seed::PathClass::AddressChain) | Err(_) => {
            format!("This xpub exposes every address in {path} (and only those).")
        }
    }
}

fn wire_reveal_xprv(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-xprv-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let field = element::<HtmlInputElement>(&doc, "seed-xprv");
            let reveal = field.type_() == "password";
            field.set_type(if reveal { "text" } else { "password" });
            element::<HtmlButtonElement>(&doc, "seed-xprv-reveal")
                .set_text_content(Some(if reveal { "Hide xprv" } else { "Reveal xprv" }));
        },
    );
}

fn wire_reveal_encoding(doc: &Document) {
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlButtonElement>(doc, "seed-account-enc-priv-reveal"),
        "click",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            let field = element::<HtmlInputElement>(&doc, "seed-account-enc-priv");
            let reveal = field.type_() == "password";
            field.set_type(if reveal { "text" } else { "password" });
            element::<HtmlButtonElement>(&doc, "seed-account-enc-priv-reveal")
                .set_text_content(Some(if reveal { "Hide key" } else { "Reveal key" }));
        },
    );
}

/// One address row: the visible 1-based label, the address, the
/// protocol index and public key in collapsed evidence, and the
/// address's own private key (WIF) masked with its reveal -- the leaf
/// one step below the chain key at the row's protocol index.
fn append_address(
    doc: &Document,
    list: &HtmlElement,
    address: &DerivedAddress,
    position: usize,
    chain_xprv: &str,
    profile: ChainProfile,
) {
    let row = el(doc, "div", "seed-address-row");
    row.set_attribute("data-index", &address.index.to_string())
        .ok();
    row.append_child(&el_text(
        doc,
        "span",
        "seed-address-label",
        &format!("Address {position}"),
    ))
    .ok();
    row.append_child(&el_text(doc, "code", "mono", &address.address))
        .ok();
    let details = el(doc, "details", "seed-address-evidence");
    details
        .append_child(&el_text(doc, "summary", "", "Evidence"))
        .ok();
    details
        .append_child(&el_text(
            doc,
            "p",
            "",
            &format!(
                "Protocol index {} along the change level (protocol indexes count from zero).",
                address.index
            ),
        ))
        .ok();
    details
        .append_child(&el_text(
            doc,
            "p",
            "",
            &format!("Public key: {}", address.pubkey_hex),
        ))
        .ok();
    row.append_child(&details).ok();
    // The leaf key's WIF: derived through the same seams the Sign
    // handoff uses. Both doors hold for any protocol index below 2^31
    // from a parsed chain key; a failure renders the row without the
    // key field rather than an empty field.
    if let Ok(leaf) =
        anvil_wasm::sign::key_derive_xprv_typed(chain_xprv, &address.index.to_string())
        && let Ok(wif) = anvil_wasm::sign::derived_key_wif_typed(&leaf.xprv, profile)
    {
        let field_label = el(doc, "label", "field seed-row-wif-field");
        field_label
            .append_child(&el_text(doc, "span", "field-name", "Private key (WIF)"))
            .ok();
        let input = doc
            .create_element("input")
            .expect("an input creates")
            .dyn_into::<HtmlInputElement>()
            .expect("an input is an input");
        input.set_type("password");
        input.set_class_name("seed-row-wif");
        input.set_read_only(true);
        input.set_autocomplete("off");
        input.set_attribute("spellcheck", "false").ok();
        input.set_value(&wif);
        field_label.append_child(&input).ok();
        row.append_child(&field_label).ok();
        let reveal = doc
            .create_element("button")
            .expect("a button creates")
            .dyn_into::<HtmlButtonElement>()
            .expect("a button is a button");
        reveal.set_type("button");
        reveal.set_class_name("secondary seed-row-wif-reveal");
        reveal.set_text_content(Some("Reveal WIF"));
        let input_handle = input.clone();
        let button_handle = reveal.clone();
        listen(&reveal, "click", move |_: web_sys::Event| {
            let reveal_now = input_handle.type_() == "password";
            input_handle.set_type(if reveal_now { "text" } else { "password" });
            button_handle.set_text_content(Some(if reveal_now {
                "Hide WIF"
            } else {
                "Reveal WIF"
            }));
        });
        row.append_child(&reveal).ok();
    }
    list.append_child(&row).ok();
}

fn derive_report(
    view: &SeedView,
    preset: &Preset,
    first: Option<&(DerivedAddress, u32)>,
    encoding: Option<&AccountEncoding>,
) -> InspectionReport {
    let derivation = view.chain_paths.first().expect("one path was requested");
    let path = &preset.path;
    let mut rows = vec![
        Row::text("Derivation path", path.clone()),
        Row::hex("Master key fingerprint", &view.master_fingerprint_hex),
        Row::hex(
            format!("Key fingerprint at {path}"),
            &derivation.fingerprint_hex,
        ),
    ];
    if let Some(bip48) = &preset.bip48 {
        rows.push(Row::text("Script kind", bip48.script.clone()));
        rows.push(Row::text(
            "Registered account versions",
            bip48.account_versions.join(", "),
        ));
    }
    if let Some(encoding) = encoding {
        rows.push(Row::text(
            "Account key encoding",
            format!(
                "{} / {} at {}",
                encoding.priv_version, encoding.pub_version, encoding.path
            ),
        ));
    }
    // The exact scope of each value (the round-17 finding): the
    // master's fingerprint is the wallet's root id; the node's is its
    // own; the xpub's exposure is the concrete branch, not a generic
    // "entire history" claim.
    let mut verdict_evidence = vec![
        format!(
            "The master key fingerprint identifies the wallet's root key; it is stable across every derivation. The key fingerprint at {path} identifies the derived node."
        ),
        format!(
            "The extended private key renders masked above. The extended public key is not secret; {}",
            xpub_scope(path)
        ),
    ];
    let (heading, conclusion, reason, next_action) = match first {
        Some((first, start)) => {
            rows.push(Row::address("First address", &first.address));
            verdict_evidence.push(format!(
                "Address 1 is protocol index {start} along the change level (protocol indexes count from zero)."
            ));
            (
                format!("Derived keys and addresses ({path})"),
                format!(
                    "Derived the keys and the address chain at {path} under {}.",
                    view.profile
                ),
                "BIP 32 derivation over the BIP 39 seed (PBKDF2-HMAC-SHA512, 2048 rounds); the path's purpose decides the address kind.".to_string(),
                "Show more addresses to list more, or verify the first address.".to_string(),
            )
        }
        None => (
            format!("Derived account keys ({path})"),
            format!(
                "Derived the account keys at {path} under {}; the path ends at an account node, so it names no addresses.",
                view.profile
            ),
            "BIP 32 derivation over the BIP 39 seed (PBKDF2-HMAC-SHA512, 2048 rounds); the keys sit at the exact node asked.".to_string(),
            "Pick a leaf chain (a path whose last component is not hardened) to list addresses.".to_string(),
        ),
    };
    InspectionReport {
        heading,
        badge: Badge::new(BadgeKind::Decoded, "Derived"),
        rows,
        evidence: vec![],
        verdict: Verdict {
            conclusion,
            reason,
            evidence: verdict_evidence,
            next_action,
        },
    }
}

// --- pagination ---------------------------------------------------------------

/// "Show more addresses": the next page of public addresses along the
/// same path, read from the same DOM state the derive used (any edit
/// that could stale it already cleared the list and hid this button).
fn paginate(doc: &Document) {
    let panel = crate::dom::result_panel(doc, "seed-gen");
    let list = element::<HtmlElement>(doc, "seed-addresses");
    let rows = list
        .query_selector_all(".seed-address-row")
        .expect("the address rows query");
    let row_count = rows.length();
    if row_count == 0 {
        return;
    }
    let Some(last_index) = rows
        .get(row_count - 1)
        .and_then(|node| node.dyn_into::<HtmlElement>().ok())
        .and_then(|row| row.get_attribute("data-index"))
        .and_then(|index| index.parse::<u64>().ok())
    else {
        return;
    };
    let Some(words) = super::current_words(doc) else {
        return;
    };
    let profile_id = chain_profile_id(doc);
    let Ok(profile) = anvil_wasm::profile::parse_profile(&profile_id) else {
        return;
    };
    let start = last_index + 1;
    if text_of(doc, "seed-path-preset") == "all" {
        let account = u64_of(doc, "seed-account", "Account", 0..=INDEX_MAX)
            .map(|account| u32::try_from(account).expect("the bounds hold the account below 2^31"))
            .expect("the listed rows proved the account valid");
        let change = text_of(doc, "seed-change")
            .parse::<u32>()
            .expect("the change select ships the branches 0 and 1");
        let page = anvil_wasm::seed::derive_address_kinds_typed(
            words,
            super::passphrase_of(doc),
            account,
            change,
            u32::try_from(start).expect("the last index came from the door's own range"),
            PAGE_COUNT,
            profile,
        )
        .map_err(|error| {
            render_error(
                &panel,
                &WasmError::from(error).detail,
                "Show fewer addresses, or choose a lower first address index.",
                None,
            )
        });
        if let Ok(page) = page {
            append_kind_rows(doc, &list, &page);
        }
        return;
    }
    let path = current_path(doc, profile);
    match anvil_wasm::seed::derive_addresses_typed(
        words,
        super::passphrase_of(doc),
        &path,
        profile,
        u32::try_from(start).expect("the last index came from the door's own range"),
        PAGE_COUNT,
    ) {
        Ok(page) => {
            let base = usize::try_from(row_count).expect("a NodeList length fits usize");
            let chain_xprv = text_of(doc, "seed-xprv");
            for (offset, address) in page.iter().enumerate() {
                append_address(doc, &list, address, base + offset + 1, &chain_xprv, profile);
            }
        }
        Err(error) => render_error(
            &panel,
            &WasmError::from(error).detail,
            "Show fewer addresses, or choose a lower first address index.",
            None,
        ),
    }
}

/// The path the derive built, rebuilt from the DOM facts: the same
/// engine composers the derive itself runs, so the live line cannot
/// drift from the derive.
fn current_path(doc: &Document, profile: ChainProfile) -> String {
    let preset = text_of(doc, "seed-path-preset");
    if preset == "custom" {
        return text_of(doc, "seed-path-custom");
    }
    if preset == "all" {
        let coin = anvil_wasm::seed::preset::coin_type_component(profile);
        let account = u64_of(doc, "seed-account", "Account", 0..=INDEX_MAX)
            .map(|account| u32::try_from(account).expect("the bounds hold the account below 2^31"))
            .unwrap_or(0);
        let change: u32 = text_of(doc, "seed-change").parse().unwrap_or(0);
        return format!(
            "the four standard chains: m/44'/{coin}'/{account}'/{change}/i, m/49'/{coin}'/{account}'/{change}/i, m/84'/{coin}'/{account}'/{change}/i and m/86'/{coin}'/{account}'/{change}/i (i = the address index)"
        );
    }
    let coin = anvil_wasm::seed::preset::coin_type_component(profile);
    if preset == "48" {
        let script: u32 = text_of(doc, "seed-bip48-script").parse().unwrap_or(0);
        match u64_of(doc, "seed-account", "Account", 0..=INDEX_MAX) {
            Ok(account) => {
                let account =
                    u32::try_from(account).expect("the bounds hold the account below 2^31");
                resolve_bip48_line(coin, account, script)
            }
            // The account's edit listener already cleared the list and
            // hid the pagination, so this arm is unreachable on the
            // live page; the door's account-0 resolution is the
            // honest fallback.
            Err(_) => resolve_bip48_line(coin, 0, script),
        }
    } else {
        let purpose = preset
            .parse::<u32>()
            .expect("the preset select ships the numeric purposes 44, 49, 84 and 86; custom and 48 are handled above");
        let change: u32 = text_of(doc, "seed-change")
            .parse()
            .expect("the change select ships the branches 0 and 1");
        let account = match u64_of(doc, "seed-account", "Account", 0..=INDEX_MAX) {
            Ok(account) => u32::try_from(account).expect("the bounds hold the account below 2^31"),
            // The account's edit listener already cleared the list and
            // hid the pagination, so this arm is unreachable on the
            // live page; the account-0 path is the honest fallback.
            Err(_) => 0,
        };
        anvil_wasm::seed::preset::standard_preset_paths(purpose, profile, account, change).chain
    }
}

/// The BIP 48 line through the engine's own door; a refused script
/// level (the select cannot ship one) renders the level-0 spelling.
fn resolve_bip48_line(coin: u32, account: u32, script: u32) -> String {
    anvil_wasm::seed::bip48_path_typed(coin, account, script)
        .map(|view| view.path)
        .unwrap_or_else(|_| {
            anvil_wasm::seed::bip48_path_typed(coin, account, 0)
                .expect("script 0 resolves for any coin and account")
                .path
        })
}

// --- the derived-key handoff (the round-21 finding) ---------------------------

/// "Send this key to Sign": the derivation's leaf key, its full path,
/// the address, and the profile id travel to the Sign page's
/// session-only carry (sign::carry_derived_key). The derivation's own
/// xprv sits at the chain path; the first address's key is ONE STEP
/// below it (the address row's protocol index), so the address-chain
/// case derives the leaf through the engine's key-derivation seam and
/// carries THAT key -- the key whose public half owns the address
/// shown. An account node's path ends hardened: the key at the path
/// is the handoff's key, and the address travels empty (the Sign
/// page's panel names the absence).
fn send_key_to_sign(doc: &Document) {
    // The control only shows with the derived keys block; an empty
    // xprv there is a broken stage, not a state to act on.
    let chain_xprv = text_of(doc, "seed-xprv");
    if chain_xprv.is_empty() {
        return;
    }
    let profile_id = chain_profile_id(doc);
    let Ok(profile) = anvil_wasm::profile::parse_profile(&profile_id) else {
        return;
    };
    let path = current_path(doc, profile);
    let address = text_of(doc, "seed-gen-first-address");
    if address.is_empty() {
        crate::pages::carry_derived_key(doc, &chain_xprv, &path, "", &profile_id);
        return;
    }
    // The first address row's protocol index (the address's own step
    // below the chain key; the same number the evidence names).
    let Some(index) = element::<HtmlElement>(doc, "seed-addresses")
        .query_selector(".seed-address-row")
        .ok()
        .flatten()
        .and_then(|row| row.get_attribute("data-index"))
    else {
        return;
    };
    let Ok(leaf) = anvil_wasm::sign::key_derive_xprv_typed(&chain_xprv, &index) else {
        return;
    };
    // The row's protocol index is the door's own render (always
    // numeric); the leaf's full path is the engine's composition.
    let Ok(index_number) = index.parse::<u32>() else {
        return;
    };
    crate::pages::carry_derived_key(
        doc,
        &leaf.xprv,
        &anvil_wasm::seed::preset::leaf_handoff_path(&path, index_number),
        &address,
        &profile_id,
    );
}

/// The derive artifacts' clear: the keys block, the encoding rows, the
/// addresses, the pagination, the multisig handoff, and the first
/// address's carry all die together (the stale-key rule).
pub fn clear_derive_artifacts(doc: &Document) {
    element::<HtmlElement>(doc, "seed-keys").set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-send-to-sign").set_hidden(true);
    let xprv = element::<HtmlInputElement>(doc, "seed-xprv");
    xprv.set_type("password");
    xprv.set_value("");
    element::<HtmlButtonElement>(doc, "seed-xprv-reveal").set_text_content(Some("Reveal xprv"));
    element::<HtmlInputElement>(doc, "seed-xpub").set_value("");
    render_encoding_rows(doc, None);
    super::clear_secret_rows(&element::<HtmlElement>(doc, "seed-addresses"));
    element::<HtmlElement>(doc, "seed-addresses-honesty").set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-more").set_hidden(true);
    element::<HtmlButtonElement>(doc, "seed-to-multisig").set_hidden(true);
    if let Some(carry) = doc
        .get_element_by_id("seed-gen-first-address")
        .and_then(|node| node.dyn_into::<HtmlInputElement>().ok())
    {
        carry.set_value("");
    }
}
