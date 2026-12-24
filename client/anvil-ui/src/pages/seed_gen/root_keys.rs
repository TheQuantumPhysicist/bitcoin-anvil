//! The Root Keys tab: the loaded session's root material as stacked
//! expandable cards. The BIP 39 seed (hex), the BIP 32 root key pair,
//! and the extended-key encoding card (the account versions' door).
//! Every private half renders masked (D-1-6) and is absent from the
//! persistence table; with no valid mnemonic loaded the tab renders
//! the page's shared empty state (mod.rs owns it).

use crate::dom::{element, listen};
use crate::pages::chain_profile_id;
use anvil_chain::ChainProfile;
use anvil_wasm::seed::SeedView;
use web_sys::{Document, HtmlElement, HtmlInputElement, HtmlSelectElement};

/// The account paths the encoding selector names, per scheme value.
/// The account number is the standard account 0; the derivation's own
/// account choices live on the Derivation tab.
const SCHEMES: [&str; 3] = ["bip44", "bip49", "bip84"];

pub fn wire(doc: &Document) {
    // One reveal per secret group; the entropy... this tab's three
    // reveals are independent.
    for (button_id, field_id, label) in [
        ("seed-seedhex-reveal", "seed-seedhex", "Reveal seed"),
        ("seed-root-xprv-reveal", "seed-root-xprv", "Reveal xprv"),
        ("seed-encode-priv-reveal", "seed-encode-priv", "Reveal key"),
    ] {
        let doc_handle = doc.clone();
        listen(
            &element::<web_sys::HtmlButtonElement>(doc, button_id),
            "click",
            move |_: web_sys::Event| {
                let doc = doc_handle.clone();
                toggle_reveal(&doc, field_id, button_id, label);
            },
        );
    }
    let doc_handle = doc.clone();
    listen(
        &element::<HtmlSelectElement>(doc, "seed-encode-scheme"),
        "change",
        move |_: web_sys::Event| {
            let doc = doc_handle.clone();
            super::refresh_session(&doc);
        },
    );
}

/// One secret field's reveal toggle (the standard masked/reveal pair).
fn toggle_reveal(doc: &Document, field_id: &str, button_id: &str, resting: &str) {
    let field = element::<HtmlInputElement>(doc, field_id);
    let reveal = field.type_() == "password";
    field.set_type(if reveal { "text" } else { "password" });
    element::<web_sys::HtmlButtonElement>(doc, button_id).set_text_content(Some(if reveal {
        "Hide"
    } else {
        resting
    }));
}

/// Renders the tab from the session's root view (the derive at the
/// master path); the shared empty state's visibility is the sync
/// pass's fact, not this render's.
pub fn refresh(doc: &Document, view: Option<&SeedView>) {
    let Some(view) = view else {
        element::<HtmlElement>(doc, "seed-root-cards").set_hidden(true);
        clear_secrets(doc);
        return;
    };
    element::<HtmlElement>(doc, "seed-root-cards").set_hidden(false);
    let derivation = view.chain_paths.first().expect("the master path derives");
    element::<HtmlInputElement>(doc, "seed-root-xprv").set_value(&derivation.xprv);
    element::<HtmlInputElement>(doc, "seed-root-xpub").set_value(&derivation.xpub);
    refresh_seed_hex(doc);
    refresh_encoding(doc);
}

/// The BIP 39 seed card: the door over the session's words and
/// passphrase. The session is live here, so the words passed the
/// checksum gate and the door's parse cannot refuse.
fn refresh_seed_hex(doc: &Document) {
    if let Some(words) = super::current_words(doc)
        && let Ok(seed_hex) =
            anvil_wasm::seed::bip39_seed_hex_typed(words, super::passphrase_of(doc))
    {
        element::<HtmlInputElement>(doc, "seed-seedhex").set_value(&seed_hex);
    }
}

/// The extended-key encoding card: the SAME account node's keys under
/// the selected scheme's registered version prefix, through the
/// engine's serialization door. The scheme's own account path renders
/// alongside, so the version's scope is always named.
fn refresh_encoding(doc: &Document) {
    let profile_id = chain_profile_id(doc);
    let Ok(profile) = anvil_wasm::profile::parse_profile(&profile_id) else {
        return;
    };
    set_scheme_labels(doc, profile);
    let scheme = crate::pages::text_of(doc, "seed-encode-scheme");
    let Ok(purpose) = scheme_purpose(&scheme) else {
        return;
    };
    let coin = anvil_wasm::seed::preset::coin_type_component(profile);
    let account_path = format!("m/{purpose}'/{coin}'/0'");
    element::<HtmlInputElement>(doc, "seed-encode-path").set_value(&account_path);
    let derivation = match super::session_view_at(doc, &[&account_path]) {
        Ok(view) => view
            .chain_paths
            .first()
            .expect("one path was requested")
            .clone(),
        Err(refusal) => {
            // The only reachable refusal here is the master key's own
            // (the account path is well-formed by construction); the
            // card keeps its empty fields and the page's result panel
            // names the failure through the shared render.
            crate::pages::fail(
                doc,
                "seed-gen",
                refusal.field,
                refusal.corrective,
                &refusal.error,
            );
            return;
        }
    };
    let (priv_version, priv_key, pub_version, pub_key) =
        match anvil_wasm::seed::preset::standard_account_versions(purpose, profile) {
            Some((priv_name, pub_name)) => {
                match (
                    anvil_wasm::key::account_key_serialize_typed(
                        &derivation.xprv,
                        priv_name,
                        &account_path,
                    ),
                    anvil_wasm::key::account_key_serialize_typed(
                        &derivation.xpub,
                        pub_name,
                        &account_path,
                    ),
                ) {
                    (Ok(private), Ok(public)) => (
                        priv_name.to_owned(),
                        private.key,
                        pub_name.to_owned(),
                        public.key,
                    ),
                    (Err(error), _) | (_, Err(error)) => {
                        crate::pages::fail(
                            doc,
                            "seed-gen",
                            "seed-encode-scheme",
                            "Choose an encoding the account path's scheme registers.",
                            &anvil_wasm::error::WasmError::from(error),
                        );
                        return;
                    }
                }
            }
            // The standard scheme (BIP 44's account): the keys as
            // derived ARE the standard serialization (the door
            // registers no account versions for it).
            None => {
                let (priv_name, pub_name) = anvil_wasm::seed::preset::standard_version_names(
                    anvil_wasm::seed::preset::is_mainnet_version_family(profile),
                );
                (
                    priv_name.to_owned(),
                    derivation.xprv.clone(),
                    pub_name.to_owned(),
                    derivation.xpub.clone(),
                )
            }
        };
    // The private half renders masked (a fresh render is a masked
    // render); the reveal control's label resets with it.
    let field = element::<HtmlInputElement>(doc, "seed-encode-priv");
    field.set_type("password");
    field.set_value(&priv_key);
    element::<web_sys::HtmlButtonElement>(doc, "seed-encode-priv-reveal")
        .set_text_content(Some("Reveal key"));
    element::<HtmlInputElement>(doc, "seed-encode-pub").set_value(&pub_key);
    element::<HtmlElement>(doc, "seed-encode-priv-name").set_text_content(Some(&format!(
        "Private key serialization ({priv_version}) at {account_path}"
    )));
    element::<HtmlElement>(doc, "seed-encode-pub-name").set_text_content(Some(&format!(
        "Public key serialization ({pub_version}) at {account_path}"
    )));
}

/// The scheme's purpose component: 44, 49, or 84.
fn scheme_purpose(scheme: &str) -> Result<u32, &'static str> {
    match scheme {
        "bip44" => Ok(44),
        "bip49" => Ok(49),
        "bip84" => Ok(84),
        _ => Err("the encoding scheme names no shipped purpose"),
    }
}

/// Rewrites the selector's option labels for the profile's network:
/// the standard x/t pair and the account twins (y/z mainnet, u/v
/// testnet), all named by the engine's preset home. The option VALUES
/// stay network-neutral, so the stored preference survives a profile
/// change.
fn set_scheme_labels(doc: &Document, profile: ChainProfile) {
    let select = element::<HtmlSelectElement>(doc, "seed-encode-scheme");
    for scheme in SCHEMES {
        let Ok(purpose) = scheme_purpose(scheme) else {
            continue;
        };
        let (priv_version, pub_version) =
            match anvil_wasm::seed::preset::standard_account_versions(purpose, profile) {
                Some((priv_name, pub_name)) => (priv_name, pub_name),
                None => anvil_wasm::seed::preset::standard_version_names(
                    anvil_wasm::seed::preset::is_mainnet_version_family(profile),
                ),
            };
        if let Some(option) = select
            .query_selector(&format!("option[value='{scheme}']"))
            .ok()
            .flatten()
        {
            option.set_text_content(Some(&format!(
                "{priv_version}/{pub_version} (BIP {purpose} account)"
            )));
        }
    }
}

/// The empty state's clear: the cards hide and their fields go empty
/// and masked (no stale secret bytes linger in the hidden DOM).
fn clear_secrets(doc: &Document) {
    for id in [
        "seed-seedhex",
        "seed-root-xprv",
        "seed-root-xpub",
        "seed-encode-priv",
        "seed-encode-pub",
        "seed-encode-path",
    ] {
        element::<HtmlInputElement>(doc, id).set_value("");
    }
    for id in ["seed-seedhex", "seed-root-xprv", "seed-encode-priv"] {
        element::<HtmlInputElement>(doc, id).set_type("password");
    }
    for (button_id, label) in [
        ("seed-seedhex-reveal", "Reveal seed"),
        ("seed-root-xprv-reveal", "Reveal xprv"),
        ("seed-encode-priv-reveal", "Reveal key"),
    ] {
        element::<web_sys::HtmlButtonElement>(doc, button_id).set_text_content(Some(label));
    }
}
