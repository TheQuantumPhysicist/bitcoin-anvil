//! Form-state persistence (DESIGN.md D-2-9): each page's non-secret
//! form state survives a reload, is restored on load, and is cleared
//! when the chain profile changes (D-2-2's invalidation). Secrets
//! never persist (D-1-6).
//!
//! The secret exclusion is STRUCTURAL, not a filter: the persistence
//! surface is the typed `FIELDS` table below and nothing else. The
//! save and restore loops touch only the ids named in that table;
//! they never scan the DOM for controls. Every password-style input
//! (`open-wif`, `sign-wif`, `verify-data-secret`) is simply absent
//! from the table, and the table's type has no way to mark a field
//! secret -- landing one in storage would take a named, reviewable
//! diff to this file's contract, which D-1-6 forbids.
//!
//! Honesty copy (the footer): everything except key material is kept
//! on this device, in this browser's local storage.

use crate::dom::{element, listen};
use std::sync::atomic::{AtomicBool, Ordering};
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement};

/// The storage key prefix, versioned: a schema change bumps the
/// version, which abandons (never misreads) the old keys.
const PREFIX: &str = "anvil-ui-1";

/// The chain profile's own key: persisted (the chosen profile
/// survives a refresh), and on a profile change every other key is
/// cleared around it (D-2-2).
const PROFILE_KEY: &str = "anvil-ui-1:chain-profile";

/// One persisted control's shape. `Value` is one statically declared
/// input/select/textarea; `Rows` is one row group (crate::rows).
/// There is no secret variant to reach for.
enum Control {
    Value,
    // The imported draft's provenance survives alongside its editable rows.
    LoadNotice,
    Rows(&'static crate::rows::GroupSpec),
}

struct Field {
    id: &'static str,
    control: Control,
}

/// THE persistence surface (see the module contract above): every
/// non-secret form field of every page, and nothing else. The hidden
/// carry fields (`*-result-artifact`, `create-tx-result-hex`,
/// `multisig-script-result`, `new-address-derived`) are absent on
/// purpose: they are derived artifacts, re-derived by the page's own
/// action from the persisted inputs.
const FIELDS: &[Field] = &[
    // -- New Address
    Field {
        id: "new-pubkey",
        control: Control::Value,
    },
    // -- MultiSig Address
    Field {
        id: "multisig-key-rows",
        control: Control::Rows(&crate::pages::KEY_GROUP),
    },
    Field {
        id: "multisig-threshold",
        control: Control::Value,
    },
    Field {
        id: "multisig-order",
        control: Control::Value,
    },
    Field {
        id: "multisig-script-type",
        control: Control::Value,
    },
    // -- Create/Edit Transaction
    Field {
        id: "tx-input-rows",
        control: Control::Rows(&crate::pages::INPUT_GROUP),
    },
    Field {
        id: "tx-output-rows",
        control: Control::Rows(&crate::pages::OUTPUT_GROUP),
    },
    Field {
        id: "tx-version",
        control: Control::Value,
    },
    Field {
        id: "tx-locktime",
        control: Control::Value,
    },
    // -- Verify (the WIF twin `verify-data-secret` is absent: secret)
    Field {
        id: "verify-kind",
        control: Control::Value,
    },
    Field {
        id: "verify-data",
        control: Control::Value,
    },
    // -- Sign (the WIF `sign-wif` is absent: secret)
    Field {
        id: "sign-artifact",
        control: Control::Value,
    },
    Field {
        id: "sign-input-index",
        control: Control::Value,
    },
    Field {
        id: "sign-prevout-sats",
        control: Control::Value,
    },
    Field {
        id: "sign-prevout-script",
        control: Control::Value,
    },
    Field {
        id: "sign-path",
        control: Control::Value,
    },
    Field {
        id: "sign-leaf-script",
        control: Control::Value,
    },
    Field {
        id: "sign-control-block",
        control: Control::Value,
    },
    Field {
        id: "sign-sighash",
        control: Control::Value,
    },
    // -- Broadcast
    Field {
        id: "broadcast-tx",
        control: Control::Value,
    },
    Field {
        id: "broadcast-node",
        control: Control::Value,
    },
    // -- Analysis
    Field {
        id: "analysis-kind",
        control: Control::Value,
    },
    Field {
        id: "analysis-tx",
        control: Control::Value,
    },
    Field {
        id: "analysis-tx-b",
        control: Control::Value,
    },
    Field {
        id: "analysis-prevouts",
        control: Control::Value,
    },
    Field {
        id: "analysis-prevouts-b",
        control: Control::Value,
    },
    Field {
        id: "tx-load-hex",
        control: Control::Value,
    },
    Field {
        id: "tx-load-note",
        control: Control::LoadNotice,
    },
    Field {
        id: "analysis-target",
        control: Control::Value,
    },
    // -- Script Trace
    Field {
        id: "trace-script",
        control: Control::Value,
    },
    Field {
        id: "trace-stack-rows",
        control: Control::Rows(&crate::pages::STACK_GROUP),
    },
    // -- PSBT Workbench
    Field {
        id: "psbt-artifact",
        control: Control::Value,
    },
    Field {
        id: "psbt-operation",
        control: Control::Value,
    },
    Field {
        id: "psbt-second",
        control: Control::Value,
    },
];

/// Wires the document-level save listener and restores the saved
/// state. Called once, after all pages are wired; a restored select
/// dispatches its change so the pages' own listeners follow (the
/// verify page's WIF/textarea swap, the workbench's operation label).
pub fn init(doc: &Document) {
    let target: web_sys::EventTarget = doc.clone().into();
    listen(&target, "input", save_listener(doc));
    listen(&target, "change", save_listener(doc));
    restore(doc);
}

/// The document-level save listener: every input or change event
/// saves the whole table (a few dozen small writes). The chain
/// profile is excluded here: its own listener (registered first, in
/// `nav::wire`) runs the invalidation, which owns the profile key and
/// clears the page-state keys -- a save here would resurrect exactly
/// what the invalidation cleared.
fn save_listener(doc: &Document) -> impl FnMut(web_sys::Event) + 'static {
    let doc = doc.clone();
    move |event: web_sys::Event| {
        if let Some(target) = event.target()
            && let Ok(target) = target.dyn_into::<HtmlElement>()
            && target.get_attribute("id").as_deref() == Some("chain-profile")
        {
            return;
        }
        save_all(&doc);
    }
}

/// Saves every table field. The row mutations (add/remove) and the
/// programmatic carries call this too, so every state change persists.
pub fn save_all(doc: &Document) {
    if RESTORING.load(Ordering::Relaxed) {
        return;
    }
    let Some(storage) = storage() else {
        return;
    };
    for field in FIELDS {
        let key = format!("{PREFIX}:{}", field.id);
        let value = match field.control {
            Control::Value => read_value(doc, field.id),
            Control::LoadNotice => {
                let note = element::<web_sys::HtmlElement>(doc, field.id);
                if note.hidden() || note.class_name() != "load-note" {
                    String::new()
                } else {
                    note.text_content().unwrap_or_default()
                }
            }
            Control::Rows(spec) => crate::rows::encode(doc, spec.rows_id),
        };
        storage.set_item(&key, &value).ok();
    }
}

/// Restores every table field from storage. Fields never saved stay
/// at their defaults -- the teaching empty states (D-2-8). The
/// dispatched events still run the pages' own listeners (the
/// visibility swaps), but the saves they would trigger are held off:
/// saving mid-restore would overwrite not-yet-restored row keys with
/// their empty DOM state.
fn restore(doc: &Document) {
    let Some(storage) = storage() else {
        return;
    };
    RESTORING.store(true, Ordering::Relaxed);
    for field in FIELDS {
        let key = format!("{PREFIX}:{}", field.id);
        let Ok(Some(raw)) = storage.get_item(&key) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        match field.control {
            Control::Value => set_value(doc, field.id, &raw),
            Control::LoadNotice => {
                let note = element::<web_sys::HtmlElement>(doc, field.id);
                note.set_text_content(Some(&raw));
                note.set_hidden(false);
            }
            Control::Rows(spec) => crate::rows::restore(doc, spec, &crate::rows::decode(&raw)),
        }
    }
    RESTORING.store(false, Ordering::Relaxed);
}

/// The restore guard (see `restore`): set while the boot-time restore
/// walks the table.
static RESTORING: AtomicBool = AtomicBool::new(false);

/// Whether the boot-time restore is walking the table: the restore
/// dispatches the same input/change events a user's typing would, and
/// the other document-level listeners (the shared invalidation) hold
/// their work off while it runs.
pub fn restoring() -> bool {
    RESTORING.load(Ordering::Relaxed)
}

/// The chain profile changed (D-2-2's invalidation): the new profile
/// id is stored and every page-state key is cleared, so a refresh
/// starts from the teaching empty states. After native form reset,
/// remove dynamic rows and resync dependent controls without saving.
pub fn on_profile_changed(doc: &Document) {
    RESTORING.store(true, Ordering::Relaxed);
    for field in FIELDS {
        match field.control {
            Control::Rows(spec) => crate::rows::clear(doc, spec),
            Control::LoadNotice => element::<web_sys::HtmlElement>(doc, field.id).set_hidden(true),
            Control::Value => set_value(doc, field.id, &read_value(doc, field.id)),
        }
    }
    RESTORING.store(false, Ordering::Relaxed);
    let Some(storage) = storage() else {
        return;
    };
    let Ok(mut index) = storage.length() else {
        return;
    };
    while index > 0 {
        index -= 1;
        if let Ok(Some(key)) = storage.key(index)
            && key.starts_with(PREFIX)
            && key != PROFILE_KEY
        {
            storage.remove_item(&key).ok();
        }
    }
    let profile = element::<HtmlSelectElement>(doc, "chain-profile").value();
    storage.set_item(PROFILE_KEY, &profile).ok();
}

/// Restores the persisted chain profile, or the default. Runs during
/// `nav::wire`, before any page reads the profile, WITHOUT
/// dispatching a change: the invalidation is for user changes, not
/// the restored one.
pub fn restore_profile(select: &HtmlSelectElement) {
    let stored = storage().and_then(|storage| storage.get_item(PROFILE_KEY).ok().flatten());
    let wanted = stored.as_deref().unwrap_or("Mainnet");
    select.set_value(wanted);
    if select.value() != wanted {
        // The stored id names no shipped profile: the default stands.
        select.set_value("Mainnet");
    }
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

/// A trimmed text value of one statically declared control.
fn read_value(doc: &Document, id: &str) -> String {
    crate::pages::text_of(doc, id)
}

/// Sets one statically declared control's value and fires the
/// input/change events the pages' listeners expect (the same shape
/// the e2e driver's typing uses).
fn set_value(doc: &Document, id: &str, value: &str) {
    let node = element::<HtmlElement>(doc, id);
    if let Some(area) = node.dyn_ref::<HtmlTextAreaElement>() {
        area.set_value(value);
    } else if let Some(input) = node.dyn_ref::<HtmlInputElement>() {
        input.set_value(value);
    } else if let Some(select) = node.dyn_ref::<HtmlSelectElement>() {
        select.set_value(value);
    }
    for event in ["input", "change"] {
        let init = web_sys::EventInit::new();
        init.set_bubbles(true);
        let event = web_sys::Event::new_with_event_init_dict(event, &init)
            .expect("a bubbling event builds");
        node.dispatch_event(&event).ok();
    }
}

#[cfg(test)]
mod tests {
    /// The structural secret exclusion, pinned: every
    /// password-style input's id is absent from the persistence
    /// table. The table is the whole surface (the save/restore loops
    /// touch nothing else), so this IS the D-1-6 promise.
    #[test]
    fn the_persistence_table_has_no_secret_field() {
        const SECRET_IDS: [&str; 3] = ["open-wif", "sign-wif", "verify-data-secret"];
        for secret in SECRET_IDS {
            assert!(
                !super::FIELDS.iter().any(|field| field.id == secret),
                "a secret field reached the persistence table: {secret}"
            );
        }
        // And the table is exactly the declared surface: no entry
        // may sneak in under a different name for the same control.
        assert!(
            !super::FIELDS
                .iter()
                .any(|field| field.id.contains("wif") || field.id.contains("secret"))
        );
    }
}
