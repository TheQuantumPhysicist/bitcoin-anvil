//! Form-state persistence (DESIGN.md D-2-9): each page's non-secret
//! form state survives a reload, is restored on load, and is cleared
//! when the chain profile changes (D-2-2's invalidation). Secrets
//! never persist (D-1-6).
//!
//! The secret exclusion is STRUCTURAL, not a filter: the persistence
//! surface is the typed `FIELDS` table below and nothing else. The
//! save and restore loops touch only the ids named in that table;
//! they never scan the DOM for controls. Every password-style input
//! (`open-wif`, `sign-wif`, `verify-data-secret`, and the Broadcast
//! page's node credential pair `broadcast-user` +
//! `broadcast-password`) is simply absent from the table, and the
//! table's type has no way to mark a field secret -- landing one in
//! storage would take a named, reviewable diff to this file's
//! contract, which D-1-6 forbids.
//!
//! Key-shaped PUBLIC fields get the mirror-image guard (the round-19
//! secret-persistence fix): an xprv can plausibly be pasted into the
//! xpub field (the published pair travels together, and the two entry
//! fields sit side by side), so a public-key field's write decision
//! lives at the parse boundary -- the value stores ONLY when it
//! parsed as public key material of the field's shape, and the boot
//! prunes any stored value that no longer parses (`prune_unparsed_public_keys`).
//! A secret-shaped or unparseable paste therefore never reaches
//! storage, not even for one reload.
//!
//! The same gate covers a key-shaped ROW GROUP's cells (the round-20
//! fix): a WIF pasted into a multisig participant cell is private
//! material in a public-key field, so the group's cells store only
//! parsed public keys (crate::rows::CellGate; the refused cell stores
//! empty at its own row position), the boot prune extends to the
//! group's stored key, and the page names a secret-shaped paste live.
//!
//! The Verify page's Data field is gated the same way, KIND-AWARE (the
//! round-21 fix): the field's material class follows the page's kind
//! select, so the gate runs the CURRENT kind's own parse seam -- a
//! value stores only while the kind treats it as public artifact
//! material AND it parses as such. A WIF pasted under a public kind
//! (the kind-swap leak: the paste persisted as a public draft, then
//! the kind switched to WIF and hid the field over it) is secret
//! material in a public field and never stores; with the secret kind
//! selected the field IS a secret input and stores nothing, whatever
//! it holds.
//!
//! Honesty copy (the footer): everything except key material is kept
//! on this device, in this browser's local storage.

use crate::dom::{element, listen};
use crate::severity::Severity;
use anvil_chain::ChainProfile;
use std::sync::atomic::{AtomicBool, Ordering};
use strum::IntoEnumIterator as _;
use wasm_bindgen::JsCast;
use web_sys::{Document, HtmlElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement};

/// The storage key prefix, versioned: a schema change bumps the
/// version, which abandons (never misreads) the old keys. The Saved
/// Data page strips it from the names it displays, so the versioned
/// spelling lives here alone.
pub const PREFIX: &str = "anvil-ui-1";

/// The credential fields this version never stores (the Broadcast
/// page's node credentials, D-1-6's session-only pair): the boot
/// sweep purges any stored key under these names (a pre-fix or
/// hand-edited leftover), so no restore, Saved Data count, or list
/// ever shows them.
const NEVER_STORED_IDS: [&str; 2] = ["broadcast-user", "broadcast-password"];

/// The chain profile's own key: persisted (the chosen profile
/// survives a refresh), and on a profile change every other key is
/// cleared around it (D-2-2).
const PROFILE_KEY: &str = "anvil-ui-1:chain-profile";

/// The seed workbench's tab choice: a PREFERENCE (the chosen tab
/// survives a reload), stored under its own key like the chain
/// profile's own. Never a secret: the value is one of the shipped
/// panel ids, gated at the restore; it is skipped by the profile
/// change's wipe (a tab choice is not a draft) and hidden from the
/// Saved Data page's draft list.
const SEED_TAB_KEY: &str = "anvil-ui-1:seed-tab";

/// The panel ids the tab preference may hold, in bar order. The
/// seed page's tab bar owns the same list.
pub const SEED_TAB_IDS: [&str; 4] = [
    "seed-panel-seed",
    "seed-panel-root-keys",
    "seed-panel-derivation",
    "seed-panel-bip85",
];

/// The Create/Edit Transaction page's chosen fee-rate selection (the
/// rate selector's preset chip or custom pick): a preference, stored
/// under its own key like the seed tab's, because its write is
/// click-driven (the save listener only fires on input/change). The
/// stored value is the chosen rate's MILLI figure in string form
/// (the fixed-point basis, never a float, never the display text).
/// It is a draft pref of a page like any other: the profile change's
/// wipe and the armed clear take it with the rest (D-2-2), and the
/// Saved Data inventory skips it (a choice is not entered content).
const RATE_CHOICE_KEY: &str = "anvil-ui-1:tx-rate-choice";

/// Saves the chosen fee-rate selection (the rate's milli figure).
pub fn save_rate_choice(rate_milli: u64) {
    if let Some(storage) = storage() {
        storage
            .set_item(RATE_CHOICE_KEY, &rate_milli.to_string())
            .ok();
    }
}

/// The stored rate choice's parse gate (pure): the stored form is
/// the milli figure's string, and only a figure the rate door
/// validates restores -- anything else (garbage, zero, above the
/// cap, a display-form decimal) is refused and the caller prunes it.
pub fn parsed_rate_choice(raw: &str) -> Option<u64> {
    let milli = raw.parse::<u64>().ok()?;
    anvil_wasm::build::validate_rate_milli(milli).ok()?;
    Some(milli)
}

/// The stored rate choice, when it parses as a valid milli rate;
/// anything else prunes the key and returns None (the caller's
/// default, the policy rate, stands).
pub fn restore_rate_choice() -> Option<u64> {
    let raw = storage().and_then(|storage| storage.get_item(RATE_CHOICE_KEY).ok().flatten())?;
    let parsed = parsed_rate_choice(&raw);
    if parsed.is_none()
        && let Some(storage) = storage()
    {
        storage.remove_item(RATE_CHOICE_KEY).ok();
    }
    parsed
}

/// Prunes the stored rate choice: the selection's reset to the
/// policy rate (the profile change's shared invalidation) drops the
/// stored pref with it, so a reload starts at the policy rate too.
pub fn clear_rate_choice() {
    if let Some(storage) = storage() {
        storage.remove_item(RATE_CHOICE_KEY).ok();
    }
}

/// Saves the seed workbench's tab choice (a known panel id).
pub fn save_seed_tab(panel_id: &str) {
    if let Some(storage) = storage() {
        storage.set_item(SEED_TAB_KEY, panel_id).ok();
    }
}

/// The stored tab choice, when it names a shipped panel; anything
/// else (an older schema's value, a hand-edited key) restores the
/// Seed tab by returning None.
pub fn restore_seed_tab() -> Option<String> {
    let stored = storage()?.get_item(SEED_TAB_KEY).ok().flatten()?;
    SEED_TAB_IDS.contains(&stored.as_str()).then_some(stored)
}

/// One persisted control's shape. `Value` is one statically declared
/// input/select/textarea; `Rows` is one row group (crate::rows).
/// There is no secret variant to reach for.
enum Control {
    Value,
    Destination,
    /// A public-KEY field: persistence rides the parse boundary (the
    /// round-19 secret-persistence fix; see the module doc). The
    /// variant carries the parse the value must pass, so a key-shaped
    /// field cannot be added as a plain `Value` and a secret-shaped
    /// paste can never store.
    PublicKey(PublicKeyShape),
    /// The Verify page's Data field (the round-21 fix): the field's
    /// material class follows the page's kind select, so persistence
    /// runs the CURRENT kind's own parse gate and the secret kind
    /// (WIF) stores nothing. See `verify_data_parses_public`.
    VerifyData,
    /// The Create/Edit Transaction loader's raw draft (the round-23
    /// fix): the value is public material ONLY when it decodes as a
    /// transaction through the loader's own engine decode, so a
    /// secret-shaped paste (a WIF, an xprv, a mnemonic) or any other
    /// undecodable text stores nothing. See `tx_load_parses_public`.
    TxLoad,
    /// The Create/Edit Transaction loader's VISIBLE paste (the
    /// user's own text, either form): public material when it parses
    /// as either a transaction or a PSBT, so a reload refills the box
    /// with what the user pasted. See `tx_load_box_parses_public`.
    TxLoadDraft,
    /// The Create/Edit Transaction loader's PSBT source (the export
    /// round trip's input): the engine's canonical base64 copy of the
    /// loaded PSBT. Public material ONLY when it parses back as a
    /// PSBT through the engine's own inspect (a secret-shaped paste
    /// can never reach this field: the loader refuses it before any
    /// parse), so any other text stores nothing.
    TxLoadSource,
    // The imported load note: read-only status text, persisted so
    // the restore can re-show it, but never a draft item (the user
    // entered nothing there) -- the Saved Data count and list skip
    // it (draft_items).
    LoadNotice,
    /// One radio group's choice (the fill method): the value is the
    /// checked radio's id, and the restore only accepts a radio of
    /// the group's own known set -- anything else in storage (a
    /// stale key from older markup, a hand-edited value) prunes and
    /// the markup default stands. A choice is a preference, not
    /// entered content: the Saved Data inventory skips it
    /// (draft_items).
    Choice(&'static [&'static str]),
    Rows(&'static crate::rows::GroupSpec),
}

/// The fill method's radio group: the two shipped radios, in
/// markup order (the first is the default). The choice's gate and
/// the restore both read this list; a radio outside it cannot store
/// or restore (a stored value from removed markup prunes and the
/// default stands).
const FILL_METHOD_RADIOS: [&str; 2] = ["tx-fill-method-fetch", "tx-fill-method-paste"];

/// The choice gate (the parse boundary this table's choices share):
/// a stored radio id restores only when it names a shipped radio of
/// the group; anything else prunes and the default stands.
fn method_choice_known(value: &str) -> bool {
    FILL_METHOD_RADIOS.contains(&value)
}

/// The load note's success class set, composed ONCE for both sides
/// that need it: the load path writes it (the successful load is the
/// direct outcome of an explicit user action, so it renders the
/// severity grammar's verdict surface, the green tile, not the
/// rail-only strip) and the save gate recognizes exactly this string
/// when deciding what persists. One composition, so the write and
/// the recognition cannot drift apart again.
pub fn load_note_success_classes() -> String {
    format!("load-note {}", Severity::Success.surface_classes())
}

/// The parse a public-key field's persistence rides (the parse
/// boundary itself): the value stores only when it parsed as public
/// key material of this shape.
#[derive(Clone, Copy)]
enum PublicKeyShape {
    /// A hexadecimal public key, compressed or uncompressed: the
    /// engine's address door accepts exactly the valid key parses
    /// (its profile argument only labels the derived addresses).
    PubkeyHex,
    /// A serialized extended key: only the PUBLIC kind stores. The
    /// parse is the same inspect seam the page's live verdict runs;
    /// an xprv parses as the private kind and never persists.
    XPub,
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
    // -- New Address. Both entry fields are PUBLIC material, but
    // both are KEY-shaped, so their persistence rides the parse
    // boundary (Control::PublicKey, the round-19 fix): the value
    // stores only when it parsed as public key material, and a
    // stored value that no longer parses is purged at boot. The xprv
    // field (secret), the derived child xprv (secret), and the hidden
    // carry field are absent on purpose (D-1-6, D-2-9).
    Field {
        id: "new-pubkey",
        control: Control::PublicKey(PublicKeyShape::PubkeyHex),
    },
    Field {
        id: "new-xpub",
        control: Control::PublicKey(PublicKeyShape::XPub),
    },
    Field {
        id: "xkey-path",
        control: Control::Value,
    },
    Field {
        id: "xkey-kind",
        control: Control::Value,
    },
    Field {
        id: "xkey-start-index",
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
    // The prevout fill section: the pasted parents and the explorer
    // endpoint are non-secret inputs (raw transactions, public
    // material) and persist like every other field. The method
    // radio's choice persists the same way (a preference, not a
    // secret: D-2-9's group), gated to the two shipped radios.
    Field {
        id: "tx-fill-method",
        control: Control::Choice(&FILL_METHOD_RADIOS),
    },
    Field {
        id: "tx-fill-parents",
        control: Control::Value,
    },
    Field {
        id: "tx-fill-endpoint",
        control: Control::Destination,
    },
    // -- Verify (the WIF twin `verify-data-secret` is absent: secret)
    // The Data field is KIND-AWARE (Control::VerifyData, the round-21
    // fix): the field's persistence rides the kind select's own parse
    // seam, so a secret-shaped paste never stores under a public kind
    // and the secret kind never stores at all.
    Field {
        id: "verify-kind",
        control: Control::Value,
    },
    Field {
        id: "verify-data",
        control: Control::VerifyData,
    },
    // -- Sign (the WIF `sign-wif` is absent: secret; so are the
    // session-carry fields `sign-carry-*`: the derived-key handoff's
    // secret material, session-only by construction -- see sign.rs).
    // The `sign-key-mode` select is absent too: it names the session
    // carry as the key's source, and a mode restored without its
    // session would be a state pointing at nothing (D-2-9's restore
    // is for fields that survive; the carry deliberately does not).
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
        control: Control::Destination,
    },
    Field {
        id: "broadcast-dest-kind",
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
    // The loader's fields are parse-gated (the round-23 fix): the
    // VISIBLE box (Control::TxLoadDraft) keeps the user's pasted
    // text verbatim and persists it when it parses as either form (a
    // transaction's hex or a PSBT), so a reload refills the box; the
    // ENGINE evidence (Control::TxLoad, the normalized transaction
    // hex) persists only when it decodes as a transaction. The app
    // never rewrites either field's text.
    Field {
        id: "tx-load-hex",
        control: Control::TxLoadDraft,
    },
    Field {
        id: "tx-load-evidence",
        control: Control::TxLoad,
    },
    Field {
        id: "tx-load-psbt",
        control: Control::TxLoadSource,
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
    // -- Seed tools. The page survives a refresh at the entropy
    // stage only: the generated words, the imported mnemonic, the
    // passphrase pair, and the derived xprv are SECRET and are absent
    // from this table (D-1-6). The observations themselves are NOT
    // secret -- the transcript records coin faces and dice throws, no
    // key material -- so the transcript persists with the rest of the
    // entropy stage (D-2-9): re-tossing coins after a refresh would be
    // user-hostile, and re-entering a 256-toss transcript impossible.
    Field {
        id: "seed-strength",
        control: Control::Value,
    },
    Field {
        id: "seed-transcript",
        control: Control::Value,
    },
    Field {
        id: "seed-path-preset",
        control: Control::Value,
    },
    Field {
        id: "seed-path-custom",
        control: Control::Value,
    },
    Field {
        id: "seed-account",
        control: Control::Value,
    },
    Field {
        id: "seed-change",
        control: Control::Value,
    },
    Field {
        id: "seed-start-index",
        control: Control::Value,
    },
    // The four-tab workbench's non-secret parameters: the BIP 85
    // application and its parameters, the BIP 48 script level, and
    // the encoding card's scheme choice. Everything SECRET on the
    // new tabs is absent: the BIP 39 seed hex, the root key pair,
    // the encoding card's private half, the derivation's account
    // encoding, the per-address WIFs, the BIP 85 child output, the
    // mixed-entropy and supplemental reveals, and the hex paste (a
    // paste is user randomness -- the same treatment as the
    // transcript's material, but it never parses as non-secret
    // text, so it is excluded outright).
    Field {
        id: "seed-bip85-app",
        control: Control::Value,
    },
    Field {
        id: "seed-bip85-words",
        control: Control::Value,
    },
    Field {
        id: "seed-bip85-bytes",
        control: Control::Value,
    },
    Field {
        id: "seed-bip85-password-length",
        control: Control::Value,
    },
    Field {
        id: "seed-bip85-index",
        control: Control::Value,
    },
    Field {
        id: "seed-bip48-script",
        control: Control::Value,
    },
    Field {
        id: "seed-encode-scheme",
        control: Control::Value,
    },
];

/// The row-group specs the table names, in table order: the shared
/// invalidation's tag-clearing walk reads the specs from here, the
/// one registry every group is named in (D-2-9).
pub fn row_groups() -> Vec<&'static crate::rows::GroupSpec> {
    FIELDS
        .iter()
        .filter_map(|field| match field.control {
            Control::Rows(spec) => Some(spec),
            Control::Destination
            | Control::Value
            | Control::PublicKey(_)
            | Control::VerifyData
            | Control::TxLoad
            | Control::TxLoadDraft
            | Control::TxLoadSource
            | Control::Choice(_)
            | Control::LoadNotice => None,
        })
        .collect()
}

/// Wires the document-level save listener and restores the saved
/// state. Called once, after all pages are wired; the markup's
/// pristine defaults are captured first (before the restore), so a
/// save can tell user content from an untouched control. A restored
/// select dispatches its change so the pages' own listeners follow
/// (the verify page's WIF/textarea swap, the workbench's operation
/// label).
pub fn init(doc: &Document) {
    capture_defaults(doc);
    let target: web_sys::EventTarget = doc.clone().into();
    listen(&target, "input", save_listener(doc));
    listen(&target, "change", save_listener(doc));
    restore(doc);
}

// The wire-time values (the markup's pristine defaults), captured
// once before the boot-time restore: a field whose value still
// equals its default holds no user content, so `save_all` prunes
// its key instead of persisting it and the Saved Data inventory
// stays at what the user actually entered (D-2-9). A thread-local
// like the draft revision in crate::pages::create_tx: wasm runs
// single-threaded on the UI's main thread.
thread_local! {
    static DEFAULTS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Captures every field's current value: at `init` the DOM is exactly
/// the markup's default state (pages are wired but nothing restored
/// or typed yet, D-2-8).
fn capture_defaults(doc: &Document) {
    DEFAULTS.with(|defaults| {
        let mut captured = defaults.borrow_mut();
        captured.clear();
        for field in FIELDS {
            captured.push(field_value(doc, field));
        }
    });
}

/// The write one field's value earns: `None` prunes the key (the
/// value equals the field's default -- empty, or an untouched
/// select/checkbox state -- so nothing user-entered is stored),
/// `Some` stores it.
fn stored_value(value: String, default: &str) -> Option<String> {
    (value != default).then_some(value)
}

/// The chain profile the header select holds, the same one the
/// pages' live parses run against. An unreadable select value vouches
/// for nothing: the parse boundary treats it as a refusal.
fn current_profile(doc: &Document) -> Option<ChainProfile> {
    let id = element::<HtmlSelectElement>(doc, "chain-profile").value();
    anvil_wasm::profile::parse_profile(&id).ok()
}

/// The parse boundary (the round-19 secret-persistence fix): whether
/// a public-key field's value earns persistence -- it must parse as
/// PUBLIC key material of the field's shape. A private-shaped paste
/// (an xprv in the xpub field) or unparseable text returns false, and
/// the save prunes the key instead of storing.
fn parses_as_public(value: &str, shape: PublicKeyShape, profile: Option<ChainProfile>) -> bool {
    match shape {
        PublicKeyShape::PubkeyHex => pubkey_hex_parses(value),
        // The save-time parse is the page's own: the header select's
        // profile. A profile that cannot parse refuses to vouch, so
        // the draft does not persist that round.
        PublicKeyShape::XPub => profile.is_some_and(|profile| xpub_parses_public(value, profile)),
    }
}

/// The hex public key's parse: the engine's address door, whose
/// acceptance is exactly the key parse (compressed or uncompressed);
/// the profile argument only labels the derived addresses, so the
/// acceptance is profile-independent and any profile decides. The
/// row cells' gate (crate::rows::CellGate) runs the same seam -- one
/// pubkey parse for the whole persistence layer.
fn pubkey_hex_parses(value: &str) -> bool {
    crate::rows::CellGate::PubkeyHex.keeps_value(value)
}

/// The Verify Data field's KIND-AWARE parse boundary (the round-21
/// fix): the value stores only when the CURRENT kind treats it as
/// public artifact material AND it parses as that kind's material.
/// The kind decides the parse seam (the same one the page's live
/// verdict runs for each kind); the secret kind (WIF) stores nothing
/// -- the field IS a secret input there -- and a secret-shaped value
/// is refused under every kind, whatever the switch order that
/// produced it. An unparseable profile vouches for nothing, like the
/// xpub gate's.
fn verify_data_parses_public(value: &str, kind: &str, profile: Option<ChainProfile>) -> bool {
    if anvil_wasm::key::is_secret_shaped_key(value) {
        return false;
    }
    match kind {
        "Transaction" => anvil_wasm::support::parse_tx_hex(value).is_ok(),
        "Address" => profile.is_some_and(|profile| {
            anvil_wasm::address::address_decode_typed(value, profile).is_ok()
        }),
        "Redeem script" => anvil_wasm::script::script_disassemble_typed(value).is_ok(),
        "Public key" => pubkey_hex_parses(value),
        // The secret kind: the Data field is the secret input's own
        // field while WIF is selected. A kind the markup gains later
        // must decide here too; an unknown one refuses.
        "WIF" => false,
        _ => false,
    }
}

/// The extended key's parse: the same inspect seam the extended-key
/// entry's live verdict runs. Only the PUBLIC kind passes; an xprv
/// parses as the private kind and is refused here, which is the
/// secret-persistence fix's whole point.
fn xpub_parses_public(value: &str, profile: ChainProfile) -> bool {
    match anvil_wasm::key::key_xkey_inspect_typed(value, profile) {
        Ok(view) => match view.key {
            anvil_wasm::key::XkeyKind::Public { pubkey_hex: _ } => true,
            anvil_wasm::key::XkeyKind::Private => false,
        },
        Err(_) => false,
    }
}

/// The Create/Edit Transaction loader's parse boundary (the round-23
/// fix): the raw draft is public material ONLY when it decodes as a
/// transaction through the loader's own engine decode
/// (`tx_load_view_typed`, the same decode the load action and the
/// cross-page handoffs run), and a secret-shaped paste (a WIF, an
/// xprv, a mnemonic) is refused before that decode whatever it looks
/// like. A WIF pasted into the loader is a secret in a public
/// field's draft: it stores nothing, exactly like a password-style
/// field's structural absence, and neither does any other
/// undecodable text.
fn tx_load_parses_public(value: &str) -> bool {
    !anvil_wasm::key::is_secret_shaped_key(value)
        && ChainProfile::iter()
            .any(|profile| anvil_wasm::build::tx_load_view_typed(value, profile).is_ok())
}

/// The load box's OWN paste gate: the user pastes either form (a raw
/// transaction's hex or a PSBT's base64), and BOTH are public
/// material -- the box keeps the user's text verbatim across a
/// reload, the evidence field carries the engine's normalized hex.
/// A secret-shaped paste (a WIF, an xprv, a mnemonic) is refused
/// before either parse, whatever it looks like.
fn tx_load_box_parses_public(value: &str) -> bool {
    tx_load_parses_public(value) || tx_load_source_parses_public(value)
}

/// The loader's PSBT-source gate (the export round trip's input):
/// the engine's canonical base64 copy is public material ONLY when
/// it parses back as a PSBT under some shipped profile (the boot
/// prune runs before the profile restore), and a secret-shaped
/// paste is refused before that parse. A raw transaction's hex
/// fails the PSBT parse: the source field only ever holds the
/// canonical PSBT copy the load wrote.
fn tx_load_source_parses_public(value: &str) -> bool {
    !anvil_wasm::key::is_secret_shaped_key(value)
        && ChainProfile::iter().any(|profile| {
            // Both PSBT text forms the loader accepts: base64 (the
            // interchange encoding) and the hex-wire form. A gate
            // that read only base64 silently dropped every hex-wire
            // paste the load itself was happy to take.
            anvil_wasm::psbt::psbt_inspect_base64_typed(value, profile).is_ok()
                || anvil_wasm::psbt::psbt_inspect_hex_typed(value, profile).is_ok()
        })
}

/// The boot prune's keep predicate: the stored text must parse as
/// public key material WITHOUT knowing the profile that saved it (the
/// prune runs before the profile's own restore). The hex shape is
/// profile-independent (one parse decides). The xpub shape scans
/// every shipped chain profile: a draft is kept only when it parses
/// as the PUBLIC kind under SOME shipped profile. An xprv can never
/// pass -- its version bytes name no shipped profile's public
/// version, and under its own chain the parse yields the private
/// kind -- and unparseable text passes nowhere.
fn parses_public_somewhere(value: &str, shape: PublicKeyShape) -> bool {
    match shape {
        PublicKeyShape::PubkeyHex => pubkey_hex_parses(value),
        PublicKeyShape::XPub => {
            ChainProfile::iter().any(|profile| xpub_parses_public(value, profile))
        }
    }
}

/// The round-19/20/21 secret-persistence prune, run once at boot
/// before any page renders, restores, or inventories: a stored draft
/// of a public-key field that no longer parses as public key material
/// (an xprv pasted into the xpub field by a pre-fix session, or any
/// other secret-shaped or unparseable text) is PURGED from storage, a
/// gated row group's stored cells that fail the group's public-key
/// parse are emptied out of the stored structure (positions kept,
/// secret bytes purged), the Verify Data field's stored draft is
/// purged when it classifies secret-shaped (the round-21 kind-swap
/// leak's pre-fix leftovers: a WIF stored as a public draft under a
/// stale kind selection goes regardless of the CURRENT kind, because
/// the classifier's shape scan needs no kind at all), and the tx
/// loader's stored draft goes when it fails the loader's own gate
/// (the round-23 fix: a pre-fix session's stored WIF, and any other
/// value that neither decodes as a transaction nor passes the
/// classifier) -- so no restore, Saved Data count, or list ever
/// shows them. Idempotent: values that pass are left alone.
///
/// Returns how many purged values classified secret-shaped (the
/// redacted row cells included), for the boot prune's honest note
/// (`announce_boot_prune`); an unparseable non-secret purge stays
/// silent, as it always has.
pub fn prune_unparsed_public_keys() -> usize {
    let Some(storage) = storage() else {
        return 0;
    };
    let mut purged_secret_shaped = 0usize;
    let named_prefix = format!("{PREFIX}:");
    // The credential sweep (the structural exclusion's mirror): a
    // stored key under a never-stored credential field's name is a
    // leftover to purge, and it counts for the boot note (the values
    // are credential material, secret-shaped by the page's own
    // rendering).
    for name in NEVER_STORED_IDS {
        let key = format!("{PREFIX}:{name}");
        if storage.get_item(&key).ok().flatten().is_some() && storage.remove_item(&key).is_ok() {
            purged_secret_shaped += 1;
        }
    }
    for key in saved_keys() {
        let Some(id) = key.strip_prefix(&named_prefix) else {
            continue;
        };
        let Some(field) = FIELDS.iter().find(|field| field.id == id) else {
            continue;
        };
        match field.control {
            Control::Destination => {
                if let Ok(Some(stored)) = storage.get_item(&key)
                    && !anvil_wasm::network::destination_url_shape(&stored)
                {
                    storage.remove_item(&key).ok();
                }
            }
            Control::PublicKey(shape) => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                if !parses_public_somewhere(&stored, shape) {
                    if anvil_wasm::key::is_secret_shaped_key(&stored) {
                        purged_secret_shaped += 1;
                    }
                    storage.remove_item(&key).ok();
                }
            }
            Control::Rows(spec) => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                let Some(pruned) = crate::rows::pruned_raw(&stored, spec) else {
                    continue;
                };
                // The redaction's purged secret cells count for the
                // boot note (the count is reported, never the values).
                purged_secret_shaped += crate::rows::purged_secret_cell_count(&stored, spec);
                // An empty pruned raw means the group holds no
                // content: the key goes, like the save path prunes it.
                if pruned.is_empty() {
                    storage.remove_item(&key).ok();
                } else {
                    storage.set_item(&key, &pruned).ok();
                }
            }
            Control::VerifyData => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                if anvil_wasm::key::is_secret_shaped_key(&stored) {
                    purged_secret_shaped += 1;
                    storage.remove_item(&key).ok();
                }
            }
            Control::TxLoad => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                if !tx_load_parses_public(&stored) {
                    if anvil_wasm::key::is_secret_shaped_key(&stored) {
                        purged_secret_shaped += 1;
                    }
                    storage.remove_item(&key).ok();
                }
            }
            Control::TxLoadDraft => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                if !tx_load_box_parses_public(&stored) {
                    if anvil_wasm::key::is_secret_shaped_key(&stored) {
                        purged_secret_shaped += 1;
                    }
                    storage.remove_item(&key).ok();
                }
            }
            Control::TxLoadSource => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                // The source is the engine's canonical PSBT copy: it
                // must parse back as a PSBT (never secret-shaped
                // material) or the draft is a phantom.
                if !tx_load_source_parses_public(&stored) {
                    storage.remove_item(&key).ok();
                }
            }
            // The choice's gate: a stored radio outside the
            // shipped set prunes (the restore would refuse it too).
            Control::Choice(_) => {
                let Ok(Some(stored)) = storage.get_item(&key) else {
                    continue;
                };
                if !method_choice_known(&stored) {
                    storage.remove_item(&key).ok();
                }
            }
            Control::Value | Control::LoadNotice => continue,
        }
    }
    // The LEGACY loader key (the pre-evidence builds stored the load
    // box's raw paste under the visible box's id): the same
    // transaction-decode gate sweeps it at boot -- a WIF pasted there
    // never persists, on any build.
    let legacy_load_key = format!("{PREFIX}:tx-load-hex");
    if let Ok(Some(stored)) = storage.get_item(&legacy_load_key)
        && !tx_load_box_parses_public(&stored)
    {
        if anvil_wasm::key::is_secret_shaped_key(&stored) {
            purged_secret_shaped += 1;
        }
        storage.remove_item(&legacy_load_key).ok();
    }
    purged_secret_shaped
}

/// The boot prune's note text, computed pure for the native test:
/// `None` renders nothing (zero purged -- no note), `Some` is the
/// one honest line: how many stored values the prune purged and
/// that they were secret-shaped, never the values themselves.
fn boot_prune_note(purged_secret_shaped: usize) -> Option<String> {
    if purged_secret_shaped == 0 {
        return None;
    }
    let noun = if purged_secret_shaped == 1 {
        "draft"
    } else {
        "drafts"
    };
    Some(format!(
        "Removed {purged_secret_shaped} saved {noun} at boot: secret-shaped key material is never kept or restored."
    ))
}

/// The boot prune's honest note (the round-23 finding): the one
/// non-blocking line where the other boot notes render (the
/// profile-note strip under the header), naming how many stored
/// values were purged and that they were secret-shaped. Zero purged
/// renders nothing.
pub fn announce_boot_prune(doc: &Document, purged_secret_shaped: usize) {
    let Some(line) = boot_prune_note(purged_secret_shaped) else {
        return;
    };
    let note = element::<web_sys::HtmlElement>(doc, "profile-note");
    note.set_class_name(&format!("profile-note {}", Severity::Info.strip_classes()));
    note.set_text_content(Some(&line));
    note.set_hidden(false);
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
    for (position, field) in FIELDS.iter().enumerate() {
        let key = format!("{PREFIX}:{}", field.id);
        let value = field_value(doc, field);
        let default = DEFAULTS.with(|defaults| {
            defaults
                .borrow()
                .get(position)
                .cloned()
                // The table and the captured defaults are built from
                // the same FIELDS walk at init; a mismatch is a
                // broken init, not a field to skip.
                .expect("the defaults were captured at init for every field")
        });
        // The parse boundary (the round-19 fix): a public-key field's
        // value persists only when it parsed as public key material.
        let parsed_public = match field.control {
            Control::PublicKey(shape) => parses_as_public(&value, shape, current_profile(doc)),
            Control::VerifyData => verify_data_parses_public(
                &value,
                &read_value(doc, "verify-kind"),
                current_profile(doc),
            ),
            Control::TxLoad => tx_load_parses_public(&value),
            Control::TxLoadDraft => tx_load_box_parses_public(&value),
            Control::TxLoadSource => tx_load_source_parses_public(&value),
            Control::Destination => anvil_wasm::network::destination_url_shape(&value),
            Control::Value | Control::Choice(_) | Control::LoadNotice | Control::Rows(_) => true,
        };
        let stored = if parsed_public {
            stored_value(value, &default)
        } else {
            // Prune, don't just skip: a private-shaped or unparseable
            // paste must not linger as a phantom draft any more than
            // a cleared field would.
            None
        };
        match stored {
            Some(value) => storage.set_item(&key, &value).ok(),
            // Prune, don't just skip: a value cleared back to its
            // default must not linger as a phantom draft.
            None => storage.remove_item(&key).ok(),
        };
    }
    // A draft-changing write while a profile-switch gate is pending
    // refreshes the gate's count live (the round-15 finding): the
    // count reads THIS write, and every draft-changing path persists
    // through here, so the gate can never show a stale inventory.
    crate::nav::refresh_pending_gate(doc);
}

/// One field's current value: the control's text, the load note's
/// visible text, or the row group's encoding.
fn field_value(doc: &Document, field: &Field) -> String {
    match field.control {
        Control::Destination
        | Control::Value
        | Control::PublicKey(_)
        | Control::VerifyData
        | Control::TxLoad
        | Control::TxLoadDraft
        | Control::TxLoadSource => read_value(doc, field.id),
        // The choice's value: the checked radio's id from the
        // group's known set. Nothing checked (or a radio outside
        // the set, which the shipped markup cannot produce) reads
        // empty, and the save prunes the key.
        Control::Choice(radios) => radios
            .iter()
            .find(|id| element::<HtmlInputElement>(doc, id).checked())
            .map(|id| id.to_string())
            .unwrap_or_default(),
        Control::LoadNotice => {
            let note = element::<web_sys::HtmlElement>(doc, field.id);
            // Only the success note persists (a refusal's note dies
            // with the reload): the class set is the one composition
            // the load path writes from the severity mapping.
            if note.hidden() || note.class_name() != load_note_success_classes() {
                String::new()
            } else {
                note.text_content().unwrap_or_default()
            }
        }
        Control::Rows(spec) => crate::rows::encode(doc, spec),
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
            Control::Value
            | Control::PublicKey(_)
            | Control::VerifyData
            | Control::TxLoad
            | Control::TxLoadDraft
            | Control::TxLoadSource => set_value(doc, field.id, &raw),
            Control::Destination => {
                if anvil_wasm::network::destination_url_shape(&raw) {
                    set_value(doc, field.id, &raw);
                }
            }
            // The choice: a known radio id restores (the change
            // dispatches so the pages' own listeners follow the
            // panels); anything else prunes and the markup default
            // stands.
            Control::Choice(radios) => {
                if radios.contains(&raw.as_str()) {
                    let radio = element::<HtmlInputElement>(doc, &raw);
                    radio.set_checked(true);
                    let init = web_sys::EventInit::new();
                    init.set_bubbles(true);
                    let event = web_sys::Event::new_with_event_init_dict("change", &init)
                        .expect("a bubbling event builds");
                    radio.dispatch_event(&event).ok();
                } else {
                    storage.remove_item(&key).ok();
                }
            }
            Control::LoadNotice => {
                let note = element::<web_sys::HtmlElement>(doc, field.id);
                // The stored note is the success verdict by
                // construction (only a success note persists): the
                // class set re-applies from the same composition, so
                // the tile survives the reload too.
                note.set_class_name(&load_note_success_classes());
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
            // The choice rewinds to the markup default (the first
            // radio); the panels resync without an event in
            // reset_artifacts.
            Control::Choice(radios) => {
                if let Some(default) = radios.first() {
                    element::<HtmlInputElement>(doc, default).set_checked(true);
                }
            }
            Control::Value
            | Control::PublicKey(_)
            | Control::VerifyData
            | Control::TxLoad
            | Control::TxLoadDraft
            | Control::TxLoadSource
            | Control::Destination => set_value(doc, field.id, &read_value(doc, field.id)),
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
            && key != SEED_TAB_KEY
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

/// Clears every key this app owns (the versioned prefix): the
/// footer control's whole promise. After this, a reload starts from
/// the teaching empty states with the default profile. Returns the
/// number of keys removed.
pub fn clear_saved() -> usize {
    let Some(storage) = storage() else {
        return 0;
    };
    // Collect first, then remove: indices shift as entries go.
    let keys: Vec<String> = (0..storage.length().unwrap_or(0))
        .filter_map(|index| storage.key(index).ok().flatten())
        .filter(|key| key.starts_with(PREFIX))
        .collect();
    let mut removed = 0;
    for key in &keys {
        if storage.remove_item(key).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Every storage key this app owns (the versioned prefix), in
/// storage order. The Saved Data page's status is computed from this
/// in Rust (D-1-2): the page states whether there is anything to
/// clear before the clear control is touched. The collection is the
/// same loop `clear_saved` runs, minus the removal.
pub fn saved_keys() -> Vec<String> {
    let Some(storage) = storage() else {
        return Vec::new();
    };
    (0..storage.length().unwrap_or(0))
        .filter_map(|index| storage.key(index).ok().flatten())
        .filter(|key| key.starts_with(PREFIX))
        .collect()
}

/// One saved draft's user-facing identity: the page the control
/// lives on (as the navigation names it), the control's visible
/// label, and the storage key (the item's evidence detail).
pub struct DraftItem {
    pub page: String,
    pub label: String,
    pub key: String,
}

/// The group for a stored key this version's table does not name:
/// the clear erases every key the app owns, so the status must name
/// it too, even unnamed.
const OTHER_PAGE: &str = "Other";

/// The saved drafts as user-facing items, in table order: every
/// stored table key with the page and label the user sees, then any
/// other stored key (an older schema's leftover), which the clear
/// still erases and the status therefore still shows. The chain
/// profile's own key is never a draft (D-2-2): it is the header's
/// always-visible setting, clearing resets it to the default instead
/// of erasing it, and the Saved Data status counts what clearing
/// erases for good.
pub fn draft_items(doc: &Document) -> Vec<DraftItem> {
    let keys = saved_keys();
    let mut items = Vec::new();
    for field in FIELDS {
        let key = format!("{PREFIX}:{}", field.id);
        if !keys.contains(&key) {
            continue;
        }
        // A read-only notice is a status, not a draft (the round-11
        // finding: the "Loaded transaction note" inflated the count):
        // its key is kept for the restore, but it is nothing the user
        // entered, so it is neither counted nor listed. A row group
        // whose every cell is empty is no draft either: the save path
        // prunes such keys, and a stale separator-only key from an
        // older session reads as absent here.
        match field.control {
            Control::LoadNotice => continue,
            // A radio choice is a preference, not entered content:
            // it persists for the restore but is nothing the user
            // typed, so it is neither counted nor listed.
            Control::Choice(_) => continue,
            Control::Rows(_) => {
                let stored = storage()
                    .and_then(|storage| storage.get_item(&key).ok().flatten())
                    .unwrap_or_default();
                if !crate::rows::raw_holds_content(&stored) {
                    continue;
                }
            }
            Control::Destination
            | Control::Value
            | Control::PublicKey(_)
            | Control::VerifyData
            | Control::TxLoad
            | Control::TxLoadDraft
            | Control::TxLoadSource => (),
        }
        items.push(DraftItem {
            page: page_of(doc, field.id),
            label: label_of(doc, field.id),
            key,
        });
    }
    for key in keys {
        if key == PROFILE_KEY || key == SEED_TAB_KEY || key == RATE_CHOICE_KEY {
            continue;
        }
        let named = FIELDS
            .iter()
            .any(|field| key == format!("{PREFIX}:{}", field.id));
        if named {
            continue;
        }
        let prefix = format!("{PREFIX}:");
        items.push(DraftItem {
            page: OTHER_PAGE.to_string(),
            label: key.strip_prefix(&prefix).unwrap_or(&key).to_string(),
            key,
        });
    }
    items
}

/// A control's visible label, read from the DOM the user sees: a
/// value control's `.field-name` span, or a row group's `legend`'s
/// own text (the Inputs legend carries a status span and a button
/// inside it, which are not the label). The raw id is the fallback,
/// so an item is never nameless.
fn label_of(doc: &Document, id: &str) -> String {
    let Some(node) = doc.get_element_by_id(id) else {
        return id.to_string();
    };
    if let Some(name) = node
        .closest("label.field")
        .ok()
        .flatten()
        .and_then(|field| field.query_selector(".field-name").ok().flatten())
    {
        let trimmed = name.text_content().unwrap_or_default().trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    if let Some(legend) = node
        .closest("fieldset")
        .ok()
        .flatten()
        .and_then(|fieldset| fieldset.query_selector("legend").ok().flatten())
    {
        // The legend's own text: its text nodes only, skipping the
        // status span and the toggle button nested in the Inputs
        // legend.
        let mut text = String::new();
        let mut child = legend.first_child();
        while let Some(node) = child {
            if node.node_type() == web_sys::Node::TEXT_NODE
                && let Some(piece) = node.text_content()
            {
                text.push_str(&piece);
            }
            child = node.next_sibling();
        }
        let trimmed = text.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    id.to_string()
}

/// The page a control belongs to, as the navigation names it: the
/// control's page section id maps to the nav button's own text.
fn page_of(doc: &Document, id: &str) -> String {
    let page = doc
        .get_element_by_id(id)
        .and_then(|node| node.closest("section.page").ok().flatten())
        .and_then(|section| section.get_attribute("id"))
        .and_then(|section_id| section_id.strip_prefix("page-").map(str::to_string));
    match page {
        Some(page) => doc
            .get_element_by_id(&format!("nav-{page}"))
            .and_then(|nav| nav.text_content())
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| OTHER_PAGE.to_string()),
        None => OTHER_PAGE.to_string(),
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
    use super::{
        FILL_METHOD_RADIOS, PublicKeyShape, Severity, method_choice_known, parses_as_public,
        parses_public_somewhere,
    };
    use anvil_chain::ChainProfile;
    use rstest::rstest;

    /// The published BIP 32 test vector 1 (seed 000102...0f): the
    /// master xprv and the m/0'/1/2' chain key with its ext-pub twin
    /// -- the same pins the engine's suites and the e2e driver carry.
    /// The testnet xprv twin is the published vector's testnet form,
    /// already pinned in anvil-wasm/tests/xkey.rs.
    const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    const V1_CHAIN_XPRV: &str = "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM";
    const V1_CHAIN_XPUB: &str = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5";
    const V1_TESTNET_TPRV: &str = "tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m";
    /// The structural secret exclusion, pinned: every
    /// password-style input's id is absent from the persistence
    /// table. The table is the whole surface (the save/restore loops
    /// touch nothing else), so this IS the D-1-6 promise.
    #[test]
    fn the_persistence_table_has_no_secret_field() {
        const SECRET_IDS: [&str; 22] = [
            "open-wif",
            "sign-wif",
            "verify-data-secret",
            // The Broadcast page's node credential pair: session-only
            // by the owner's doctrine (the credentials ride only
            // inside the request to the destination).
            "broadcast-user",
            "broadcast-password",
            // Seed tools' secrets: the one words field (the
            // generate and the import fill it), the passphrase pair,
            // the derived xprv, the hex paste (user randomness), the
            // entropy reveal pair, the BIP 39 seed hex, the root key
            // pair, the encoding card's private half, the
            // derivation's account encoding, the per-address WIFs,
            // and the BIP 85 child output.
            "seed-import-words",
            "seed-passphrase",
            "seed-xprv",
            "seed-hex-paste",
            "seed-entropy-hex",
            "seed-supplemental-hex",
            "seed-seedhex",
            "seed-root-xprv",
            "seed-encode-priv",
            "seed-account-enc-priv",
            "seed-bip85-output",
            // New Address's extended-key secrets: the pasted xprv
            // (the field holds either kind, so it is excluded as a
            // whole) and the derived child xprv.
            "new-xprv",
            "xkey-child-xprv",
            // The Sign page's session carry (the derived-key handoff,
            // round-21): the carried leaf xprv is secret material and
            // the carry is session-only by construction.
            "sign-carry-xprv",
            "sign-carry-path",
            "sign-carry-address",
            "sign-carry-profile",
        ];
        for secret in SECRET_IDS {
            assert!(
                !super::FIELDS.iter().any(|field| field.id == secret),
                "a secret field reached the persistence table: {secret}"
            );
        }
        // And the table is exactly the declared surface: no entry
        // may sneak in under a different name for the same control.
        assert!(!super::FIELDS.iter().any(|field| {
            field.id.contains("wif")
                || field.id.contains("secret")
                || field.id.contains("passphrase")
                || field.id.contains("xprv")
                || field.id.contains("new-xkey")
                || field.id.contains("seed-word-")
                || field.id.contains("seed-import")
                || field.id.contains("seed-hex")
                || field.id.contains("entropy-hex")
                || field.id.contains("supplemental")
                || field.id.contains("seedhex")
                || field.id.contains("-priv")
                || field.id.contains("bip85-output")
                || field.id.contains("broadcast-password")
                || field.id.contains("broadcast-user")
        }));
        // The tab preference is a stored key of its own: it never
        // appears in the field table either (the panel ids are
        // markup, not field ids).
        for panel in super::SEED_TAB_IDS {
            assert!(
                !super::FIELDS.iter().any(|field| field.id == panel),
                "a panel id reached the persistence table: {panel}"
            );
        }
    }

    /// The default-value prune (the inventory's granularity): a
    /// field's untouched or emptied state earns NO stored key, user
    /// content does.
    #[test]
    fn a_default_value_prunes_its_key() {
        assert_eq!(super::stored_value(String::new(), ""), None);
        assert_eq!(super::stored_value("2".to_string(), "2"), None);
        assert_eq!(
            super::stored_value("37".to_string(), "1"),
            Some("37".to_string())
        );
    }

    /// The parse boundary (the round-19 secret-persistence fix),
    /// pinned where the persistence decision lives: the xpub field
    /// stores ONLY a value that parsed as the extended PUBLIC kind.
    /// An xprv pasted into the xpub field (the published pair's
    /// common mistake) is the private kind and never stores, and
    /// neither does unparseable text.
    #[rstest]
    #[case::a_valid_xpub_stores(V1_CHAIN_XPUB, true)]
    #[case::the_master_xprv_never_stores(V1_XPRV, false)]
    #[case::a_deeper_xprv_never_stores(V1_CHAIN_XPRV, false)]
    #[case::garbage_never_stores("not-a-key", false)]
    #[case::an_empty_value_never_stores("", false)]
    fn the_xpub_gate_stores_only_a_parsed_public_kind(#[case] value: &str, #[case] want: bool) {
        assert_eq!(
            parses_as_public(value, PublicKeyShape::XPub, Some(ChainProfile::Mainnet)),
            want,
            "the xpub gate's decision for {value:.24}..."
        );
    }

    /// The save-time parse is the header select's profile; a profile
    /// that cannot parse vouches for nothing, so the draft does not
    /// persist that round.
    #[test]
    fn an_unparseable_profile_stores_no_xpub() {
        assert!(!parses_as_public(V1_CHAIN_XPUB, PublicKeyShape::XPub, None));
    }

    /// The hex public key field's gate: the engine's pubkey parse
    /// accepts the compressed and the uncompressed form (the secp256k1
    /// generator point, the published canon) and refuses every
    /// secret-shaped paste -- a WIF (the canonical secret-key-1 WIF)
    /// and an xprv are base58, a sentinel is neither.
    #[rstest]
    #[case::the_compressed_generator_stores(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        true
    )]
    #[case::the_uncompressed_generator_stores(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        true
    )]
    #[case::a_wif_never_stores("KwDiBf89QgGbjEhKnhXJuH7LrciVNoZ8ougjzVGit7ZyCCQ6Yco2", false)]
    #[case::an_xprv_never_stores(V1_XPRV, false)]
    #[case::a_sentinel_never_stores("private-sentinel", false)]
    fn the_pubkey_hex_gate_stores_only_a_parsed_pubkey(#[case] value: &str, #[case] want: bool) {
        assert_eq!(
            parses_as_public(
                value,
                PublicKeyShape::PubkeyHex,
                Some(ChainProfile::Mainnet)
            ),
            want,
            "the pubkey hex gate's decision for {value:.24}..."
        );
    }

    /// The boot prune's keep predicate: a stored draft survives only
    /// when it parses as public key material under SOME shipped
    /// profile -- a testnet xpub (the engine-derived child of the
    /// published testnet vector) is kept, while an xprv of either
    /// chain and garbage are purged.
    #[test]
    fn the_boot_prune_keeps_only_public_material() {
        // The testnet twin's child xpub, derived through the engine's
        // own seam (the same provenance anvil-wasm/tests/xkey.rs pins).
        let testnet_child = anvil_wasm::key::xkey_derive_typed(
            V1_TESTNET_TPRV,
            "2",
            ChainProfile::Testnet3,
            anvil_wasm::key::XkeyAddressKind::P2wpkh,
            0,
            1,
        )
        .expect("the published testnet vector derives")
        .child_xpub;
        assert!(testnet_child.starts_with("tpub"));

        assert!(parses_public_somewhere(V1_CHAIN_XPUB, PublicKeyShape::XPub));
        assert!(parses_public_somewhere(
            &testnet_child,
            PublicKeyShape::XPub
        ));
        assert!(!parses_public_somewhere(V1_XPRV, PublicKeyShape::XPub));
        assert!(!parses_public_somewhere(
            V1_CHAIN_XPRV,
            PublicKeyShape::XPub
        ));
        assert!(!parses_public_somewhere(
            V1_TESTNET_TPRV,
            PublicKeyShape::XPub
        ));
        assert!(!parses_public_somewhere("garbage", PublicKeyShape::XPub));

        assert!(parses_public_somewhere(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            PublicKeyShape::PubkeyHex
        ));
        assert!(!parses_public_somewhere(V1_XPRV, PublicKeyShape::PubkeyHex));
    }

    /// The parse boundary's table shape: the gated fields are
    /// EXACTLY the New Address page's two entry fields. A new
    /// key-shaped field must join them deliberately -- landing one as
    /// a plain Value would persist raw pastes, which the round-19
    /// fix exists to make unreachable.
    #[test]
    fn key_shaped_fields_are_parse_gated() {
        let gated: Vec<&str> = super::FIELDS
            .iter()
            .filter_map(|field| match field.control {
                super::Control::PublicKey(_) => Some(field.id),
                super::Control::Destination
                | super::Control::Value
                | super::Control::VerifyData
                | super::Control::TxLoad
                | super::Control::TxLoadDraft
                | super::Control::TxLoadSource
                | super::Control::LoadNotice
                | super::Control::Choice(_)
                | super::Control::Rows(_) => None,
            })
            .collect();
        assert_eq!(gated, ["new-pubkey", "new-xpub"]);
    }

    /// The kind-aware gate's table shape (the round-21 fix): EXACTLY
    /// the Verify page's Data field rides the kind select's parse.
    #[test]
    fn the_verify_data_field_is_the_kind_gated_one() {
        let gated: Vec<&str> = super::FIELDS
            .iter()
            .filter_map(|field| match field.control {
                super::Control::VerifyData => Some(field.id),
                super::Control::Destination
                | super::Control::Value
                | super::Control::PublicKey(_)
                | super::Control::TxLoad
                | super::Control::TxLoadDraft
                | super::Control::TxLoadSource
                | super::Control::LoadNotice
                | super::Control::Choice(_)
                | super::Control::Rows(_) => None,
            })
            .collect();
        assert_eq!(gated, ["verify-data"]);
    }

    /// The tx loader's parse-gated table shape (the round-23 fix):
    /// EXACTLY the Create/Edit Transaction raw loader's draft rides
    /// the transaction decode. A new artifact-shaped field whose
    /// draft could carry a pasted secret must join this variant
    /// deliberately -- landing one as a plain Value would persist
    /// raw pastes, which this fix exists to make unreachable.
    #[test]
    fn the_tx_loader_field_is_the_parse_gated_one() {
        let gated: Vec<&str> = super::FIELDS
            .iter()
            .filter_map(|field| match field.control {
                super::Control::TxLoad
                | super::Control::TxLoadDraft
                | super::Control::TxLoadSource => Some(field.id),
                super::Control::Destination
                | super::Control::Value
                | super::Control::PublicKey(_)
                | super::Control::VerifyData
                | super::Control::LoadNotice
                | super::Control::Choice(_)
                | super::Control::Rows(_) => None,
            })
            .collect();
        assert_eq!(gated, ["tx-load-hex", "tx-load-evidence", "tx-load-psbt"]);
    }

    /// The PSBT-source gate's behavior (the export round trip's
    /// persistence): the engine's canonical PSBT copy is the ONLY
    /// text the field keeps -- a raw transaction's hex, junk, and
    /// secret-shaped pastes all store nothing.
    #[test]
    fn the_tx_load_source_gate_keeps_only_canonical_psbt() {
        let view = anvil_wasm::build::build_tx_typed(&anvil_wasm::build::BuildArgs {
            inputs: vec![anvil_wasm::build::InputRow {
                previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
                previous_vout: 0,
                value_sats: 2_000,
                script_pubkey_hex: "001479091972186c449eb1ded22b78e40d009bdf0089".into(),
                script_sig_hex: String::new(),
                witness_items: Vec::new(),
                sequence: 0xffffffff,
            }],
            outputs: vec![anvil_wasm::build::OutputRow {
                value_sats: 1_000,
                destination: anvil_wasm::build::DestinationSpec::Address {
                    address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into(),
                },
            }],
            version: 2,
            locktime: 0,
            profile_id: "Mainnet".into(),
        })
        .expect("the minimal build");
        let canonical = anvil_wasm::build::unsigned_tx_psbt_base64(&view.unsigned_tx_hex)
            .expect("the creator form wraps");
        assert!(super::tx_load_source_parses_public(&canonical));
        assert!(!super::tx_load_source_parses_public(&view.unsigned_tx_hex));
        assert!(!super::tx_load_source_parses_public("not a psbt"));
        assert!(!super::tx_load_source_parses_public(V1_XPRV));
    }

    /// The load BOX's gate (the either-form paste): a raw
    /// transaction's hex and a PSBT's base64 both store; a PSBT's
    /// HEX-WIRE form ("70736274ff...") must store too -- the loader
    /// accepts it (the psbt_shape check) and the gate refused only
    /// base64, which silently dropped the paste the reload was to
    /// keep.
    #[test]
    fn the_tx_load_box_gate_accepts_both_psbts_and_the_raw_hex() {
        let view = anvil_wasm::build::build_tx_typed(&anvil_wasm::build::BuildArgs {
            inputs: vec![anvil_wasm::build::InputRow {
                previous_txid: "1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
                previous_vout: 0,
                value_sats: 2_000,
                script_pubkey_hex: "001479091972186c449eb1ded22b78e40d009bdf0089".into(),
                script_sig_hex: String::new(),
                witness_items: Vec::new(),
                sequence: 0xffffffff,
            }],
            outputs: vec![anvil_wasm::build::OutputRow {
                value_sats: 1_000,
                destination: anvil_wasm::build::DestinationSpec::Address {
                    address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into(),
                },
            }],
            version: 2,
            locktime: 0,
            profile_id: "Mainnet".into(),
        })
        .expect("the minimal build");
        // The raw transaction's hex: the first branch.
        assert!(super::tx_load_box_parses_public(&view.unsigned_tx_hex));
        // The PSBT's base64: the second branch's base64 half.
        let psbt_base64 = anvil_wasm::build::unsigned_tx_psbt_base64(&view.unsigned_tx_hex)
            .expect("the creator form wraps");
        assert!(super::tx_load_box_parses_public(&psbt_base64));
        // The PSBT's hex-wire form: the loader accepts it; the gate
        // must too.
        let psbt_hex = "70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff01905f0100000000000151000000000001010aa08601000000000001510000";
        assert!(super::tx_load_box_parses_public(psbt_hex));
        // The refusals stand.
        assert!(!super::tx_load_box_parses_public("not a psbt"));
        assert!(!super::tx_load_box_parses_public(V1_XPRV));
    }

    /// The load note's success class set, pinned where the
    /// persistence decision lives: the verdict surface (the green
    /// tile), and the ONE composition both the load path's write and
    /// the save gate's recognition use. Guards the class-name
    /// regression class: a drift between the two sides would store
    /// or restore nothing, silently.
    #[test]
    fn the_load_note_success_class_is_the_surface_both_sides_share() {
        assert_eq!(
            super::load_note_success_classes(),
            "load-note sev-surface sev-success",
        );
        assert_eq!(
            super::load_note_success_classes(),
            format!("load-note {}", Severity::Success.surface_classes()),
        );
    }

    /// The tx loader's parse boundary (the round-23 fix), pinned
    /// where the persistence decision lives: the draft stores ONLY
    /// when it decodes as a transaction, and every secret shape --
    /// a WIF, an xprv, a mnemonic -- is refused ahead of the decode,
    /// whatever it looks like. (The classifier covers each shape;
    /// the gate re-asserts the classes against the decoder.)
    #[rstest]
    #[case::a_transaction_stores(
        "020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220000000000ffffffff01e803000000000000015100000000",
        true
    )]
    #[case::a_wif_never_stores("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn", false)]
    #[case::an_xprv_never_stores(V1_XPRV, false)]
    #[case::a_mnemonic_never_stores(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        false
    )]
    #[case::a_partial_paste_never_stores("0200000002", false)]
    #[case::junk_never_stores("zz-not-hex", false)]
    #[case::an_empty_value_never_stores("", false)]
    fn the_tx_loader_gate_stores_only_a_decoded_transaction(
        #[case] value: &str,
        #[case] want: bool,
    ) {
        assert_eq!(
            super::tx_load_parses_public(value),
            want,
            "the tx loader gate's decision for {value:.24}..."
        );
    }

    /// The boot note's text (the round-23 finding): zero purged
    /// renders nothing; one and many name the count once, own the
    /// secret-shaped naming, and never echo a value.
    #[test]
    fn the_boot_prune_note_names_the_count_and_never_the_values() {
        assert_eq!(super::boot_prune_note(0), None);
        let one = super::boot_prune_note(1).expect("one purge notes");
        assert!(one.contains("Removed 1 saved draft at boot"), "note: {one}");
        assert!(one.contains("secret-shaped"), "note: {one}");
        let many = super::boot_prune_note(3).expect("three purges note");
        assert!(
            many.contains("Removed 3 saved drafts at boot"),
            "note: {many}"
        );
        // The value itself never rides: the canonical secret-key-1
        // WIF appears in no note text at any count.
        for count in [1, 2, 5] {
            let note = super::boot_prune_note(count).expect("a purge notes");
            assert!(!note.contains("KwDiBf89"), "note echoes a value: {note}");
        }
    }

    /// The Verify Data field's kind-aware gate (the round-21 fix),
    /// pinned where the persistence decision lives: the kind decides
    /// the parse the value must pass, the secret kind (WIF) stores
    /// nothing, and a secret-shaped value is refused under EVERY kind
    /// -- whatever the switch order that produced it.
    ///
    /// The fixture transaction is the driver's committed Coinbin
    /// capture's shape (a 2-input, 1-output spend, valid hex); the
    /// WIF is the canonical secret-key-1 mainnet WIF.
    #[rstest]
    #[case::a_transaction_under_the_transaction_kind(
        "020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220000000000ffffffff01e803000000000000015100000000",
        "Transaction",
        true
    )]
    #[case::the_same_hex_under_the_wif_kind_stores_nothing(
        "020000000211111111111111111111111111111111111111111111111111111111111111110000000000ffffffff22222222222222222222222222222222222222222222222222222222222222220000000000ffffffff01e803000000000000015100000000",
        "WIF",
        false
    )]
    #[case::a_wif_under_the_transaction_kind_never_stores(
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        "Transaction",
        false
    )]
    #[case::a_wif_under_the_pubkey_kind_never_stores(
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        "Public key",
        false
    )]
    #[case::a_wif_under_the_address_kind_never_stores(
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        "Address",
        false
    )]
    #[case::an_xprv_under_the_transaction_kind_never_stores(V1_XPRV, "Transaction", false)]
    #[case::the_phrase_under_the_redeem_script_kind_never_stores(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "Redeem script",
        false
    )]
    #[case::a_pubkey_under_the_pubkey_kind_stores(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "Public key",
        true
    )]
    #[case::an_address_under_the_address_kind_stores(
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        "Address",
        true
    )]
    #[case::a_script_under_the_redeem_script_kind_stores("51", "Redeem script", true)]
    #[case::garbage_under_the_transaction_kind_never_stores("zz-not-hex", "Transaction", false)]
    #[case::an_unknown_kind_refuses("51", "Mnemonic", false)]
    fn the_verify_data_gate_is_kind_aware(
        #[case] value: &str,
        #[case] kind: &str,
        #[case] want: bool,
    ) {
        assert_eq!(
            super::verify_data_parses_public(value, kind, Some(ChainProfile::Mainnet)),
            want,
            "the verify-data gate's decision for {value:.24}... under {kind}"
        );
    }

    /// An unparseable profile vouches for nothing, like the xpub
    /// gate's: an address-shaped draft does not persist on a round
    /// where the header select cannot parse.
    #[test]
    fn an_unparseable_profile_stores_no_verify_data_address() {
        assert!(!super::verify_data_parses_public(
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            "Address",
            None
        ));
    }

    /// The row-cell gate's scope (the round-20 fix), pinned: exactly
    /// the multisig participants' rows gate their cells; the
    /// transaction input/output rows and the trace stack accept
    /// hex/number/script text by design (txids, sat counts, byte
    /// vectors -- nothing key-shaped), so they stay ungated. The
    /// registry must also name EVERY row group, so the scope's
    /// enumeration cannot drift when a group joins.
    #[test]
    fn the_row_cell_gate_covers_only_the_multisig_keys() {
        for spec in super::row_groups() {
            let gated = match spec.cell_gate {
                crate::rows::CellGate::None => false,
                crate::rows::CellGate::PubkeyHex => true,
            };
            assert_eq!(
                gated,
                spec.rows_id == "multisig-key-rows",
                "the cell gate's scope: {}",
                spec.rows_id
            );
        }
        let ids: Vec<&str> = super::row_groups()
            .iter()
            .map(|spec| spec.rows_id)
            .collect();
        assert_eq!(
            ids,
            [
                "multisig-key-rows",
                "tx-input-rows",
                "tx-output-rows",
                "trace-stack-rows"
            ]
        );
    }

    /// The row-reordering persistence contract: the draft is ONE key
    /// per group (the group's rows id -- a move remaps the VALUE's
    /// row order, it adds no per-row keys), and the decode the
    /// restore runs reproduces the reordered rows exactly -- every
    /// cell riding its row, invalid partial text included. The raw
    /// here is what a move's save leaves under `anvil-ui-1:tx-output-rows`
    /// after the swap of two Address outputs.
    #[test]
    fn the_moved_rows_restore_in_their_new_order_under_the_same_key() {
        // Before the move the key held output 0's row then output 1's row;
        // the move saved the same key with the rows exchanged (record
        // order is the encoding's row order, FIELD_SEP the cells).
        let after = "2B\u{1f}2000\u{1e}1A\u{1f}1000";
        assert_eq!(
            crate::rows::decode(after),
            vec![
                vec!["2B".to_string(), "2000".to_string()],
                vec!["1A".to_string(), "1000".to_string()],
            ]
        );
        // A three-row move: the middle row moved down, its invalid
        // partial destination (typed, not yet a valid address) riding
        // along untouched -- the reload must reproduce it EXACTLY.
        let partial = "1B\u{1f}1000\u{1e}2Cpartial\u{1f}20\u{1e}3D\u{1f}3000";
        assert_eq!(
            crate::rows::decode(partial)
                .iter()
                .map(|row| row.join("|"))
                .collect::<Vec<_>>()
                .join(","),
            "1B|1000,2Cpartial|20,3D|3000"
        );
        // The key's identity is the group's id, not a row position:
        // both tx groups' stored drafts live under the SAME keys the
        // boot restore reads.
        let ids: Vec<&str> = super::row_groups()
            .iter()
            .map(|spec| spec.rows_id)
            .collect();
        assert!(ids.contains(&"tx-output-rows") && ids.contains(&"tx-input-rows"));
    }

    /// The fill-method choice's gate (the parse boundary this
    /// table's choices share): only the two shipped radio ids
    /// store or restore; anything else (a stale key from older
    /// markup, a hand-edited storage value, a removed method's
    /// stored choice) prunes and the markup default (Explorer)
    /// stands.
    #[rstest]
    #[case("tx-fill-method-fetch", true)]
    #[case("tx-fill-method-paste", true)]
    #[case("tx-fill-method-electrum", false)]
    #[case("tx-fill-method-explorer", false)]
    #[case("tx-fill-method-nonsense", false)]
    #[case("", false)]
    #[case("anvil-ui-1:tx-fill-method-fetch", false)]
    fn the_method_choice_gate_keeps_only_shipped_radios(#[case] value: &str, #[case] known: bool) {
        assert_eq!(method_choice_known(value), known, "value: {value:?}");
    }

    /// The choice's table shape: one entry keyed by the radio
    /// group's name, carrying exactly the shipped radios, and the
    /// gate reads the same set (a radio added to the markup but not
    /// to this list would store but never restore).
    #[test]
    fn the_method_choice_rides_the_table() {
        let field = super::FIELDS
            .iter()
            .find(|field| field.id == "tx-fill-method")
            .expect("the fill method's choice rides the persistence table");
        let super::Control::Choice(radios) = &field.control else {
            panic!("the fill method's choice is a Choice control")
        };
        assert_eq!(*radios, FILL_METHOD_RADIOS);
        for radio in radios.iter() {
            assert!(method_choice_known(radio), "radio: {radio}");
        }
    }

    /// The rate choice's parse gate (the restore's boundary): the
    /// stored form is the chosen rate's MILLI figure in string form,
    /// and only a figure the rate door validates restores -- the
    /// floor, the cap, and the figures between; zero, above-the-cap,
    /// a display-form decimal, and every garbage shape are refused
    /// (the caller prunes them and the policy rate stands).
    #[rstest]
    #[case::the_custom_decimal_zero_one("100", Some(100))]
    #[case::the_policy_chip("3000", Some(3_000))]
    #[case::the_floor("1", Some(1))]
    #[case::the_cap("1000000", Some(1_000_000))]
    #[case::zero_is_refused("0", None)]
    #[case::above_the_cap_is_refused("1000001", None)]
    #[case::a_display_form_decimal_is_refused("0.1", None)]
    #[case::garbage_is_refused("garbage", None)]
    #[case::empty_is_refused("", None)]
    #[case::a_sign_is_refused("-5", None)]
    #[case::beyond_u64_is_refused("999999999999999999999999", None)]
    fn the_rate_choice_gate_keeps_only_valid_milli_figures(
        #[case] raw: &str,
        #[case] want: Option<u64>,
    ) {
        assert_eq!(super::parsed_rate_choice(raw), want, "raw: {raw:?}");
    }

    /// The stored form's round trip: every valid milli rate's save
    /// form (the figure's own string) parses back to the same rate,
    /// so a saved choice restores exactly.
    #[rstest]
    #[case(1)]
    #[case(100)]
    #[case(2_350)]
    #[case(3_000)]
    #[case(1_000_000)]
    fn the_rate_choice_save_form_round_trips(#[case] rate_milli: u64) {
        assert_eq!(
            super::parsed_rate_choice(&rate_milli.to_string()),
            Some(rate_milli)
        );
    }

    /// The rate choice's key: the versioned prefix's own namespace,
    /// pinned so a rename cannot orphan the restore silently (an
    /// old key would prune as unnamed and the choice would stop
    /// surviving reloads).
    #[test]
    fn the_rate_choice_key_is_the_versioned_pref() {
        assert_eq!(super::RATE_CHOICE_KEY, "anvil-ui-1:tx-rate-choice");
        assert!(super::RATE_CHOICE_KEY.starts_with(super::PREFIX));
    }
}
