//! The wasm export layer over the offline engine crates: the wasm UI's
//! ONLY engine seam, and the wasm counterpart of the CLI's command
//! layer (DESIGN.md D-1-4: every UI capability calls the same engine
//! path its CLI command uses).
//!
//! - Pure adaptor functions: plain Rust in, engine types and verdicts
//!   out. No session, no storage, no engine-owned network access (the
//!   engine never dials on its own). The ONE user-clicked exception
//!   is the browser's own fetch, which the explorer fetch (one GET)
//!   and the Broadcast page's two actions (the destination probe and
//!   the send) run through `web-sys`, always to a user-named endpoint
//!   and only on that click.
//! - Two doors per capability:
//!   - the typed door (`*_typed`): plain Rust types, used by the
//!     `anvil-ui` DOM wiring in-process and by the native tests;
//!   - the wasm door (`#[wasm_bindgen]`): one JsValue argument
//!     deserialized into the same typed args, the report serialized
//!     back with `serde-wasm-bindgen` -- for any JS host.
//! - Serialization choice (the pivot order offered serde-wasm-bindgen
//!   or JSON strings): serde-wasm-bindgen. It converts typed values
//!   straight to `JsValue` with integers kept exact (u64 sat amounts
//!   never become a float or a string), needs no second schema, and
//!   keeps the engine's serde types THE boundary types (DESIGN.md
//!   D-1-5). JSON strings would add a parse layer on both sides and a
//!   stringly-typed error surface for zero benefit.
//! - Reports for the UI carry the engine's own serde types where the
//!   engine has them (`anvil-core`, `anvil-psbt`, `anvil-keys`
//!   addresses) and small view types here where it does not (WIF,
//!   extended keys, script trace, analysis verdicts, signatures).
//!   Money in every view is integer satoshis (D-1-5).
//! - Secret hygiene: WIF/xprv inputs are handed straight to the
//!   engine's parse seams; nothing here splits, echoes, persists, or
//!   transmits them, and no rendered report carries secret bytes.

pub mod address;
pub mod analysis;
pub mod build;
pub mod doors;
pub mod error;
pub mod explorer;
pub mod key;
pub mod network;
pub mod profile;
pub mod psbt;
pub mod report;
pub mod script;
pub mod seed;
pub mod sighash;
pub mod sign;
pub mod support;
pub mod tx;

// The engine serde types the UI layer matches on, re-exported so the
// UI never depends on the engine crates directly (the export layer is
// the only seam).
pub use anvil_core::SignatureLayer;
pub use anvil_core::SignatureStatus;
pub use anvil_core::ValidityReport;
