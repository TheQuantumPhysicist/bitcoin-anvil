//! Shared boundary helpers: hex parsing, transaction re-parsing, and
//! the index conversions between the engine's `usize` and the
//! boundary's `u64` indexes.

use crate::error::WasmError;
use anvil_core::parse_tx;
use bitcoin::Transaction;
use bitcoin::hex::{DisplayHex, FromHex};

/// Widens an engine `usize` for a boundary field.
///
/// The conversion cannot fail on any platform this project builds for
/// (64-bit `usize`).
pub fn widen(n: usize) -> u64 {
    u64::try_from(n).expect("usize fits u64 on every supported platform")
}

/// Narrows a boundary index back to the engine's `usize`.
///
/// Fallible inverse of [`widen`]; a 64-bit index on a narrow platform
/// is a rejected input, never a silent truncation.
pub fn narrow(n: u64) -> Result<usize, WasmError> {
    usize::try_from(n)
        .map_err(|_| WasmError::msg(format!("index {n} exceeds this platform's index range")))
}

/// Parses hex into raw transaction bytes plus the parsed transaction.
///
/// Shared seam for every function that needs the transaction and its
/// exact bytes (the structure walk consumes both).
pub fn parse_raw(hex: &str) -> Result<(Transaction, Vec<u8>), WasmError> {
    let raw = Vec::from_hex(hex).map_err(WasmError::rejected)?;
    let tx = parse_tx(&raw).map_err(WasmError::rejected)?;
    Ok((tx, raw))
}

/// Parses hex into the parsed transaction alone.
pub fn parse_tx_hex(hex: &str) -> Result<Transaction, WasmError> {
    let (tx, _raw) = parse_raw(hex)?;
    Ok(tx)
}

/// Serializes a transaction to lower hex (every edit's return form).
pub fn tx_to_hex(tx: &Transaction) -> String {
    bitcoin::consensus::serialize(tx).as_hex().to_string()
}

/// Parses hex into raw bytes (scripts, pubkeys, signatures).
pub fn hex_bytes(hex: &str) -> Result<Vec<u8>, WasmError> {
    Vec::from_hex(hex).map_err(WasmError::rejected)
}

/// The wasm door's argument deserializer: one typed args struct
/// arrives as a JsValue.
#[cfg(target_arch = "wasm32")]
pub fn from_js<T: for<'de> serde::Deserialize<'de>>(
    value: &wasm_bindgen::JsValue,
) -> Result<T, wasm_bindgen::JsValue> {
    serde_wasm_bindgen::from_value(value.clone())
        .map_err(|error| wasm_bindgen::JsValue::from(format!("unreadable arguments: {error}")))
}

/// The wasm door's result serializer: the report leaves as a JsValue,
/// integers exact (sats stay integers, never a float -- D-1-5).
#[cfg(target_arch = "wasm32")]
pub fn to_js<T: serde::Serialize>(
    value: &T,
) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
    serde_wasm_bindgen::to_value(value).map_err(|error| {
        wasm_bindgen::JsValue::from(format!("result serialization failed: {error}"))
    })
}

/// Defines one wasm door: a JsValue argument deserialized into the
/// typed args, the typed door called, the report serialized back.
/// Every export on the JS surface is written with this, so the doors
/// stay uniform and the boundary stays typed.
#[cfg(target_arch = "wasm32")]
#[macro_export]
macro_rules! wasm_door {
    ($name:ident, $args:ty, $call:expr) => {
        #[wasm_bindgen::wasm_bindgen]
        pub fn $name(
            args: wasm_bindgen::JsValue,
        ) -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> {
            let typed: $args = $crate::support::from_js(&args)?;
            let report = $call(typed)?;
            $crate::support::to_js(&report)
        }
    };
}
