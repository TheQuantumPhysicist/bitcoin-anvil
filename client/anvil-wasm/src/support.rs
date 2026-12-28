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

/// Groups an exact sat amount with thousands separators for
/// user-facing text ("1234567" becomes "1,234,567"): pure integer
/// digit grouping, so the value stays an exact integer and only the
/// display groups it (D-1-5).
pub fn grouped(value_sat: u64) -> String {
    let digits = value_sat.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (position, digit) in digits.chars().enumerate() {
        if position > 0 && (digits.len() - position).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// The fee rate as exact two-decimal text ("1.05"), rounded half-up
/// at the hundredth: integer math over the engine's `FeeRate` (fee
/// over the virtual size, itself the BIP 141 weight/4 ceil), never a
/// float
/// (D-1-5). `None` only for a zero vsize, which a real transaction
/// never has.
pub fn fee_rate_hundredths_text(fee_sat: u64, vsize: u64) -> Option<String> {
    // The rate to two decimals, ROUNDED half-up: the truncated
    // 1.08 for a true 1.0882 read as 1.09 in Sparrow was exactly the
    // off-by-one the user caught. The gate stays FeeRate's (a zero
    // size has no rate); the arithmetic runs on u128 so the product
    // cannot overflow.
    anvil_core::FeeRate::new(fee_sat, vsize)?;
    let vsize = u128::from(vsize);
    let hundredths = (u128::from(fee_sat) * 200 + vsize) / (2 * vsize);
    Some(format!("{}.{:02}", hundredths / 100, hundredths % 100))
}

/// One fee figure's dual-unit user-facing form: exact grouped sats
/// plus the rate per virtual byte ("1,234 sats (1.05 sats/vByte)").
pub fn fee_line_text(fee_sat: u64, vsize: u64) -> String {
    let rate = fee_rate_hundredths_text(fee_sat, vsize).unwrap_or_else(|| "unavailable".into());
    format!("{} sats ({} sats/vByte)", grouped(fee_sat), rate)
}

/// The honesty label for a fee RATE computed over an unsigned
/// transaction's size: signing adds signatures, so the signed size is
/// larger and the rate is an estimate. The sats figure stays exact.
/// One phrasing, one path: the build report's evidence and the fee
/// reports' Fee rows share this constant (the round-14 finding); a
/// Conclusion never carries it (the round-15 finding).
pub const UNSIGNED_SIZE_ESTIMATE: &str =
    "estimated: the unsigned size; the signed transaction is larger";

/// The dual-unit fee line whose rate rides an unsigned size: exact
/// grouped sats, the rate labeled with the shared estimate phrase
/// ("1,234 sats (1.05 sats/vByte, estimated: the unsigned size; the
/// signed transaction is larger)").
pub fn unsigned_fee_line_text(fee_sat: u64, vsize: u64) -> String {
    let rate = fee_rate_hundredths_text(fee_sat, vsize).unwrap_or_else(|| "unavailable".into());
    format!(
        "{} sats ({} sats/vByte, {UNSIGNED_SIZE_ESTIMATE})",
        grouped(fee_sat),
        rate
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouping_inserts_thousands_separators_only() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(12_345), "12,345");
        assert_eq!(grouped(123_456_789), "123,456,789");
    }

    #[test]
    fn the_rate_text_is_exact_two_decimal_rounded() {
        assert_eq!(fee_rate_hundredths_text(1_000, 126), Some("7.94".into()));
        // The user's rounding case: 111 over 102 is 1.0882..., which
        // reads 1.09 (Sparrow's figure), not the truncated 1.08.
        assert_eq!(fee_rate_hundredths_text(111, 102), Some("1.09".into()));
        assert_eq!(fee_rate_hundredths_text(0, 100), Some("0.00".into()));
        assert_eq!(fee_rate_hundredths_text(1_000, 0), None);
        assert_eq!(fee_line_text(1_000, 126), "1,000 sats (7.94 sats/vByte)");
    }
}
