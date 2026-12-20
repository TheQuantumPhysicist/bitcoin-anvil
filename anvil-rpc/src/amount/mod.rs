//! Exact decimal-token parsing for Bitcoin Core money fields.
//!
//! - Bitcoin Core prints every amount and feerate as a decimal JSON number
//!   with at most 8 fractional digits. The bytes of that number token are
//!   borrowed verbatim (`serde_json::RawValue`) and converted to integer
//!   satoshis with integer arithmetic only.
//! - No float is ever constructed: a JSON decimal parsed into `f64` loses
//!   the exact token, and the no-float-money rule does not admit "close
//!   enough" satoshis into a workbench that builds spending transactions.

use crate::error::AmountError;
use serde::Deserialize as _;

/// Satoshis in one bitcoin. Bitcoin Core prints BTC amounts and BTC/kvB
/// feerates with at most 8 fractional digits, so one token scales by exactly
/// this factor into satoshis.
pub const SATS_PER_BTC: u64 = 100_000_000;

/// Maximum fractional digits Core prints for a BTC-denominated value.
const MAX_FRACTION_DIGITS: u32 = 8;

/// Parses one Bitcoin Core decimal amount token (`"1.23456789"`) into
/// integer satoshis, exactly.
///
/// - Shape: `<digits>` or `<digits>.<digits>` with 1..=8 fractional digits.
///   No sign, no exponent: Core's `ValueFromAmount` never prints either, so
///   anything else is a malformed token, refused rather than coerced.
/// - Integer arithmetic only; the u64 range is checked at every step.
pub fn sat_token_to_sats(token: &str) -> Result<u64, AmountError> {
    let (integer, fraction) = match token.split_once('.') {
        // A dot with no fraction ("1.") is not a shape Core prints.
        Some((_, "")) | Some(("", _)) => {
            return Err(AmountError::Malformed {
                token: token.to_owned(),
            });
        }
        Some((integer, fraction)) => (integer, fraction),
        None => (token, ""),
    };
    if token.is_empty() || !all_digits(integer) || !all_digits(fraction) {
        return Err(AmountError::Malformed {
            token: token.to_owned(),
        });
    }
    if fraction.len() > usize::try_from(MAX_FRACTION_DIGITS).expect("the cap fits usize") {
        return Err(AmountError::TooManyFractionDigits {
            token: token.to_owned(),
            max: MAX_FRACTION_DIGITS,
        });
    }
    if integer.len() > 1 && integer.starts_with('0') {
        return Err(AmountError::Malformed {
            token: token.to_owned(),
        });
    }
    let integer_sats: u64 = integer
        .parse::<u64>()
        .map_err(|_| AmountError::Overflow {
            token: token.to_owned(),
        })?
        .checked_mul(SATS_PER_BTC)
        .ok_or(AmountError::Overflow {
            token: token.to_owned(),
        })?;
    let mut fraction_sats: u64 = 0;
    for digit in fraction.bytes() {
        fraction_sats = fraction_sats * 10 + u64::from(digit - b'0');
    }
    // Right-pad the fraction to the 8-digit grid: ".5" means 50000000 sats.
    for _ in fraction.len()..usize::try_from(MAX_FRACTION_DIGITS).expect("the cap fits usize") {
        fraction_sats *= 10;
    }
    integer_sats
        .checked_add(fraction_sats)
        .ok_or(AmountError::Overflow {
            token: token.to_owned(),
        })
}

/// A token part is digits only; emptiness is decided by the shape split.
fn all_digits(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit())
}

/// serde field deserializer: one exact decimal token -> integer satoshis.
/// The token is borrowed from the raw JSON text; no float exists in the
/// path. Amount-shaped fields of node responses use this, never a derived
/// `Deserialize` (bitcoin's own `Amount` deserializes as a float).
pub fn exact_btc_sats<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?;
    sat_token_to_sats(raw.get()).map_err(serde::de::Error::custom)
}

/// serde field deserializer for an optional amount field: an explicit
/// `null` token maps to None, any other token parses exactly.
pub fn exact_btc_sats_option<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?;
    if raw.get() == "null" {
        return Ok(None);
    }
    sat_token_to_sats(raw.get())
        .map(Some)
        .map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests;
