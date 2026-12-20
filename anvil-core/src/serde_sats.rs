//! Serde helpers that serialize money fields as integer satoshis.
//!
//! - `bitcoin::Amount`'s own serde form is a BTC-denominated string; reports
//!   here must carry money as exact integers (no float money, spec section 8).

use serde::Serializer;

/// Serialize an `Amount` as an unsigned satoshi integer.
pub fn amount_as_sat<S: Serializer>(
    amount: &bitcoin::Amount,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(amount.to_sat())
}

/// Serialize an optional `Amount` as an optional unsigned satoshi integer.
pub fn option_amount_as_sat<S: Serializer>(
    amount: &Option<bitcoin::Amount>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match amount {
        Some(value) => serializer.serialize_some(&value.to_sat()),
        None => serializer.serialize_none(),
    }
}
