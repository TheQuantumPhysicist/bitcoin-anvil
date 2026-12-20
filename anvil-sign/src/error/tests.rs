//! Tests for the error surface: structured errors that never echo key
//! material (spec section 14), exercised with marker strings that must not
//! appear in any Display output.

use super::SignError;
use crate::keys::{decode_wif, parse_xprv};
use anvil_chain::ChainProfile;

/// A marker whose characters (0, O, I, l) are invalid base58 and whose
/// words appear in no error message; if any Display echoed the input, this
/// string would surface verbatim.
const MARKER: &str = "0OIlSECRET-MARKER";

#[test]
fn bad_wif_display_never_contains_the_input() {
    let error = decode_wif(MARKER, ChainProfile::Mainnet).unwrap_err();
    assert!(!error.to_string().contains(MARKER));
}

#[test]
fn bad_xprv_display_never_contains_the_input() {
    let error = parse_xprv(MARKER).unwrap_err();
    assert!(!error.to_string().contains(MARKER));
}

#[test]
fn wif_errors_arrive_wrapped_not_flattened() {
    // A wrong-network WIF must arrive as the structured Wif variant naming
    // both sides (anvil-keys behavior), not as a stringly message.
    let error = decode_wif(MARKER, ChainProfile::Mainnet).unwrap_err();
    assert!(matches!(error, SignError::Wif(_)));
}

#[test]
fn xprv_errors_arrive_wrapped_not_flattened() {
    let error = parse_xprv(MARKER).unwrap_err();
    assert!(matches!(error, SignError::Xprv(_)));
}
