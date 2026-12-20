//! Fuzz target: raw bitcoin transaction bytes through `anvil-core` decode.

#![no_main]

use bitcoin::hex::{Case, DisplayHex};
use libfuzzer_sys::fuzz_target;

// Larger inputs only benchmark allocation growth and raise false
// "excessive allocation" signals; the parsers under test see plenty of
// shape variety below this cap.
const MAX_INPUT_BYTES: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    // Results are discarded on purpose: this harness asserts that every
    // input comes back as a value, so any panic or abort is a finding.
    let _ = anvil_core::decode(data);
    // The bytes as text mostly reject, which exercises the hex-error layer;
    // the canonical encoding drives the same decode through well-formed hex.
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = anvil_core::decode_hex(text);
    }
    let _ = anvil_core::decode_hex(&data.to_hex_string(Case::Lower));
});
