//! Fuzz target: public keys through `anvil-keys` byte and hex decoding.

#![no_main]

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
    let _ = anvil_keys::pubkey::from_bytes(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = anvil_keys::pubkey::from_hex(text);
    }
});
