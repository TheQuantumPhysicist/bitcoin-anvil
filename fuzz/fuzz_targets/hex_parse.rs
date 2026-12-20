//! Fuzz target: arbitrary strings through the hex helpers the crates use.

#![no_main]

use bitcoin::hex::FromHex;
use libfuzzer_sys::fuzz_target;

// Larger inputs only benchmark allocation growth and raise false
// "excessive allocation" signals; the parsers under test see plenty of
// shape variety below this cap.
const MAX_INPUT_BYTES: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        // The hex helpers take strings; non-UTF8 bytes cannot reach them.
        return;
    };
    // Results are discarded on purpose: this harness asserts that every
    // input comes back as a value, so any panic or abort is a finding.
    // The byte-vector form backs transaction, PSBT, and pubkey hex paths.
    let _ = Vec::<u8>::from_hex(text);
    // The fixed-array form backs fixed-width fields (WIF parsing).
    let _ = <[u8; 4]>::from_hex(text);
});
