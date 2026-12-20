//! Fuzz target: address strings through `anvil-keys` address decoding.

#![no_main]

use anvil_chain::ChainProfile;
use libfuzzer_sys::fuzz_target;
use strum::IntoEnumIterator;

// Larger inputs only benchmark allocation growth and raise false
// "excessive allocation" signals; the parsers under test see plenty of
// shape variety below this cap.
const MAX_INPUT_BYTES: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let Ok(text) = std::str::from_utf8(data) else {
        // The address API takes strings; non-UTF8 bytes cannot reach it.
        return;
    };
    // The first byte only steers which profile validates the string, so one
    // corpus covers every network branch, including the wrong-network report.
    let steer = usize::from(data.first().copied().unwrap_or(0));
    let mut profiles = ChainProfile::iter();
    let count = profiles.len();
    let profile = profiles
        .nth(steer % count)
        .expect("index below the iterator length always yields a profile");
    // Result discarded on purpose: this harness asserts that every input
    // comes back as a value, so any panic or abort is a finding.
    let _ = anvil_keys::address::decode_address(text, profile);
});
