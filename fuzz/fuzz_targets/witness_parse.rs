//! Fuzz target: witness stacks through `anvil-core` structural parsing.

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
    // The witness walker is private inside `structure`; the public seam parses
    // the transaction first, then cross-checks every witness stack against
    // the raw bytes. Inputs that fail the transaction parse cannot reach the
    // witness section, so they return here.
    if let Ok(tx) = anvil_core::parse_tx(data) {
        // Result discarded on purpose: this harness asserts that every input
        // comes back as a value, so any panic or abort is a finding.
        let _ = anvil_core::structure(&tx, data);
    }
});
