//! Fuzz target: arbitrary script bytes through `anvil-script` disassembly.

#![no_main]

use bitcoin::ScriptBuf;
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
    let script = ScriptBuf::from_bytes(data.to_vec());
    let _ = anvil_script::disassemble(&script);
    let _ = anvil_script::to_asm_string(&script);
});
