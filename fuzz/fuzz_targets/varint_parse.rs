//! Fuzz target: varint encodings through the workspace's varint reader.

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
    // The varint reader is public on `anvil-core`'s raw cursor; anvil-script
    // has no reader of its own. Every failed read ends the run as an Err, so
    // a panic or abort can only be a finding against the reader.
    let mut cursor = anvil_core::Cursor::new(data);
    while cursor.remaining() > 0 {
        if cursor.read_varint().is_err() {
            return;
        }
    }
});
