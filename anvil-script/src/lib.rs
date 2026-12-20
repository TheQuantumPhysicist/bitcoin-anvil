//! Bitcoin Script assembly and inspection.
//!
//! - Pure crate: no internal dependencies, no I/O, no secrets.
//! - Layers on `bitcoin 0.32`'s `Script`/`ScriptBuf`; adds what it lacks:
//!   Core-compatible assembly, Core-compatible asm display, script numbers.
//! - Script laboratory primitive per spec sections 9 and 11: arbitrary
//!   scripts, intentionally nonminimal pushes, structured inspection.
#![forbid(unsafe_code)]

mod asm;
mod disasm;
mod hashing;
mod opcode;
mod scriptnum;
mod trace;

pub use asm::{AsmError, AsmMode, MAX_SCRIPT_BYTES, assemble};
pub use disasm::{DisasmError, ItemPayload, ScriptItem, disassemble, reassemble, to_asm_string};
pub use hashing::{pubkey_hash, script_hash, witness_script_hash};
pub use opcode::{PushFormError, display_name, parse_name};
pub use scriptnum::{DEFAULT_MAX_WIDTH, MAX_SUPPORTED_WIDTH, ScriptNumError, decode, encode};
pub use trace::{MAX_STEPS, Step, StepError, TraceReport, Verdict, trace};

#[cfg(test)]
mod test_util;
