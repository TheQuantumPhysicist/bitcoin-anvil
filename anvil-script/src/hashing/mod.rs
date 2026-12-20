//! Script hashing helpers.
//!
//! - Thin wrappers over bitcoin's hash types so callers never build the
//!   hash primitives by hand; no logic of our own.
//! - P2PKH addresses hash a public key (hash160), P2SH addresses hash a
//!   script (hash160), P2WSH addresses hash a witness script (sha256).

use bitcoin::Script;
use bitcoin::blockdata::script::{ScriptHash, WScriptHash};
use bitcoin::hashes::Hash;
use bitcoin::hashes::hash160;

/// P2PKH-style hash160 of raw bytes (a public key).
pub fn pubkey_hash(bytes: &[u8]) -> hash160::Hash {
    hash160::Hash::hash(bytes)
}

/// P2SH hash160 of a script (the redeem script's hash).
pub fn script_hash(script: &Script) -> ScriptHash {
    script.script_hash()
}

/// P2WSH sha256 of a script (the witness script's hash).
pub fn witness_script_hash(script: &Script) -> WScriptHash {
    script.wscript_hash()
}

#[cfg(test)]
mod tests;
