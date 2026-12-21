//! Optional software signing for Bitcoin Anvil (spec section 14, Phase 5).
//!
//! - Isolation: private-key operations live here and nowhere else. The
//!   transaction-editing crates (anvil-core analysis, anvil-psbt workbench)
//!   are keyless, and this crate never depends on the workbench: an
//!   unsigned-transaction editor must stay usable without any key access.
//! - Engine-backed only: every cryptographic operation goes through the
//!   reviewed `secp256k1` crate (Bitcoin Core's C libsecp256k1) and the
//!   `bitcoin` engine (SighashCache, bip32, message-hash helpers). No
//!   primitive is implemented in this repository.
//! - Deterministic signatures: ECDSA nonces are RFC 6979 (libsecp256k1's
//!   `sign_ecdsa` default), Schnorr nonces are the BIP 340 nonce derived
//!   from key and message (`sign_schnorr_no_aux_rand`). No randomness is
//!   consumed anywhere in this crate, and no key is generated here: key
//!   material enters through [`keys`] and is converted into the engine's
//!   `Copy` key types immediately.
//! - Secret hygiene: signing functions take `&SecretKey` / `&Xpriv`; no
//!   struct in this crate stores a `String` or `Vec<u8>` copy of key
//!   material. Limitation, documented per spec section 14: without a
//!   zeroizing wrapper (a dependency the project has not approved), dropped
//!   key bytes are erased best-effort by the allocator, not guaranteed.
//!   Nothing here logs: a library crate emits no log lines, and no `Debug`
//!   or `Display` implementation of this crate prints key material.
//! - Network versions are the caller's concern: sighashes are
//!   network-independent, so this crate does not re-check a WIF's or xprv's
//!   version bytes against a profile. The string layer (anvil-keys, with
//!   anvil-chain profiles) validates networks before handing material over.
//!
//! Scope of this pass: ECDSA input signing (legacy + segwit v0), BIP 340
//! key-path signing (taproot), BIP 341/342 script-path signing over the
//! taptree seam, PSBT partial signatures for P2PKH, P2WPKH, and
//! P2SH-P2WPKH inputs, plain BIP 32 xprv derivation, legacy
//! Bitcoin signed-message format, and the BKIP-0001 unified signature
//! hash (opt-in detection, message construction, and verification; see
//! the `unified` module). Opt-in unified SIGNING stays a documented defer
//! (the CLI's sign commands are untouched); BIP 322 is NOT implemented:
//! TODO(phase-5): BIP 322 message signatures are on the spec's "evaluate"
//! list; the plan is a separate `bip322` module once the to_spend/to_sign
//! construction rules have been independently verified, keeping the legacy
//! format untouched.
#![forbid(unsafe_code)]

mod derive;
mod ecdsa;
mod error;
mod keys;
mod message;
mod mode;
mod psbt;
mod taproot;
mod taproot_script;
mod taptree;
mod unified;

pub use derive::derive_xprv;
pub use ecdsa::{EcdsaInputSignature, sign_ecdsa_input};
pub use error::SignError;
pub use keys::{decode_wif, parse_xprv};
pub use message::sign_message;
pub use mode::{ecdsa_type, sighash_type_byte};
pub use psbt::{PsbtInputSignature, sign_psbt_input};
pub use taproot::{SchnorrInputSignature, sign_schnorr_input};
pub use taproot_script::{ScriptPathSignature, sign_script_path_input, validate_control_block};
pub use taptree::{Taptree, TaptreeError, TaptreeSpend};
pub use unified::{
    UNIFIED_HASH_TYPE_BIT, UnifiedScriptContext, unified_opt_in, unified_sighash, verify_unified,
};

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod test_util;
#[cfg(test)]
mod tests;
