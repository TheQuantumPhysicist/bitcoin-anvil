//! Helpers over anvil-core's decomposed sighash mode for the engine APIs.
//!
//! - `ecdsa_type` is the closed-enum mapping to the engine's standard ECDSA
//!   sighash type; SIGHASH_DEFAULT (taproot only) is a typed error, and the
//!   engine's `from_standard` is the underlying authority.
//! - `sighash_type_byte` is the one-byte witness/scriptSig suffix.

use crate::SignError;
use anvil_core::{SighashError, SighashMode};
use bitcoin::sighash::EcdsaSighashType;

/// The engine ECDSA sighash type for a decomposed mode.
///
/// A decomposed `SighashMode` carries only consensus-valid values, and the
/// only consensus value without an ECDSA type is SIGHASH_DEFAULT, so
/// `from_standard`'s rejection set is exactly that one case.
pub fn ecdsa_type(mode: SighashMode) -> Result<EcdsaSighashType, SignError> {
    EcdsaSighashType::from_standard(mode.to_consensus_u32()).map_err(|_| SignError::Sighash {
        source: SighashError::DefaultSighashTypeRequiresTaproot,
    })
}

/// The consensus sighash-type byte suffixed to DER (ECDSA) or to the
/// 65-byte BIP 340 form; every consensus value fits one byte by
/// construction of the closed enum.
pub fn sighash_type_byte(mode: SighashMode) -> u8 {
    u8::try_from(mode.to_consensus_u32()).expect("consensus sighash types fit one byte")
}
