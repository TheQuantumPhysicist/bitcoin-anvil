//! The chain-profile list for the header's always-visible selector
//! (DESIGN.md D-2-2). The id is the engine enum's name; the display
//! label is the UI's copy.

use crate::error::WasmError;
use serde::{Deserialize, Serialize};
use strum::IntoEnumIterator;

/// One selectable chain profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub id: String,
}

/// The typed door: every profile in definition order.
pub fn chain_profiles_typed() -> Vec<ProfileInfo> {
    anvil_chain::ChainProfile::iter()
        .map(|profile| ProfileInfo {
            id: profile.to_string(),
        })
        .collect()
}

/// Parses a profile id (the selector's value) into the engine's enum.
/// The id never guesses: an unknown id is a rejected request naming
/// the engine's own parse failure.
pub fn parse_profile(id: &str) -> Result<anvil_chain::ChainProfile, WasmError> {
    id.parse::<anvil_chain::ChainProfile>()
        .map_err(|error| WasmError::msg(format!("unknown chain profile {id:?}: {error}")))
}
