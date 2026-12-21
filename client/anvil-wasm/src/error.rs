//! The boundary error: one variant, the engine's own words.
//!
//! Every capability is stateless and pure, so every failure is the
//! same shape: the engine rejected caller-supplied material. The
//! engine's typed error enums name the layer and the specifics in
//! their `Display`; the rendered report, not the error, carries the
//! data the UI shows. The UI renders `detail` verbatim as the error
//! sentence (DESIGN.md D-2-6) and focuses the field it was submitting.

use serde::{Deserialize, Serialize};

/// The error every export hands its caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmError {
    /// The engine's rejection message, verbatim.
    pub detail: String,
}

impl WasmError {
    /// Wraps any engine failure's `Display` into the boundary error.
    pub fn rejected(error: impl std::error::Error) -> Self {
        Self {
            detail: error.to_string(),
        }
    }

    /// Wraps a plain rejection message (boundary-shape refusals with no
    /// engine error type behind them).
    pub fn msg(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for WasmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for WasmError {}
