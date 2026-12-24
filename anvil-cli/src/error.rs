//! Binary-edge error type: every failure maps to one documented exit code.
//!
//! - `Data`: input data is malformed or fails validation (exit code 3).
//! - `Io`: reading standard input or writing output failed (exit code 4).
//! - Usage errors never reach this type: clap prints them and exits 2 itself.
//! - Library errors are wrapped in `anyhow` at this edge only; command
//!   modules convert them explicitly so the exit-code classification stays
//!   visible at the call site.

use thiserror::Error;

/// A command failure with a known exit code.
#[derive(Debug, Error)]
pub enum CliError {
    /// Input data failed to parse or validate; exit code 3.
    #[error("{0}")]
    Data(#[from] anyhow::Error),
    /// I/O failed; exit code 4.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The probe's transport failed mid-handshake: the socket died or the
    /// shared deadline expired (the phase is named by the error's own
    /// Display); exit code 4. Not `Io` because no local `std::io::Error`
    /// exists for the deadline case, and fabricating one would hide the
    /// typed cause.
    #[error("{0}")]
    ProbeTransport(#[source] anvil_node::ProbeError),
    /// The RPC transport failed mid-call: the socket died or the call ran
    /// past its deadline (the phase is named by the error's own Display);
    /// exit code 4, same reasoning as `ProbeTransport`. HTTP framing
    /// violations and unparseable node responses are NOT this class:
    /// hostile peer bytes are data, never logic, so they exit 3.
    #[error("{0}")]
    RpcTransport(#[source] anvil_rpc::TransportError),
    /// The Electrum transport failed: connect, TLS, pin refusal, or the
    /// budget ran out (the phase is named by the error's own Display);
    /// exit code 4, same reasoning as `RpcTransport`. A malformed reply
    /// is NOT this class: hostile peer bytes are data, so it exits 3.
    #[error("{0}")]
    ElectrumTransport(#[source] anvil_network::ElectrumError),
}

impl CliError {
    /// Wraps a library error as a data failure (exit code 3).
    pub fn data(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Data(anyhow::Error::from(error))
    }

    /// A data failure carrying a plain message (exit code 3).
    pub fn msg(message: impl core::fmt::Display) -> Self {
        Self::Data(anyhow::anyhow!("{message}"))
    }
}
