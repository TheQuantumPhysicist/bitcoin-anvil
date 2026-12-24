//! Electrum-server fetch for Bitcoin Anvil: the Electrum JSON-RPC wire
//! over NATIVE TCP (no helper process), TLS with TOFU certificate
//! pinning by default.
//!
//! - Nothing here dials out on its own: the only network action is a
//!   connect plus its fetch calls, made on explicit user action (the CLI's
//!   `network electrum-fetch` command).
//! - Transport is std TCP (`std::net::TcpStream`), synchronous by design;
//!   TLS is rustls over the same stream (the ring crypto provider). No
//!   async runtime anywhere.
//! - Certificate policy is one explicit sum: trust on first use (the
//!   fingerprint of the server certificate recorded under
//!   `~/.anvil/known-electrum-hosts`, required to match afterwards), an
//!   explicit pinned certificate, or no verification. A mismatch refuses
//!   loudly: either the server rotated its certificate or something on
//!   the path is impersonating it (pin-stripping defense).
//! - The wire is the Electrum one: one JSON object line out, one JSON
//!   object line back, ids echoed and checked, replies strictly parsed,
//!   and the returned transaction hex checked against the requested txid.
//! - Every response is parsed into typed structs; there is no loose wire
//!   value in the API, and unknown response bytes are data, never logic.

#![forbid(unsafe_code)]

mod clock;
mod error;
mod pins;

mod client;

pub use client::{CertCheck, ConnectMode, ElectrumConnection, FetchCause, FetchItem, FirstUsePin};
pub use clock::{Clock, RealClock};
pub use error::{ElectrumError, Phase, PinSource};
pub use pins::{Fingerprint, KnownHosts, default_known_hosts_path, server_key};

#[cfg(test)]
mod test_util;
