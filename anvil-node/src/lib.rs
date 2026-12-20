//! Node reachability probe for Bitcoin Anvil: one explicit TCP connection to
//! one caller-named node, one P2P protocol v1 handshake, one report, then a
//! clean close.
//!
//! - Nothing here dials out on its own: the only network action is the
//!   [`probe`] call, made on explicit user action.
//! - Outbound messages are exactly the handshake set: our `version`, our
//!   `verack`, and `pong` replies to pings. The probe never announces,
//!   requests, or broadcasts transactions.
//! - Every peer byte is parsed as data under hard caps; a malformed response
//!   is a typed error, never a panic and never executed logic.
//! - P2P v1 plaintext transport only; see the crate README for the BIP 324
//!   note.

#![forbid(unsafe_code)]

mod clock;
mod error;
mod handshake;
mod probe;
mod report;

pub use clock::{Clock, RealClock};
pub use error::{Phase, ProbeError, ProtocolViolation, UnreachableCause};
pub use handshake::wire::Error as WireError;
pub use probe::probe;
pub use report::{PeerInfo, ProbeOutcome, ProbeReport, SessionReport};

#[cfg(test)]
mod test_util;
