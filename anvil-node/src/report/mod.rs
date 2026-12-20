//! The probe's report types: one tagged outcome carrying every handshake
//! fact, with peer-controlled strings made safe to display.

use crate::error::UnreachableCause;
use std::time::Duration;

/// The full result of one [`probe`](crate::probe) call: where we dialed,
/// which network magic was in use, and what happened.
#[derive(Debug)]
pub struct ProbeReport {
    /// Host as given by the caller.
    pub host: String,
    /// Port as given by the caller.
    pub port: u16,
    /// Network magic bytes of the requested chain profile; every received
    /// frame was checked against these.
    pub magic: [u8; 4],
    /// What the connection attempt and handshake produced.
    pub outcome: ProbeOutcome,
}

/// The tagged verdict: unreachable (with its cause) or a completed
/// handshake (with every fact collected). Only a full handshake counts as
/// "reachable yes"; a TCP accept followed by protocol failure is a typed
/// [`ProbeError`], not a verdict.
#[derive(Debug)]
pub enum ProbeOutcome {
    /// The connection could not be established at all.
    Unreachable(UnreachableCause),
    /// The node completed the P2P v1 handshake with us.
    Handshaked(SessionReport),
}

/// Facts collected from a completed handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReport {
    /// Monotonic-clock duration of the successful TCP connect.
    pub connect_latency: Duration,
    /// Everything the peer's `version` message carried.
    pub peer: PeerInfo,
    /// The peer sent `wtxidrelay` (BIP 339).
    pub wtxidrelay: bool,
    /// The peer sent `sendaddrv2` (v2 address relay negotiation).
    pub sendaddrv2: bool,
    /// The peer sent a `ping`, which the probe answered with `pong`.
    pub ping_received: bool,
}

/// The peer's `version` message fields, as the probe reports them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// The peer's protocol version (e.g. 70016).
    pub protocol_version: i32,
    /// The raw services bitmask; decode with [`PeerInfo::services_named`].
    pub services: u64,
    /// The peer's user agent string, verbatim; render only through
    /// [`PeerInfo::user_agent_display`].
    pub user_agent: String,
    /// The peer's claimed chain height at handshake time.
    pub start_height: i32,
    /// Whether the peer announced it will relay transactions to us.
    pub relay: bool,
}

impl PeerInfo {
    /// The services bitmask decoded to Bitcoin Core's flag names, unknown
    /// bits kept as hex; single names join with `|`, zero renders as `NONE`.
    pub fn services_named(&self) -> String {
        services_named(self.services)
    }

    /// The user agent made terminal-safe: a hostile peer could send control
    /// characters (terminal escape sequences), so every control character is
    /// escaped before display.
    pub fn user_agent_display(&self) -> String {
        self.user_agent.escape_debug().to_string()
    }
}

/// Named service bits in Bitcoin Core's bit order (the `ServiceFlags`
/// constants in Core's `src/p2p`).
const NAMED_SERVICES: &[(u64, &str)] = &[
    (1 << 0, "NETWORK"),
    (1 << 1, "GETUTXO"),
    (1 << 2, "BLOOM"),
    (1 << 3, "WITNESS"),
    (1 << 6, "COMPACT_FILTERS"),
    (1 << 10, "NETWORK_LIMITED"),
    (1 << 11, "P2P_V2"),
];

/// Decode a services bitmask to named flags; unknown bits survive as hex.
fn services_named(services: u64) -> String {
    let known_mask = NAMED_SERVICES
        .iter()
        .fold(0u64, |mask, (bit, _)| mask | bit);
    let unknown = services & !known_mask;
    let mut parts: Vec<String> = NAMED_SERVICES
        .iter()
        .filter(|(bit, _)| services & bit != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect();
    if unknown != 0 {
        parts.push(format!("UNKNOWN-0x{unknown:X}"));
    }
    if parts.is_empty() {
        return "NONE".to_owned();
    }
    parts.join("|")
}

#[cfg(test)]
mod tests;
