//! Node probe surfaces for the UI: the request shape and the rendering of
//! a probe report into Dart-friendly structs.
//!
//! - The network call itself is ABSENT here by contract: every existing
//!   api function is pure data shaping, and `anvil_node::probe` blocks on
//!   sockets. The bridge runtime/host layer (the code that owns threads
//!   and the app lifecycle) performs the call when the app crate lands,
//!   then renders the report through this module's `From` mirrors.
//! - What ships now: the request-shaping type the UI collects, and the
//!   exhaustive `From` mirrors of the engine's report types, so a new
//!   engine field or variant fails this build until it is mirrored.
//! - The user agent crosses ONLY in its terminal-safe form
//!   (`PeerInfo::user_agent_display`): a hostile peer's control
//!   characters are escaped before any UI renders them.

use anvil_node::{PeerInfo, ProbeOutcome, ProbeReport, SessionReport, UnreachableCause};
use bitcoin::hex::DisplayHex as _;

/// The probe request as the UI shapes it: the host layer forwards these
/// to `anvil_node::probe(host, port, profile, Duration::from_secs(..))`.
/// Degenerate values (an empty host, port 0) are not pre-rejected: the
/// engine answers them with an honest unreachable verdict, and a parallel
/// validation here could drift from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRequestFrb {
    /// Host name or IP of the node to probe.
    pub host: String,
    /// TCP port of the node.
    pub port: u16,
    /// Chain profile whose network magic authenticates every frame; the
    /// profile is never guessed from the target.
    pub profile: crate::api::ChainProfileFrb,
    /// Shared timeout budget, in seconds, for the connect attempt and the
    /// whole handshake.
    pub timeout_secs: u64,
}

/// The probe's full result, mirrored. `magic` is hex; the raw bytes are
/// the profile's own constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReportFrb {
    /// Host as dialed.
    pub host: String,
    /// Port as dialed.
    pub port: u16,
    /// Network magic of the requested profile, hex.
    pub magic_hex: String,
    /// What the connection attempt and handshake produced.
    pub outcome: ProbeOutcomeFrb,
}

impl From<ProbeReport> for ProbeReportFrb {
    fn from(report: ProbeReport) -> Self {
        Self {
            host: report.host,
            port: report.port,
            magic_hex: report.magic.as_hex().to_string(),
            outcome: ProbeOutcomeFrb::from(report.outcome),
        }
    }
}

/// The tagged verdict, mirrored. Unreachable is a verdict, not an error:
/// the probe completed and learned the node is unreachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcomeFrb {
    /// The connection could not be established at all.
    Unreachable {
        /// Why the connection failed.
        cause: UnreachableCauseFrb,
    },
    /// The node completed the P2P v1 handshake with us.
    Handshaked {
        /// The handshake's facts.
        session: SessionReportFrb,
    },
}

impl From<ProbeOutcome> for ProbeOutcomeFrb {
    fn from(outcome: ProbeOutcome) -> Self {
        match outcome {
            ProbeOutcome::Unreachable(cause) => Self::Unreachable {
                cause: UnreachableCauseFrb::from(cause),
            },
            ProbeOutcome::Handshaked(session) => Self::Handshaked {
                session: SessionReportFrb::from(session),
            },
        }
    }
}

/// Why the node was unreachable, mirrored with the OS error kept as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnreachableCauseFrb {
    /// The host name did not resolve to any address.
    HostUnresolved,
    /// The connect attempt ran past the probe deadline.
    TimedOut,
    /// The OS failed the connection attempt (refused, network
    /// unreachable, ...).
    Io {
        /// The OS error's text.
        error: String,
    },
}

impl From<UnreachableCause> for UnreachableCauseFrb {
    fn from(cause: UnreachableCause) -> Self {
        match cause {
            UnreachableCause::HostUnresolved => Self::HostUnresolved,
            UnreachableCause::TimedOut => Self::TimedOut,
            UnreachableCause::Io(error) => Self::Io {
                error: error.to_string(),
            },
        }
    }
}

/// The handshake's facts, mirrored; latency in microseconds (the Dart
/// side's int is 64-bit and the latency is bounded by the caller-named
/// timeout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReportFrb {
    /// Monotonic TCP connect latency, microseconds.
    pub connect_latency_us: u64,
    /// Everything the peer's `version` message carried.
    pub peer: PeerInfoFrb,
    /// The peer sent `wtxidrelay` (BIP 339).
    pub wtxidrelay: bool,
    /// The peer sent `sendaddrv2`.
    pub sendaddrv2: bool,
    /// The peer sent a `ping`, which the probe answered with `pong`.
    pub ping_received: bool,
}

impl From<SessionReport> for SessionReportFrb {
    fn from(session: SessionReport) -> Self {
        Self {
            connect_latency_us: u64::try_from(session.connect_latency.as_micros()).expect(
                "latency is bounded by the caller-named timeout; u64 microseconds spans 584,942 years",
            ),
            peer: PeerInfoFrb::from(session.peer),
            wtxidrelay: session.wtxidrelay,
            sendaddrv2: session.sendaddrv2,
            ping_received: session.ping_received,
        }
    }
}

/// The peer's `version` message fields, mirrored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfoFrb {
    /// The peer's protocol version (e.g. 70016).
    pub protocol_version: i32,
    /// The raw services bitmask; the named decode is `services_named`.
    pub services: u64,
    /// The services bitmask decoded to Bitcoin Core's flag names, unknown
    /// bits kept as hex, zero rendered as `NONE`.
    pub services_named: String,
    /// The user agent, terminal-safe (control characters escaped); the
    /// raw string never crosses this boundary.
    pub user_agent: String,
    /// The peer's claimed chain height at handshake time.
    pub start_height: i32,
    /// Whether the peer announced it will relay transactions to us.
    pub relay: bool,
}

impl From<PeerInfo> for PeerInfoFrb {
    fn from(peer: PeerInfo) -> Self {
        Self {
            protocol_version: peer.protocol_version,
            services: peer.services,
            services_named: peer.services_named(),
            user_agent: peer.user_agent_display(),
            start_height: peer.start_height,
            relay: peer.relay,
        }
    }
}

#[cfg(test)]
mod tests;
