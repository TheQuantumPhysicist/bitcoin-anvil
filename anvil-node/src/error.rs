//! Typed failure surface of the probe.
//!
//! - Every failure names the [`Phase`] it happened in; nothing is silent.
//! - Peer data problems are typed errors, never panics: unknown node
//!   responses are data only and can never drive logic.

use strum::Display;
use thiserror::Error;

/// The phases of a probe, named so every failure can say where it died.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Display)]
pub enum Phase {
    /// Building the probe deadline.
    Setup,
    /// Opening the TCP connection.
    Connect,
    /// Sending our `version`.
    SendVersion,
    /// Waiting for the peer's `version`.
    AwaitPeerVersion,
    /// Sending our `verack`.
    SendVerack,
    /// Waiting for the peer's `verack`.
    AwaitVerack,
    /// Sending a `pong` reply.
    SendPong,
    /// Reading optional post-handshake messages.
    Drain,
}

/// Why a TCP connection could not be established.
///
/// A verdict, not an error: the probe completed and learned the node is
/// unreachable. Connection-refused and other OS-level connect failures keep
/// their original error in `Io`.
#[derive(Debug, Error)]
pub enum UnreachableCause {
    /// The host name did not resolve to any address.
    #[error("host name did not resolve to any address")]
    HostUnresolved,
    /// The connect attempt ran past the probe deadline.
    #[error("connection attempt timed out")]
    TimedOut,
    /// The OS failed the connection attempt (refused, network unreachable, ...).
    #[error(transparent)]
    Io(std::io::Error),
}

/// A peer violated the handshake sequencing: the bytes parsed fine, the
/// order was wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProtocolViolation {
    /// `verack` arrived before the peer identified itself with `version`.
    #[error("verack arrived before the peer's version message")]
    VerackBeforeVersion,
    /// A second `version` message after the first.
    #[error("peer sent a second version message")]
    DuplicateVersion,
    /// More than the allowed number of frames before the handshake finished.
    #[error("peer sent more than {max} frames during the handshake")]
    FrameFlood {
        /// The frame cap that was exceeded.
        max: usize,
    },
}

/// The typed error set of [`probe`](crate::probe): a connected node that
/// misbehaved, stalled, or died mid-handshake. Malformed peer data is in
/// here, never a panic.
#[derive(Debug, Error)]
pub enum ProbeError {
    /// A frame or payload from the peer failed strict wire parsing.
    #[error("peer sent malformed protocol data: {0}")]
    Wire(#[from] crate::handshake::wire::Error),
    /// The socket failed I/O during the named phase.
    #[error("connection I/O failed during {phase}")]
    Io {
        /// The phase the I/O was in.
        phase: Phase,
        /// The OS error, carried for diagnostics.
        #[source]
        source: std::io::Error,
    },
    /// The probe's shared deadline expired during the named phase.
    #[error("probe ran out of time during {phase}")]
    Timeout {
        /// The phase that ran out of time.
        phase: Phase,
    },
    /// The peer hung up before the handshake completed.
    #[error("peer closed the connection before the handshake completed")]
    PeerClosed,
    /// The handshake sequencing was violated.
    #[error("peer violated the handshake protocol: {0}")]
    Protocol(#[from] ProtocolViolation),
    /// The system clock is set before the Unix epoch, so no valid version
    /// timestamp can be produced.
    #[error(
        "system clock is set before the Unix epoch; the version message needs the current time"
    )]
    SystemClockBeforeEpoch,
}
