//! Typed failure surface of the Electrum client.
//!
//! - Two classes at the CLI edge: connection-and-pin failures are
//!   transport-class (exit 4), a malformed reply is data-class (exit 3,
//!   hostile peer bytes are data, never logic).
//! - Every sentence is plain: what failed, on which server, and (for a pin
//!   refusal) how the user resolves it.
//! - No error carries secret material: the Electrum transport sends only
//!   transaction ids, and none of them appear in these errors except the
//!   JSON-RPC refusal, which names the id the server itself refused.

use thiserror::Error;

/// The phases of one fetch, named so every failure can say where it died.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
pub enum Phase {
    /// Deriving the deadline or the pin policy before connecting.
    Setup,
    /// Opening the TCP connection.
    Connect,
    /// Running the TLS handshake.
    TlsHandshake,
    /// Writing one request line.
    SendRequest,
    /// Reading and parsing the reply line.
    ReadReply,
}

/// Where a certificate pin comes from: the known-hosts store (TOFU) or an
/// explicit `--cert` file. Names the pin in a mismatch refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinSource {
    /// The TOFU store at this path.
    KnownHosts(std::path::PathBuf),
    /// The explicit certificate file at this path.
    CertFile(std::path::PathBuf),
}

impl core::fmt::Display for PinSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PinSource::KnownHosts(path) => write!(f, "the pin recorded in {}", path.display()),
            PinSource::CertFile(path) => write!(f, "the --cert file {}", path.display()),
        }
    }
}

impl ElectrumError {
    /// Whether this failure is data-class at the CLI edge: hostile peer
    /// bytes are data, never logic. Everything connection- or pin-shaped
    /// is transport-class. Exhaustive: a new variant must decide.
    pub fn is_data_class(&self) -> bool {
        match self {
            Self::MalformedReply {
                server: _,
                reason: _,
            } => true,
            Self::InvalidServerName { host: _ } | Self::HomeUnknown => false,
            Self::PinStoreUnreadable { path: _, source: _ }
            | Self::PinStoreMalformed {
                path: _,
                line: _,
                reason: _,
            }
            | Self::PinStoreConflict {
                path: _,
                server: _,
                existing: _,
                conflicting: _,
            }
            | Self::PinStoreWrite { path: _, source: _ } => false,
            Self::HostUnresolved { server: _ } | Self::ConnectRefused { server: _ } => false,
            Self::Timeout {
                server: _,
                phase: _,
            }
            | Self::Io {
                server: _,
                phase: _,
                source: _,
            }
            | Self::PeerClosed {
                server: _,
                phase: _,
            } => false,
            Self::TlsSetup { source: _ }
            | Self::TlsHandshake {
                server: _,
                source: _,
            }
            | Self::CertMismatch {
                server: _,
                expected: _,
                actual: _,
                pin: _,
            } => false,
        }
    }
}

/// The typed error set of a connect or a fetch batch.
#[derive(Debug, Error)]
pub enum ElectrumError {
    /// The server name is not usable as a TLS server name (neither a DNS
    /// name nor an IP literal).
    #[error("server name {host:?} is not a valid TLS server name")]
    InvalidServerName {
        /// The host as the user typed it.
        host: String,
    },
    /// The home directory could not be located, so the default TOFU store
    /// path cannot be built.
    #[error(
        "cannot locate the home directory: the TOFU pin store needs it to record server certificates"
    )]
    HomeUnknown,
    /// The pin store file could not be read (permissions, or a broken
    /// parent directory). The connect refuses closed: an unreadable pin
    /// store must not degrade into a fresh trust-on-first-use.
    #[error("pin store {} could not be read: {source}", .path.display())]
    PinStoreUnreadable {
        /// The store file's path.
        path: std::path::PathBuf,
        /// The OS error, carried for diagnostics.
        #[source]
        source: std::io::Error,
    },
    /// A pin store line beyond comments and blanks does not have the
    /// documented `server fingerprint` shape. Refused loudly: a silently
    /// skipped line could hide a stripped pin.
    #[error(
        "pin store {} line {line} is malformed ({reason}); expected `server fingerprint`, one entry per line",
        .path.display()
    )]
    PinStoreMalformed {
        /// The store file's path.
        path: std::path::PathBuf,
        /// The 1-based line number.
        line: usize,
        /// What the line violates.
        reason: &'static str,
    },
    /// The pin store holds two different fingerprints for one server.
    /// Refused loudly: the file was edited by something other than this
    /// client, and the client will not pick a side.
    #[error(
        "pin store {} holds two different fingerprints for {server}: {existing} and {conflicting}; fix the file by keeping the one you verified out-of-band",
        .path.display()
    )]
    PinStoreConflict {
        /// The store file's path.
        path: std::path::PathBuf,
        /// The server the conflicting entries name.
        server: String,
        /// The first-recorded fingerprint.
        existing: crate::pins::Fingerprint,
        /// The later, different fingerprint.
        conflicting: crate::pins::Fingerprint,
    },
    /// The pin store file could not be written (a first-use record).
    #[error("pin store {} could not be written: {source}", .path.display())]
    PinStoreWrite {
        /// The store file's path.
        path: std::path::PathBuf,
        /// The OS error, carried for diagnostics.
        #[source]
        source: std::io::Error,
    },
    /// The host name did not resolve to any address.
    #[error("server {server} did not resolve to any address")]
    HostUnresolved {
        /// The `host:port` display string.
        server: String,
    },
    /// Every resolved address refused the TCP connection.
    #[error("connection to {server} refused")]
    ConnectRefused {
        /// The `host:port` display string.
        server: String,
    },
    /// The call ran past its timeout during the named phase.
    #[error("call to {server} timed out during {phase}")]
    Timeout {
        /// The `host:port` display string.
        server: String,
        /// The phase that ran out of time.
        phase: Phase,
    },
    /// The socket failed I/O during the named phase.
    #[error("connection to {server} failed during {phase}: {source}")]
    Io {
        /// The `host:port` display string.
        server: String,
        /// The phase the I/O was in.
        phase: Phase,
        /// The OS error, carried for diagnostics.
        #[source]
        source: std::io::Error,
    },
    /// The server closed the connection during the named phase.
    #[error("server {server} closed the connection during {phase}")]
    PeerClosed {
        /// The `host:port` display string.
        server: String,
        /// The phase the close happened in.
        phase: Phase,
    },
    /// The TLS client configuration could not be built. A local failure,
    /// before any byte left the process.
    #[error("TLS setup failed: {source}")]
    TlsSetup {
        /// The builder's error, carried for diagnostics (two distinct
        /// rustls builder error types funnel here).
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The TLS handshake failed. A recorded pin rejection takes the
    /// dedicated `CertMismatch` shape instead; this is every other
    /// handshake failure (protocol, ciphers, alerts).
    #[error("TLS handshake with {server} failed: {source}")]
    TlsHandshake {
        /// The `host:port` display string.
        server: String,
        /// The rustls error, carried for diagnostics.
        #[source]
        source: rustls::Error,
    },
    /// The server's certificate does not match the pin. A loud refusal:
    /// either the server rotated its certificate or something on the path
    /// is impersonating it (pin-stripping defense).
    #[error(
        "server certificate changed for {server}: expected {expected}, got {actual}; {pin} is now wrong. If you verified the new certificate out-of-band, update the pin, otherwise stop: something may be impersonating the server"
    )]
    CertMismatch {
        /// The `host:port` display string.
        server: String,
        /// The pinned fingerprint.
        expected: crate::pins::Fingerprint,
        /// The fingerprint the server presented.
        actual: crate::pins::Fingerprint,
        /// Where the pin came from.
        pin: PinSource,
    },
    /// The server's reply did not survive strict parsing: not UTF-8, not
    /// JSON, not the Electrum reply envelope, a mismatched reply id, or a
    /// line beyond the reply cap. Data-class: the bytes are hostile peer
    /// data, never logic.
    #[error("server {server} sent a malformed reply: {reason}")]
    MalformedReply {
        /// The `host:port` display string.
        server: String,
        /// What the reply violated.
        reason: String,
    },
}
