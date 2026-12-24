//! The TOFU pin store: server-certificate fingerprints, recorded on first
//! use, required to match on every later connect.
//!
//! - File format: one entry per line, `server fingerprint`, both tokens
//!   whitespace-separated; `#` comment lines and blank lines are skipped;
//!   anything else is a loud malformed-line refusal (a silently skipped
//!   line could hide a stripped pin).
//! - The `server` token is the normalized `host:port` (IPv6 hosts are
//!   bracketed), so one host's two ports pin independently.
//! - Two different fingerprints for one server is a conflict refusal: the
//!   client will not pick a side of an edit it did not make.

use crate::error::ElectrumError;
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hex::DisplayHex as _;
use std::path::{Path, PathBuf};

/// The default pin store: `~/.anvil/known-electrum-hosts`.
pub fn default_known_hosts_path() -> Result<PathBuf, ElectrumError> {
    let home = std::env::home_dir().ok_or(ElectrumError::HomeUnknown)?;
    Ok(home.join(".anvil").join("known-electrum-hosts"))
}

/// A SHA-256 fingerprint of one server certificate's DER bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Hashes raw certificate bytes (the DER form) into a fingerprint.
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::hash(bytes).to_byte_array())
    }

    /// Parses the 64-hex-digit fingerprint text of a pin-store line.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes: [u8; 32] = bitcoin::hex::FromHex::from_hex(text).ok()?;
        Some(Self(bytes))
    }

    /// The raw 32 bytes, for comparisons and report fields.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0.as_slice().as_hex())
    }
}

/// The normalized `host:port` key of one pin-store entry: lowercase host,
/// IPv6 hosts bracketed so the port separator stays unambiguous.
pub fn server_key(host: &str, port: u16) -> String {
    let lowered = host.to_lowercase();
    if lowered.contains(':') {
        format!("[{lowered}]:{port}")
    } else {
        format!("{lowered}:{port}")
    }
}

/// The pin store: read and record server-certificate fingerprints.
#[derive(Debug, Clone)]
pub struct KnownHosts {
    path: PathBuf,
}

impl KnownHosts {
    /// A store at an explicit path (the default path is
    /// [`default_known_hosts_path`]).
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// The store file's path, for error sentences and tests.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The pinned fingerprint for one server, or none on first use. A
    /// missing file is "no pins yet", not an error.
    pub fn pin_for(&self, server: &str) -> Result<Option<Fingerprint>, ElectrumError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ElectrumError::PinStoreUnreadable {
                    path: self.path.clone(),
                    source: error,
                });
            }
        };
        // The whole file is validated on every read, not just up to the
        // first match: a malformed line anywhere is a loud refusal, so a
        // stripped pin cannot hide behind an earlier line.
        let mut matched: Option<Fingerprint> = None;
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let reason = |why: &'static str| ElectrumError::PinStoreMalformed {
                path: self.path.clone(),
                line: index + 1,
                reason: why,
            };
            let Some((entry_server, entry_fingerprint)) = line.split_once(' ') else {
                return Err(reason("the line is not two whitespace-separated tokens"));
            };
            let entry_server = entry_server.trim();
            let entry_fingerprint = entry_fingerprint.trim();
            if entry_fingerprint.is_empty() || entry_server.is_empty() {
                return Err(reason("the line has an empty server or fingerprint token"));
            }
            let entry_fingerprint = Fingerprint::from_hex(entry_fingerprint)
                .ok_or_else(|| reason("the fingerprint is not 64 hex digits"))?;
            if entry_server == server {
                match matched {
                    Some(existing) if existing != entry_fingerprint => {
                        return Err(ElectrumError::PinStoreConflict {
                            path: self.path.clone(),
                            server: server.to_owned(),
                            existing,
                            conflicting: entry_fingerprint,
                        });
                    }
                    _ => matched = Some(entry_fingerprint),
                }
            }
        }
        Ok(matched)
    }

    /// Appends one `server fingerprint` line, creating the file (and its
    /// `.anvil` parent) as needed.
    pub fn record(&self, server: &str, fingerprint: &Fingerprint) -> Result<(), ElectrumError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ElectrumError::PinStoreWrite {
                path: self.path.clone(),
                source,
            })?;
        }
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)
            .map_err(|source| ElectrumError::PinStoreWrite {
                path: self.path.clone(),
                source,
            })?;
        writeln!(file, "{server} {fingerprint}").map_err(|source| ElectrumError::PinStoreWrite {
            path: self.path.clone(),
            source,
        })
    }
}

#[cfg(test)]
mod tests;
