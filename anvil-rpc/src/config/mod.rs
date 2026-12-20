//! The RPC connection config file: a typed JSON schema the user owns.
//!
//! - Host is required; port defaults to the profile's Core RPC port;
//!   timeout defaults to [`DEFAULT_TIMEOUT_SECONDS`].
//! - Auth names the credential SOURCE only: a cookie-file path, or the
//!   standard-input user/pass flow. No credential value ever appears in
//!   the file.

use crate::error::ConfigError;
use anvil_chain::ChainProfile;
use std::time::Duration;

/// Default RPC timeout, in seconds, when the config omits one. One explicit
/// interactive command; 10 seconds covers a busy node without hanging a
/// terminal session.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 10;

/// The parsed config file.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Host name or IP of the user's node (loopback or a private transport).
    pub host: String,
    /// TCP port; None resolves to the profile's default RPC port.
    pub port: Option<u16>,
    /// Whole-call timeout budget in seconds; None resolves to the default.
    pub timeout_seconds: Option<u64>,
    /// The credential source.
    pub auth: AuthConfig,
}

/// The auth section of the config file.
#[derive(Debug, serde::Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum AuthConfig {
    /// Cookie-file auth (Core's default): the path of the node's
    /// `<datadir>/<chain>/.cookie` file.
    CookieFile {
        /// The cookie file path.
        path: std::path::PathBuf,
    },
    /// The CLI reads the user name and password from standard input at run
    /// time (one line each). No credential value is ever stored in the file.
    UserPassStdin,
}

impl Config {
    /// Parses and validates one config file's text.
    pub fn from_json_str(text: &str) -> Result<Config, ConfigError> {
        let config: Config = serde_json::from_str(text)?;
        if config.host.is_empty() {
            return Err(ConfigError::HostEmpty);
        }
        if config.timeout_seconds == Some(0) {
            return Err(ConfigError::ZeroTimeout);
        }
        Ok(config)
    }

    /// The effective port: the config's explicit port, else the profile's
    /// Core default (anvil-chain params, sourced from Core's
    /// chainparamsbase.cpp).
    pub fn effective_port(&self, profile: ChainProfile) -> u16 {
        self.port
            .unwrap_or_else(|| profile.params().default_rpc_port)
    }

    /// The effective timeout.
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds.unwrap_or(DEFAULT_TIMEOUT_SECONDS))
    }
}

#[cfg(test)]
mod tests;
