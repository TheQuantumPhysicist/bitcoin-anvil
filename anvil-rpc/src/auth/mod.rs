//! RPC credentials: user/password pairs and cookie files.
//!
//! - The CLI reads credentials from standard input or a cookie file; this
//!   module only receives them as constructor arguments. There is no argv
//!   or environment form anywhere in the stack (spec section 18: argv and
//!   the process environment leak via shell history and process listing).
//! - Auth material is never echoed: no Display, a redacted Debug, and no
//!   error variant carries a credential field.

use crate::error::CookieError;
use bitcoin::base64::Engine as _;
use std::fmt;

/// One RPC credential pair. Constructed by the caller (CLI standard input,
/// cookie file, or a test fixture); never parsed from anywhere itself.
pub struct UsernamePassword {
    /// The RPC user name (Core's `rpcuser`, or the cookie's fixed user).
    username: String,
    /// The RPC password (Core's `rpcpassword`, or the cookie's random hex).
    password: String,
}

impl UsernamePassword {
    /// Builds a credential pair from parts the caller owns.
    pub fn new(username: String, password: String) -> Self {
        Self { username, password }
    }

    /// Parses one cookie-file line of Core's `<user>:<pass>` shape. The
    /// password may itself contain colons, so the SPLIT is at the first
    /// colon; the line content is auth material and is never echoed.
    pub fn from_cookie_line(line: &str) -> Result<Self, CookieError> {
        let trimmed = line.trim();
        let Some((username, password)) = trimmed.split_once(':') else {
            return Err(CookieError::Malformed);
        };
        Ok(Self::new(username.to_owned(), password.to_owned()))
    }

    /// The HTTP Authorization header value: `Basic <base64 user:pass>`.
    /// Built fresh per request and never stored on the client, so the
    /// header bytes outlive nothing.
    pub fn basic_header_value(&self) -> String {
        let joined = format!("{}:{}", self.username, self.password);
        format!(
            "Basic {}",
            bitcoin::base64::engine::general_purpose::STANDARD.encode(joined)
        )
    }
}

impl fmt::Debug for UsernamePassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UsernamePassword(<redacted>)")
    }
}

/// The credential source of one client.
pub enum Auth {
    /// A cookie file, read at request time: Core rewrites the cookie on
    /// every restart, so reading per request follows the rotation instead
    /// of caching a stale value.
    CookieFile(std::path::PathBuf),
    /// A caller-supplied pair (the CLI's standard-input path).
    Credentials(UsernamePassword),
}

impl Auth {
    /// Resolves the credentials for one request. The cookie file is read
    /// here, per request, never cached: rotation-safe and stateless.
    pub fn credentials(&self) -> Result<UsernamePassword, CookieError> {
        match self {
            Auth::Credentials(credentials) => Ok(UsernamePassword::new(
                credentials.username.clone(),
                credentials.password.clone(),
            )),
            Auth::CookieFile(path) => {
                let line = std::fs::read_to_string(path).map_err(|source| CookieError::Io {
                    path: path.clone(),
                    source,
                })?;
                UsernamePassword::from_cookie_line(&line)
            }
        }
    }
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::CookieFile(path) => write!(f, "Auth::CookieFile({path:?})"),
            Auth::Credentials(_) => f.write_str("Auth::Credentials(<redacted>)"),
        }
    }
}

#[cfg(test)]
mod tests;
