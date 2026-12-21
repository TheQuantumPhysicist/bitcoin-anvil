//! The typed RPC client: one call, one connection, one strict parse.
//!
//! - [`Client`] carries the resolved connection facts; every call opens its
//!   own TCP connection with `Connection: close`. No pooling, no state, no
//!   background traffic: a call happens when the caller asks for it.
//! - Classification of the reply happens in one place ([`Client::call`]):
//!   auth statuses, JSON-RPC error objects under any non-auth status (Core
//!   maps JSON-RPC errors onto 400/404/500 bodies), and strict envelope
//!   parsing.

use crate::auth::Auth;
use crate::clock::{Clock as _, RealClock};
use crate::error::{Phase, RpcError, TransportError};
use crate::http::{self, HttpRequest};
use crate::jsonrpc;
use anvil_chain::ChainProfile;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// The resolved connection facts of one node.
pub struct Client {
    /// Host as configured (the Host header echoes it).
    host: String,
    /// Resolved port (config port or the profile's Core default).
    port: u16,
    /// The credential source; read per request.
    auth: Auth,
    /// One shared deadline budget for connect and the whole exchange.
    timeout: Duration,
}

impl Client {
    /// Builds a client over already-resolved connection facts.
    pub fn new(host: String, port: u16, auth: Auth, timeout: Duration) -> Self {
        Self {
            host,
            port,
            auth,
            timeout,
        }
    }

    /// Runs one RPC call: credentials, connect, exchange, classify, parse.
    /// `None` is a null result on a success envelope (legal for null-result
    /// methods like `sendrawtransaction`).
    pub fn call<P, T>(&self, method: &'static str, params: P) -> Result<Option<T>, RpcError>
    where
        P: serde::Serialize,
        T: serde::de::DeserializeOwned,
    {
        let credentials = self.auth.credentials()?;
        let request = jsonrpc::Request {
            jsonrpc: jsonrpc::JSONRPC_VERSION,
            id: jsonrpc::REQUEST_ID,
            method,
            params,
        };
        // Static strings and tuples of strings/integers cannot fail to
        // serialize; a failure here would be a code bug, not node behavior.
        let body = serde_json::to_vec(&request)
            .expect("request serialization is infallible for static params");
        let deadline =
            RealClock
                .monotonic_now()
                .checked_add(self.timeout)
                .ok_or(TransportError::Timeout {
                    phase: Phase::Setup,
                })?;
        let mut stream = self.connect(deadline)?;
        stream
            .set_nodelay(true)
            .map_err(|source| TransportError::Io {
                phase: Phase::Connect,
                source,
            })?;
        let host_header = format!("{}:{}", self.host, self.port);
        let response = http::exchange(
            &mut stream,
            HttpRequest {
                host_header: &host_header,
                authorization: &credentials.basic_header_value(),
                body: &body,
            },
            deadline,
            &RealClock,
        )?;
        self.classify(response)
    }

    /// Connects to the first reachable resolved address under the deadline.
    fn connect(&self, deadline: Instant) -> Result<TcpStream, TransportError> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|_| TransportError::HostUnresolved)?
            .collect();
        let mut last: Option<std::io::Error> = None;
        for addr in addrs {
            match TcpStream::connect_timeout(
                &addr,
                crate::http::remaining(&RealClock, deadline, Phase::Connect)?,
            ) {
                Ok(stream) => return Ok(stream),
                Err(source) if source.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(TransportError::Timeout {
                        phase: Phase::Connect,
                    });
                }
                Err(source) => last = Some(source),
            }
        }
        Err(TransportError::Io {
            phase: Phase::Connect,
            source: last.expect(
                "the address list is never empty: resolution yields at least one or errors",
            ),
        })
    }

    /// One classification point for a reply: auth statuses, then the
    /// envelope (Core maps JSON-RPC errors onto 400/404/500 bodies, so the
    /// error object is honored under any non-auth status).
    fn classify<T>(&self, response: http::HttpResponse) -> Result<Option<T>, RpcError>
    where
        T: serde::de::DeserializeOwned,
    {
        match response.status {
            401 | 403 => {
                return Err(RpcError::Auth {
                    status: response.status,
                });
            }
            _ => {}
        }
        let envelope: jsonrpc::Envelope<T> = match serde_json::from_slice(&response.body) {
            Ok(envelope) => envelope,
            Err(source) => {
                return if response.status == 200 {
                    Err(RpcError::Parse(source.into()))
                } else {
                    // Not JSON, and not a success status: the status is the
                    // only fact this peer gave us.
                    Err(RpcError::Transport(TransportError::HttpStatus {
                        status: response.status,
                    }))
                };
            }
        };
        if response.status != 200 && envelope.error.is_none() {
            // A non-200 status with a success-shaped body is a peer we
            // cannot trust with a typed result; refuse rather than guess.
            return Err(RpcError::Transport(TransportError::HttpStatus {
                status: response.status,
            }));
        }
        envelope.into_result()
    }
}

/// The chain name Core reports in `getblockchaininfo.chain` for each chain
/// profile (Core `src/chainparams.cpp`, `CBaseChainParams`). This is the
/// profile-vs-node sanity anchor: the CLI refuses a node whose chain does
/// not match the selected profile, naming both sides.
pub fn expected_chain_name(profile: ChainProfile) -> &'static str {
    match profile {
        ChainProfile::Mainnet => "main",
        ChainProfile::Testnet3 => "test",
        ChainProfile::Testnet4 => "testnet4",
        ChainProfile::Signet => "signet",
        ChainProfile::Regtest => "regtest",
        // The reference node (Bitcoin Knots tag v29.4.1.knots20260508, a
        // Bitcoin-chainparams build with the BLAKE2b feature
        // flag-activated) reports Bitcoin's chain name; the fork keeps
        // Bitcoin's identity (paulscode/btcd-blake2b chaincfg/params.go).
        ChainProfile::Xbt => "main",
    }
}

#[cfg(test)]
mod tests;
