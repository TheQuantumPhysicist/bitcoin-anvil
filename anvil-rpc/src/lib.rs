//! Optional Bitcoin Core RPC client for Bitcoin Anvil: one typed JSON-RPC
//! call per explicit user action, strictly parsed responses, exact money.
//!
//! - Nothing here dials out on its own: the only network action is a
//!   `Client` call, made on explicit user action (spec section 16).
//! - Transport is hand-rolled HTTP/1.1 over std TCP with Content-Length
//!   framing. No TLS: the target is the user's own node over loopback or a
//!   private VPN/Tor transport the user controls (threat model: traffic
//!   transport is the user's choice); an unencrypted channel to a remote
//!   host would expose credentials and queries, so remote nodes need a
//!   tunnel, not this client.
//! - No retries with backoff: every call is one explicit user action. A
//!   silent retry would re-send a broadcast the user confirmed exactly once.
//! - Auth material enters as constructor arguments (the CLI reads standard
//!   input or a cookie file) and is never echoed: no Display, redacted
//!   Debug, nothing in error messages.
//! - Money is exact: decimal amount tokens from the node are parsed with
//!   integer arithmetic into satoshis; no float is ever constructed.
//! - Every response is parsed into typed structs; there is no loose wire
//!   value in the API, and unknown response bytes are data, never logic.

#![forbid(unsafe_code)]

mod amount;
mod auth;
mod client;
mod clock;
mod config;
mod error;
mod http;
mod jsonrpc;
mod methods;

pub use auth::{Auth, UsernamePassword};
pub use client::{Client, expected_chain_name};
pub use clock::{Clock, RealClock};
pub use config::{AuthConfig, Config, DEFAULT_TIMEOUT_SECONDS};
pub use error::{ConfigError, CookieError, ParseError, Phase, RpcError, TransportError};
pub use methods::{
    BlockchainInfo, FeeView, MempoolEntry, RawTransactionVerbose, Replaceable, ScriptPubKeyInfo,
    SmartFeeEstimate, TxOutInfo, estimate_smart_fee, get_blockchain_info, get_mempool_entry,
    get_raw_transaction_verbose, get_tx_out, send_raw_transaction,
};

#[cfg(test)]
mod test_util;
