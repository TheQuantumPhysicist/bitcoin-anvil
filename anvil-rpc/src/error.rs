//! Typed failure surface of the RPC client.
//!
//! - Four failure classes, each with its own exit-code meaning at the CLI
//!   edge: transport (I/O-class), auth and RPC refusals and strict-parse
//!   failures (data-class).
//! - Error messages never carry auth material: the credential structs do
//!   not implement Display, and the error variants hold no credential
//!   fields.

use thiserror::Error;

/// The phases of one RPC call, named so every failure can say where it died.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display)]
pub enum Phase {
    /// Deriving the deadline or resolving credentials before connecting.
    Setup,
    /// Opening the TCP connection.
    Connect,
    /// Sending the request bytes.
    SendRequest,
    /// Reading the response status line and headers.
    ReadResponseHead,
    /// Reading the response body.
    ReadResponseBody,
}

/// The typed error set of a `Client` call.
#[derive(Debug, Error)]
pub enum RpcError {
    /// The transport failed: connect, send, framing, or an HTTP status that
    /// carried no JSON-RPC error body. I/O-class at the CLI edge.
    #[error("node transport failed: {0}")]
    Transport(#[from] TransportError),
    /// The cookie file could not be read or parsed. Data-class: the node
    /// was never the problem, the local credential source was.
    #[error("cookie auth failed: {0}")]
    Cookie(#[from] CookieError),
    /// The node rejected the credentials. The message names the HTTP status
    /// and nothing else: credentials are never echoed in any form.
    #[error("node rejected the credentials (HTTP {status}); auth material is never echoed")]
    Auth {
        /// The HTTP status the node answered with.
        status: u16,
    },
    /// The node answered with a JSON-RPC error object: the call itself was
    /// refused (unknown method, policy rejection, ...). Data-class: this is
    /// the node's verdict, not an I/O failure.
    #[error("node refused the call (RPC error {code}): {message}")]
    Rpc {
        /// The JSON-RPC error code the node sent.
        code: i64,
        /// The node's error message, quoted as-is.
        message: String,
    },
    /// The node's response did not survive strict parsing. Data-class: a
    /// node that sends malformed data is misbehaving, and the bytes are
    /// data, never logic.
    #[error("node response failed strict parsing: {0}")]
    Parse(#[from] ParseError),
}

/// Transport-layer failures.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The host name did not resolve to any address.
    #[error("host name did not resolve to any address")]
    HostUnresolved,
    /// The call ran past the configured timeout during the named phase.
    #[error("node call timed out during {phase}")]
    Timeout {
        /// The phase that ran out of time.
        phase: Phase,
    },
    /// The socket failed I/O during the named phase.
    #[error("connection I/O failed during {phase}")]
    Io {
        /// The phase the I/O was in.
        phase: Phase,
        /// The OS error, carried for diagnostics.
        #[source]
        source: std::io::Error,
    },
    /// The node closed the connection during the named phase.
    #[error("node closed the connection during {phase}")]
    PeerClosed {
        /// The phase the close happened in.
        phase: Phase,
    },
    /// The node answered with an HTTP status that carried no parseable
    /// JSON-RPC error body.
    #[error("node answered HTTP {status} without a JSON-RPC error body")]
    HttpStatus {
        /// The HTTP status the node answered with.
        status: u16,
    },
    /// The node sent a chunked response. Bitcoin Core answers with
    /// Content-Length framing; chunked transfer is not implemented and is
    /// refused instead of misread.
    #[error(
        "node sent chunked transfer encoding; only Content-Length framing is supported (Bitcoin Core uses Content-Length)"
    )]
    ChunkedUnsupported,
    /// The node sent no Content-Length header, so the body length is
    /// unknowable under Content-Length framing.
    #[error("node response has no Content-Length header")]
    ContentLengthMissing,
    /// The node declared a body larger than the response cap. An unbounded
    /// allocation on a hostile node response is exactly the denial-of-service
    /// shape the threat model forbids.
    #[error("node declared a response body of {declared} bytes, above the {cap}-byte cap")]
    BodyTooLarge {
        /// The body length the node declared.
        declared: u64,
        /// The client's response-body cap.
        cap: u64,
    },
    /// The response head violated HTTP framing.
    #[error("node sent malformed HTTP framing: {reason}")]
    MalformedHeaders {
        /// Why the head was rejected.
        reason: &'static str,
    },
}

impl PartialEq for TransportError {
    /// Variant-shape equality: the OS error has no PartialEq, so the Io
    /// case compares by phase and error KIND (tests assert the shape, not
    /// the message text).
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (TransportError::HostUnresolved, TransportError::HostUnresolved) => true,
            (TransportError::Timeout { phase: a }, TransportError::Timeout { phase: b }) => a == b,
            (TransportError::PeerClosed { phase: a }, TransportError::PeerClosed { phase: b }) => {
                a == b
            }
            (
                TransportError::HttpStatus { status: a },
                TransportError::HttpStatus { status: b },
            ) => a == b,
            (TransportError::ChunkedUnsupported, TransportError::ChunkedUnsupported) => true,
            (TransportError::ContentLengthMissing, TransportError::ContentLengthMissing) => true,
            (
                TransportError::BodyTooLarge {
                    declared: a,
                    cap: x,
                },
                TransportError::BodyTooLarge {
                    declared: b,
                    cap: y,
                },
            ) => a == b && x == y,
            (
                TransportError::MalformedHeaders { reason: a },
                TransportError::MalformedHeaders { reason: b },
            ) => a == b,
            (
                TransportError::Io {
                    phase: a,
                    source: x,
                },
                TransportError::Io {
                    phase: b,
                    source: y,
                },
            ) => a == b && x.kind() == y.kind(),
            _ => false,
        }
    }
}

impl Eq for TransportError {}

/// Strict-parse failures that are not serde errors.
#[derive(Debug, Error)]
pub enum ParseError {
    /// The body was not valid JSON, or did not match the typed response
    /// shape (serde's message names the exact field or type).
    #[error("response body is not valid JSON of the expected shape: {source}")]
    Json {
        /// The serde diagnostic.
        #[from]
        #[source]
        source: serde_json::Error,
    },
    /// The response's id did not match the request's id: the body may not
    /// be the answer to our request at all.
    #[error("response id {actual:?} did not match the request id {expected:?}")]
    IdMismatch {
        /// The id the response carried (None: absent or null).
        actual: Option<String>,
        /// The id we sent.
        expected: String,
    },
    /// The node sent a result AND an error object together, a shape the
    /// JSON-RPC reply format does not define.
    #[error("node sent result and error together (RPC error {code})")]
    ResultWithError {
        /// The error code of the impossible pair.
        code: i64,
    },
    /// The node answered success with a null result where the method's
    /// response type requires a value.
    #[error("node answered success with a null result where a value was required")]
    UnexpectedNullResult,
}

/// Config-file failures.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The file was not valid JSON of the config schema.
    #[error("config is not valid JSON of the config schema: {source}")]
    Json {
        /// The serde diagnostic.
        #[from]
        #[source]
        source: serde_json::Error,
    },
    /// The host was empty: a node is required for every rpc command.
    #[error("config host must not be empty")]
    HostEmpty,
    /// A zero-second timeout can never succeed; refusing it at parse time
    /// keeps the failure a config error, not a runtime timeout.
    #[error("config timeout_seconds must be at least 1")]
    ZeroTimeout,
}

/// Decimal amount-token failures. Tokens are money: every refusal names the
/// token and the shape rule, never a coerced value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AmountError {
    /// The token was not `<digits>[.<digits>]` (sign, exponent, spaces, or
    /// other characters present, or an empty token).
    #[error("amount token {token:?} is not a decimal number of the shape <digits>[.<digits>]")]
    Malformed {
        /// The rejected token; the token is an amount, not auth material.
        token: String,
    },
    /// More fractional digits than are exactly representable in satoshis.
    #[error(
        "amount token {token:?} has more than {max} fractional digits, so it is not exactly representable in satoshis"
    )]
    TooManyFractionDigits {
        /// The rejected token.
        token: String,
        /// The fractional-digit cap (8).
        max: u32,
    },
    /// The token exceeds the u64 satoshi range.
    #[error("amount token {token:?} exceeds the satoshi range")]
    Overflow {
        /// The rejected token.
        token: String,
    },
}

/// Cookie-file failures. The file's content is auth material: the malformed
/// variant never echoes it.
#[derive(Debug, Error)]
pub enum CookieError {
    /// The cookie file could not be read.
    #[error("cookie file {path:?} could not be read: {source}")]
    Io {
        /// The path that failed; the path is configuration, not auth
        /// material.
        path: std::path::PathBuf,
        /// The OS error, carried for diagnostics.
        #[source]
        source: std::io::Error,
    },
    /// The cookie file did not have the `<user>:<pass>` shape; the content
    /// is auth material and is never echoed.
    #[error(
        "cookie file content is malformed: expected <user>:<pass>; the content is auth material and is not echoed"
    )]
    Malformed,
}
