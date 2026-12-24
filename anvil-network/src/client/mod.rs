//! The Electrum client: one connection, one request line per transaction
//! id, one reply line back (the Electrum JSON-RPC wire, newline-delimited).
//!
//! - Wire shape: one JSON object line out, one JSON object line back, ids
//!   echoed and checked; a reply whose id does not match is a desync, not
//!   a result to assign somewhere.
//! - Strict parsing: the reply line must be UTF-8, JSON, and exactly the
//!   Electrum reply envelope (`result` string or `error` object plus `id`);
//!   hostile server bytes are data-class failures, never logic.
//! - Reply integrity: the returned hex is decoded and its computed txid
//!   checked against the requested one, so a wrong or swapped reply can
//!   never pass as the requested parent transaction.
//! - Bounded reads: a reply line past the cap is refused, so a hostile
//!   server cannot drive an unbounded allocation.

mod verify;

use crate::clock::Clock;
use crate::error::{ElectrumError, Phase};
use crate::pins::server_key;
use bitcoin::Txid;
use bitcoin::hex::FromHex as _;
use serde::{Deserialize, Serialize};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::time::Duration;
pub use verify::{CertCheck, ConnectMode, FirstUsePin};

/// The one Electrum method the client speaks.
const METHOD: &str = "blockchain.transaction.get";

/// Reply-line cap: a maximal raw transaction's hex stays far below this;
/// a line beyond it is a hostile or broken server, refused.
const REPLY_CAP_BYTES: u64 = 32 * 1024 * 1024;

/// One connected session: the secured wire and the server label the
/// error sentences use.
#[derive(Debug)]
pub struct ElectrumConnection {
    reader: BufReader<verify::Wire>,
    server: String,
    timeout: Duration,
    first_use_pin: Option<FirstUsePin>,
    next_id: u64,
}

impl ElectrumConnection {
    /// Connects to `host:port` under the chosen mode: one TCP connect,
    /// one optional TLS handshake, then newline-framed calls.
    pub fn connect(
        host: &str,
        port: u16,
        mode: &ConnectMode,
        timeout: Duration,
        clock: &impl Clock,
    ) -> Result<Self, ElectrumError> {
        let (wire, first_use_pin) = verify::connect(host, port, mode, timeout, clock)?;
        Ok(Self {
            reader: BufReader::new(wire),
            server: server_key(host, port),
            timeout,
            first_use_pin,
            next_id: 0,
        })
    }

    /// Fetches one transaction per txid, in order, over one connection.
    /// A connection-level failure (timeout, close, malformed framing)
    /// aborts the batch; a per-transaction refusal (the server's own
    /// JSON-RPC error, undecodable hex, a mismatched transaction) is a
    /// failed item and the batch continues.
    pub fn fetch_transactions(
        &mut self,
        txids: &[Txid],
        clock: &impl Clock,
    ) -> Result<Vec<FetchItem>, ElectrumError> {
        let mut items = Vec::with_capacity(txids.len());
        for txid in txids {
            items.push(self.fetch_one(txid, clock)?);
        }
        Ok(items)
    }

    /// The first-use pin recorded by this connection's connect, when the
    /// TOFU policy met this server for the first time.
    pub fn first_use_pin(&self) -> Option<&FirstUsePin> {
        self.first_use_pin.as_ref()
    }

    /// The server label (`host:port`) used in error sentences.
    pub fn server(&self) -> &str {
        &self.server
    }

    /// One request line out, one reply line back, parsed and checked.
    fn fetch_one(&mut self, txid: &Txid, clock: &impl Clock) -> Result<FetchItem, ElectrumError> {
        let deadline = verify::deadline(self.timeout, clock, &self.server, Phase::Setup)?;

        let request = RequestLine {
            id: self.next_id,
            method: METHOD,
            params: [txid.to_string()],
        };
        let mut line = serde_json::to_string(&request)
            .expect("the request line is a fixed-shape struct: serialization cannot fail");
        line.push('\n');
        self.send(line.as_bytes(), deadline, clock)?;
        let sent_id = self.next_id;
        self.next_id += 1;

        let reply = self.receive(deadline, clock, sent_id)?;
        match reply {
            ReplyLine {
                error: Some(error),
                result: _,
                id: _,
            } => Ok(FetchItem::Failed {
                txid: txid.to_string(),
                cause: FetchCause::Rpc {
                    code: error.code,
                    message: error.message,
                },
            }),
            ReplyLine {
                result: Some(hex),
                error: _,
                id: _,
            } => self.checked_hex(txid, &hex),
            ReplyLine {
                result: None,
                error: None,
                id: _,
            } => Err(ElectrumError::MalformedReply {
                server: self.server.clone(),
                reason: "the reply carried neither a result nor an error".to_owned(),
            }),
        }
    }

    /// Writes one request line within the deadline.
    fn send(
        &mut self,
        line: &[u8],
        deadline: std::time::Instant,
        clock: &impl Clock,
    ) -> Result<(), ElectrumError> {
        self.reader
            .get_mut()
            .set_timeouts(deadline, clock, &self.server, Phase::SendRequest)?;
        self.reader
            .get_mut()
            .write_all(line)
            .and_then(|()| self.reader.get_mut().flush())
            .map_err(|error| verify::io_error(&self.server, Phase::SendRequest, error))
    }

    /// Reads one bounded reply line within the deadline and checks the id.
    fn receive(
        &mut self,
        deadline: std::time::Instant,
        clock: &impl Clock,
        sent_id: u64,
    ) -> Result<ReplyLine, ElectrumError> {
        self.reader
            .get_mut()
            .set_timeouts(deadline, clock, &self.server, Phase::ReadReply)?;
        let mut raw = Vec::new();
        let read = self
            .reader
            .by_ref()
            .take(REPLY_CAP_BYTES)
            .read_until(b'\n', &mut raw)
            .map_err(|error| verify::io_error(&self.server, Phase::ReadReply, error))?;
        if read == 0 {
            return Err(ElectrumError::PeerClosed {
                server: self.server.clone(),
                phase: Phase::ReadReply,
            });
        }
        let Some(line_bytes) = raw.strip_suffix(b"\n") else {
            return Err(ElectrumError::MalformedReply {
                server: self.server.clone(),
                reason: format!(
                    "the reply line is not newline-terminated (a reply past the {REPLY_CAP_BYTES}-byte cap also lands here)"
                ),
            });
        };
        let text = std::str::from_utf8(line_bytes).map_err(|_| ElectrumError::MalformedReply {
            server: self.server.clone(),
            reason: "the reply line is not valid UTF-8".to_owned(),
        })?;
        let reply: ReplyLine =
            serde_json::from_str(text).map_err(|error| ElectrumError::MalformedReply {
                server: self.server.clone(),
                reason: format!("the reply did not match the Electrum envelope: {error}"),
            })?;
        if reply.id != sent_id {
            return Err(ElectrumError::MalformedReply {
                server: self.server.clone(),
                reason: format!(
                    "the reply id {} does not match the request id {sent_id}",
                    reply.id
                ),
            });
        }
        Ok(reply)
    }

    /// The reply's hex: decoded, and its computed txid checked against
    /// the requested one.
    fn checked_hex(&self, txid: &Txid, hex: &str) -> Result<FetchItem, ElectrumError> {
        let failed = || FetchItem::Failed {
            txid: txid.to_string(),
            cause: FetchCause::NotTransactionHex,
        };
        let raw = match Vec::from_hex(hex) {
            Ok(raw) => raw,
            Err(_) => return Ok(failed()),
        };
        let parsed: bitcoin::Transaction = match bitcoin::consensus::deserialize(&raw) {
            Ok(parsed) => parsed,
            Err(_) => return Ok(failed()),
        };
        let computed = parsed.compute_txid();
        if computed != *txid {
            return Ok(FetchItem::Failed {
                txid: txid.to_string(),
                cause: FetchCause::WrongTransaction {
                    actual_txid: computed.to_string(),
                },
            });
        }
        Ok(FetchItem::Fetched {
            txid: txid.to_string(),
            raw_hex: hex.to_owned(),
        })
    }
}

/// One fetched transaction or its per-transaction refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum FetchItem {
    /// The server returned the transaction: the raw hex, txid-checked.
    Fetched {
        /// The requested transaction id (display order).
        txid: String,
        /// The raw transaction hex the server returned.
        raw_hex: String,
    },
    /// The server refused or answered off-target; the batch continued.
    Failed {
        /// The requested transaction id (display order).
        txid: String,
        /// Why the item failed.
        cause: FetchCause,
    },
}

/// Why one transaction's fetch failed while the connection survived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum FetchCause {
    /// The server answered with a JSON-RPC error object.
    Rpc {
        /// The JSON-RPC error code the server sent.
        code: i64,
        /// The server's error message, quoted as-is.
        message: String,
    },
    /// The result field was not decodable transaction hex.
    NotTransactionHex,
    /// The decoded transaction's txid is not the requested one.
    WrongTransaction {
        /// The txid of what the server actually sent.
        actual_txid: String,
    },
}

/// One outgoing request line, serialized as the Electrum wire sends it.
#[derive(Debug, Serialize)]
struct RequestLine {
    /// Echo-checked reply id.
    id: u64,
    /// The Electrum method name.
    method: &'static str,
    /// The transaction id, display order.
    params: [String; 1],
}

/// One parsed reply line. Unknown fields (for example `jsonrpc`) are
/// ignored; the shape is checked strictly.
#[derive(Debug, Deserialize)]
struct ReplyLine {
    /// The result: the raw transaction hex (a JSON string).
    #[serde(default)]
    result: Option<String>,
    /// The server's refusal, when it refused.
    #[serde(default)]
    error: Option<ReplyError>,
    /// The echoed request id.
    id: u64,
}

/// The JSON-RPC error object of a refused call.
#[derive(Debug, Deserialize)]
struct ReplyError {
    /// The server's error code.
    code: i64,
    /// The server's error message.
    message: String,
}

#[cfg(test)]
mod tests;
