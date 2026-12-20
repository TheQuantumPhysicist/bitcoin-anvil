//! The JSON-RPC wire envelope over HTTP.
//!
//! - Requests are Core's JSON-RPC "1.0" dialect: a fixed id, a method name,
//!   positional params serialized from typed values (strings, integers,
//!   tuples as arrays). No `serde_json::json!` escapes anywhere.
//! - Replies are parsed into [`Envelope`]: `result`, `error`, `id` with
//!   unknown fields DENIED (the reply format is fixed; a new field is a
//!   protocol event we refuse, not ignore). Core's result OBJECTS tolerate
//!   unknown fields (Core adds fields in minor releases) -- the strictness
//!   line is drawn at the envelope and at every field we consume.

use crate::error::ParseError;

/// The fixed request id. Core echoes it; a reply with any other id is not
/// the answer to our request.
pub const REQUEST_ID: &str = "anvil-rpc";

/// Core's dialect string. Core's HTTP JSON-RPC handler is 1.0-style:
/// positional params, no batch, `result`/`error`/`id` replies.
pub const JSONRPC_VERSION: &str = "1.0";

/// One outgoing request. `params` serializes as a JSON array (tuples and
/// arrays do), so the wire shape stays positional like Core's API.
#[derive(Debug, serde::Serialize)]
pub struct Request<P>
where
    P: serde::Serialize,
{
    /// The dialect marker.
    pub jsonrpc: &'static str,
    /// The fixed request id.
    pub id: &'static str,
    /// The RPC method name.
    pub method: &'static str,
    /// Positional params.
    pub params: P,
}

/// The node's error object (code + message). Core may add fields (a
/// `data` member on some paths); they are tolerated, never consumed.
#[derive(Debug, serde::Deserialize)]
pub struct RpcErrorObject {
    /// The JSON-RPC error code.
    pub code: i64,
    /// The node's error message.
    pub message: String,
}

/// One parsed reply envelope. The `deny_unknown_fields` is the cheap strict
/// win: the reply shape is fixed by the protocol, so a new member means a
/// node or proxy we did not bargain for.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(deserialize = "T: serde::de::Deserialize<'de>"))]
pub struct Envelope<T> {
    /// The result on success; null on error (and for null-result methods).
    pub result: Option<T>,
    /// The error object on refusal.
    pub error: Option<RpcErrorObject>,
    /// The echoed request id.
    pub id: Option<String>,
}

impl<T> Envelope<T>
where
    T: serde::de::DeserializeOwned,
{
    /// Classifies the envelope into its one outcome: a result (possibly
    /// null for null-result methods), a typed refusal, or a parse error.
    /// The full (result, error) pair is decided HERE, once.
    pub fn into_result(self) -> Result<Option<T>, crate::error::RpcError> {
        if self.id.as_deref() != Some(REQUEST_ID) {
            return Err(ParseError::IdMismatch {
                actual: self.id,
                expected: REQUEST_ID.to_owned(),
            }
            .into());
        }
        match (self.result, self.error) {
            (result, None) => Ok(result),
            (None, Some(error)) => Err(crate::error::RpcError::Rpc {
                code: error.code,
                message: error.message,
            }),
            (Some(_), Some(error)) => Err(ParseError::ResultWithError { code: error.code }.into()),
        }
    }
}

#[cfg(test)]
mod tests;
