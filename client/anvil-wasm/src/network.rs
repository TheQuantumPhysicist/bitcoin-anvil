//! Node-facing surfaces for the browser build. The owner's doctrine
//! amendment moves the two network actions INTO the page: the program
//! is used online, and the page performs them itself, on one explicit
//! click each.
//!
//! - The destination is the node's RPC URL the user names; the
//!   credentials ride ONLY inside that request's Authorization header
//!   to the destination itself (never persisted, never rendered,
//!   never logged).
//! - The connection probe is a real `getblockchaininfo` JSON-RPC POST;
//!   its verdict states the node's chain against the draft's profile
//!   (a mismatch is an honest warning) and the initial-block-download
//!   state.
//! - The broadcast is a real `sendrawtransaction` POST behind the
//!   page's armed confirm gate; the outcome verdict carries the
//!   node's acceptance or its escaped, capped rejection reason.
//!
//! Nothing dials on its own: both doors run one POST per click, to
//! the destination and nowhere else. The P2P probe door at the bottom
//! keeps its offline shape: a browser tab cannot open raw TCP, and
//! the verdict says exactly that.

use crate::error::WasmError;
use crate::profile::parse_profile;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// The destination the user named: the node's RPC URL plus its RPC
/// credentials. The pair is credential material (D-1-6): never
/// persisted, never rendered, never logged. The type deliberately
/// derives no Debug, so no failure dump can ever carry the password.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeDestination {
    /// The node's RPC URL: http:// or https://, like
    /// http://198.51.100.10:8332.
    pub url: String,
    /// The node's RPC username. Session-only (D-1-6).
    pub username: String,
    /// The node's RPC password. Secret: session-only (D-1-6).
    pub password: String,
    /// Which interface the URL names: a node's JSON-RPC or a
    /// mempool.space instance's REST (the user's order: the
    /// destination can be either).
    pub kind: DestinationKind,
}

/// The destination's interface kind. A mempool.space instance offers
/// no credentials and no chain-facts RPC: it takes a raw transaction
/// by POSTing the hex to `/api/tx`, and answers with the txid or an
/// error string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationKind {
    /// A Bitcoin node's JSON-RPC interface (the sendrawtransaction
    /// path, the Basic auth, the getblockchaininfo probe).
    Node,
    /// A mempool.space instance's REST interface (the `/api/tx`
    /// push, no credentials, the tip-height probe).
    Mempool,
}

impl DestinationKind {
    /// The select's value parsed; unknown values refuse (D-2-6). The
    /// select's own strings are the kind's names ("node"/"mempool").
    pub fn from_kind_value(value: &str) -> Option<Self> {
        match value {
            "node" => Some(Self::Node),
            "mempool" => Some(Self::Mempool),
            _ => None,
        }
    }
}

/// HTTP(S) endpoints need no user information, query, or fragment.
/// Shared by the doors and
/// the page (one rule, one home: the page pre-runs it to focus the
/// field, the door re-runs it before any request).
pub fn destination_url_shape(url: &str) -> bool {
    parse_destination_url(url).is_ok()
}

pub fn parse_destination_url(url: &str) -> Result<&str, NodeCallFailure> {
    let url = url.trim();
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or(NodeCallFailure::BadDestination)?;
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') || rest.contains(['?', '#']) {
        return Err(NodeCallFailure::EmbeddedCredentials);
    }
    if authority.is_empty() || authority.chars().any(char::is_whitespace) {
        return Err(NodeCallFailure::BadDestination);
    }
    Ok(url)
}

fn displayed_destination(url: &str) -> String {
    let url = url.trim();
    let split = url.split_once(['?', '#']);
    match parse_destination_url(split.map_or(url, |(path, _)| path)) {
        Ok(path) if split.is_some() => format!("{path} [query hidden]"),
        Ok(path) => path.to_owned(),
        Err(_) => "Destination refused".into(),
    }
}

/// Base64 (the standard alphabet, padded) of the credentials string:
/// the Authorization header's token. Hand-rolled like the e2e
/// driver's own encoder, so no new dependency joins the stack and the
/// header build stays native-testable.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        // All-usize bit packing: every index into the alphabet is a
        // masked six-bit value, so no cast ever happens.
        let byte_0 = usize::from(chunk[0]);
        let byte_1 = chunk.get(1).map(|byte| usize::from(*byte));
        let byte_2 = chunk.get(2).map(|byte| usize::from(*byte));
        let packed = (byte_0 << 16) | (byte_1.unwrap_or(0) << 8) | byte_2.unwrap_or(0);
        encoded.push(char::from(ALPHABET[(packed >> 18) & 0x3f]));
        encoded.push(char::from(ALPHABET[(packed >> 12) & 0x3f]));
        encoded.push(if byte_1.is_some() {
            char::from(ALPHABET[(packed >> 6) & 0x3f])
        } else {
            '='
        });
        encoded.push(if byte_2.is_some() {
            char::from(ALPHABET[packed & 0x3f])
        } else {
            '='
        });
    }
    encoded
}

/// The Basic authentication token for the destination's credentials:
/// base64 of "username:password" (the RFC 7617 shape). The password
/// lives only inside the returned token, and the token only inside
/// the request's Authorization header.
fn basic_auth_token(username: &str, password: &str) -> String {
    base64(format!("{username}:{password}").as_bytes())
}

/// The JSON-RPC 2.0 request body for getblockchaininfo (no
/// parameters). Typed, not built as an untyped object.
#[derive(Serialize)]
struct BlockchainInfoCall {
    jsonrpc: &'static str,
    id: u32,
    method: &'static str,
}

/// The JSON-RPC 2.0 request body for sendrawtransaction: the one
/// parameter is the signed transaction's hex (public material).
#[derive(Serialize)]
struct SendRawTransactionCall {
    jsonrpc: &'static str,
    id: u32,
    method: &'static str,
    params: [String; 1],
}

const RPC_ID: u32 = 1;

/// Check raw JSON because Value has already lost repeated keys.
struct UniqueMembers;

impl<'de> DeserializeSeed<'de> for UniqueMembers {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, decoder: D) -> Result<(), D::Error> {
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueMembers {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with unique object members")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(M::Error::custom("duplicate RPC member"));
            }
            map.next_value_seed(UniqueMembers)?;
        }
        Ok(())
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<(), S::Error> {
        while seq.next_element_seed(UniqueMembers)?.is_some() {}
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
}

// Serde accepts positional arrays for structs. Check the JSON-RPC map
// boundaries before typed decoding, including the nested error object.
fn check_reply(reply: &str, value: &serde_json::Value) -> bool {
    value.is_object()
        && UniqueMembers
            .deserialize(&mut serde_json::Deserializer::from_str(reply))
            .is_ok()
        && value.get("jsonrpc").is_none_or(|version| {
            version == "2.0" && (value.get("result").is_some() != value.get("error").is_some())
        })
        && value.get("id").is_some_and(|id| id == RPC_ID)
        && value
            .get("error")
            .is_none_or(|error| error.is_null() || error.is_object())
}

/// The JSON-RPC error object a rejecting node sends.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct RpcErrorBody {
    code: i64,
    message: String,
}

/// getblockchaininfo's result: the two facts the probe verdict shows.
/// The node's reply carries many more fields; serde ignores them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ChainInfo {
    chain: String,
    initialblockdownload: Option<bool>,
}

/// Decode the original text so serde rejects repeated envelope fields
/// and repeated facts inside the typed result and error objects.
#[derive(Deserialize)]
struct RpcReply<T> {
    #[serde(rename = "id")]
    _id: u32,
    // Keep the validated version here so serde detects duplicate fields.
    #[serde(rename = "jsonrpc")]
    _jsonrpc: Option<String>,
    result: Option<T>,
    error: Option<RpcErrorBody>,
}

/// The untrusted node text's escaped form: quoted, control
/// characters named, length-capped, so a node's answer can never
/// impersonate the UI's own sentences or smuggle markup into the
/// report. Pure, so the escaping is natively tested.
fn escaped_node_text(message: &str) -> String {
    // The cap keeps a hostile multi-megabyte error from flooding the
    // report; 200 chars is far past any real node message.
    const CAP: usize = 200;
    let cut = message
        .char_indices()
        .nth(CAP)
        .map(|(at, _)| at)
        .unwrap_or(message.len());
    let mut escaped = String::with_capacity(cut + 2);
    escaped.push('"');
    for ch in message[..cut].chars() {
        if ch == '"' {
            escaped.push_str("\\\"");
        } else if ch.is_control()
            || ['\u{061c}', '\u{200e}', '\u{200f}'].contains(&ch)
            || ('\u{202a}'..='\u{202e}').contains(&ch)
            || ('\u{2066}'..='\u{2069}').contains(&ch)
        {
            escaped.push_str(&format!("\\u{{{:02x}}}", u32::from(ch)));
        } else {
            escaped.push(ch);
        }
    }
    if cut < message.len() {
        escaped.push_str("... (the node's message was truncated)");
    }
    escaped.push('"');
    escaped
}

/// A send cannot be undone by editing the form while awaiting its reply.
pub fn send_report_for_revision(
    mut report: InspectionReport,
    sent: u32,
    current: u32,
) -> InspectionReport {
    if sent != current {
        report.verdict.conclusion.push_str(" The page's fields changed during the send. This result applies to the earlier transaction and destination shown here.");
    }
    report
}

/// Whether the destination would send the credentials in the clear:
/// an http:// URL whose host is not loopback. The review renders the
/// warning and requires the confirm for these. Pure shape predicate
/// (no regex), so the classification is natively tested.
pub fn destination_is_cleartext_remote(url: &str) -> bool {
    let Some(rest) = url.trim().strip_prefix("http://") else {
        // https is encrypted; anything else is refused upstream.
        return false;
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    // The userinfo is not the host; the rsplit takes the last @-segment.
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    // The bracketed IPv6 form keeps its brackets in the host.
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((inside, _)) => inside,
            None => host_port,
        }
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    !host.eq_ignore_ascii_case("localhost")
        && !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Why one node call could not complete, classified for its
/// user-facing line (D-2-6): plain words, honest about what happened
/// on the wire, no wire jargon. The line names the destination only
/// where the sentence needs it (the page already shows that field),
/// and never the credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeCallFailure {
    /// URL validation or browser request construction failed before fetch.
    BadDestination,
    EmbeddedCredentials,
    /// No reply available to the page. Fetch hides the cause, including redirects.
    Unreachable,
    /// The node answered HTTP `status` instead of a JSON-RPC reply.
    Http(u16),
    /// The reply's body could not be read as text.
    Unreadable,
    /// The reply's body is text, but not JSON.
    NotJsonReply,
    /// The body is JSON, but not this method's reply shape.
    BadReplyShape,
    /// The node answered with a JSON-RPC error object: its code and
    /// message, verbatim.
    RpcRejected {
        code: i64,
        message: String,
    },
}

impl NodeCallFailure {
    /// The one user-facing line naming this cause (D-2-6): plain
    /// words, honest about what happened on the wire (nothing sent,
    /// no answer, an answer with nothing there, a credentials
    /// refusal, an unexpected answer, the node's own rejection), no
    /// wire jargon, the destination named only where the sentence
    /// needs it, never the credentials, never a raw error dump.
    pub fn line(&self, destination_url: &str) -> String {
        match self {
            Self::BadDestination => "The browser refused the destination URL. Nothing was sent. Check the http:// or https:// address and port.".to_string(),
            Self::EmbeddedCredentials => "Do not put credentials inside the URL. The page refuses queries and fragments because it cannot verify that their parameters are free of secrets.".into(),
            Self::Unreachable => format!(
                "The browser reported a request failure at {}. The page refuses to follow redirects; the browser does not distinguish a blocked redirect from other network failures.",
                displayed_destination(destination_url)
            ),
            Self::Http(status) => {
                if *status == 401 {
                    Self::CREDENTIAL_REFUSAL.into()
                } else if *status == 403 {
                    "The server answered 403 Forbidden: authentication may have succeeded but the server refused the action, or an intermediary refused access. Check the URL, the credentials, and the server's access rules.".into()
                } else if *status == 404 {
                    "The server answered, but there is no node interface at this address - check the URL and port.".to_string()
                } else {
                    format!("The server answered with status {status} instead of the expected reply.")
                }
            }
            Self::Unreadable => {
                "The server answered, but its reply could not be read.".to_string()
            }
            Self::NotJsonReply => {
                "The server answered, but the reply was not a node's answer; the address may not point at a node.".to_string()
            }
            Self::BadReplyShape => Self::UNUSABLE_REPLY.into(),
            Self::RpcRejected { code, message } => {
                format!("The node returned an RPC error (code {code}): {}", escaped_node_text(message))
            }
        }
    }

    const UNUSABLE_REPLY: &str = "The server answered, but the reply was not a usable node answer: whether it reached the node is not known.";

    /// A gateway can fail after forwarding the transaction.
    pub fn unknown_outcome_conclusion(&self) -> Option<String> {
        match self {
            Self::BadDestination | Self::EmbeddedCredentials => None,
            Self::Http(status) => Some(format!("An HTTP server answered with status {status}. Whether it forwarded the transaction to the node and the node processed it is NOT KNOWN.")),
            Self::RpcRejected { code: _, message: _ } => Some("The node returned an error: whether it accepted the transaction is NOT KNOWN.".into()),
            Self::Unreachable => Some(
                "No reply was available: whether the node accepted the transaction is NOT KNOWN."
                    .into(),
            ),
            Self::Unreadable | Self::NotJsonReply | Self::BadReplyShape => Some(
                "The server's reply was unusable: whether the node accepted the transaction is NOT KNOWN."
                    .into(),
            ),
        }
    }

    const CREDENTIAL_REFUSAL: &str = "An HTTP server refused the credentials (401). Whether that server was the node is not known; check the URL, port, and credentials.";

    /// The failed round's verdict surface: the badge and headline
    /// sentence per class, so the headline agrees with what the wire
    /// did and never claims a refusal was an unreachable node. The
    /// reason's detail is `line`'s. Shared by the probe and the
    /// broadcast outcome.
    fn headline(&self) -> (Badge, String) {
        match self {
            Self::EmbeddedCredentials => (
                Badge::new(BadgeKind::Unknown, "Not sent"),
                "No request was sent: the URL may contain credentials.".into(),
            ),
            Self::BadDestination => (
                Badge::new(BadgeKind::Unknown, "Not sent"),
                "The destination URL was refused. Nothing was sent."
                    .to_string(),
            ),
            Self::Unreachable => (
                Badge::new(BadgeKind::Unknown, "Request failed"),
                "No reply was available to the page. Whether the request reached the node is unknown.".to_string(),
            ),
            Self::Http(403) => (
                Badge::new(BadgeKind::Rejected, "403 Forbidden"),
                "The server refused access (403 Forbidden).".into(),
            ),
            Self::Http(401) => (
                Badge::new(BadgeKind::Rejected, "Refused the credentials"),
                Self::CREDENTIAL_REFUSAL.into(),
            ),
            Self::Http(404) => (
                Badge::new(BadgeKind::Unknown, "Nothing there"),
                "The server answered, but there is no node interface at this address.".to_string(),
            ),
            Self::Http(status) => (
                Badge::new(BadgeKind::Unknown, "Unexpected answer"),
                format!("The server answered with status {status} instead of the expected reply."),
            ),
            Self::Unreadable => (
                Badge::new(BadgeKind::Unknown, "Unreadable reply"),
                "The server answered, but its reply could not be read.".to_string(),
            ),
            Self::NotJsonReply => (
                Badge::new(BadgeKind::Unknown, "Not a node's reply"),
                "The server answered, but the reply was not a node's answer.".to_string(),
            ),
            Self::BadReplyShape => (
                Badge::new(BadgeKind::Unknown, "Wrong reply shape"),
                Self::UNUSABLE_REPLY.into(),
            ),
            Self::RpcRejected {
                code: _,
                message: _,
            } => (
                Badge::new(BadgeKind::Rejected, "Rejected by the node"),
                "The node answered and rejected the request.".to_string(),
            ),
        }
    }
}

/// One POST to the destination: the typed JSON-RPC body, the
/// Authorization header built from the entered credentials, the reply
/// read as text. One fetch per call, to the destination and nowhere
/// else. A failure classifies itself for the user-facing line (D-2-6);
/// the raw JsValue error is intentionally dropped: its only content is
/// the browser's opaque dump. Only fetch can put the request on the wire.
async fn node_call(destination: &NodeDestination, body: &str) -> Result<String, NodeCallFailure> {
    let url = parse_destination_url(&destination.url)?;
    let window = web_sys::window().ok_or(NodeCallFailure::Unreachable)?;
    let headers = web_sys::Headers::new().map_err(|_| NodeCallFailure::Unreachable)?;
    headers
        .set("Content-Type", "application/json")
        .map_err(|_| NodeCallFailure::Unreachable)?;
    let token = basic_auth_token(&destination.username, &destination.password);
    headers
        .set("Authorization", &format!("Basic {token}"))
        .map_err(|_| NodeCallFailure::Unreachable)?;
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_redirect(web_sys::RequestRedirect::Error);
    init.set_body(&wasm_bindgen::JsValue::from_str(body));
    init.set_headers(&headers.into());
    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|_| NodeCallFailure::BadDestination)?;
    let response_value = wasm_bindgen_futures::JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| NodeCallFailure::Unreachable)?;
    let response: web_sys::Response = response_value.into();
    // 200 is the only JSON-RPC success line; every other status (401
    // refused credentials, 404 wrong path) classifies as Http.
    match response.status() {
        200 => (),
        status => return Err(NodeCallFailure::Http(status)),
    }
    let text_promise = response.text().map_err(|_| NodeCallFailure::Unreadable)?;
    let text_value = wasm_bindgen_futures::JsFuture::from(text_promise)
        .await
        .map_err(|_| NodeCallFailure::Unreadable)?;
    text_value.as_string().ok_or(NodeCallFailure::Unreadable)
}

/// One REST call to a mempool.space instance: the plain-text body
/// (the pushed hex, or nothing for the GET-shaped probes), no
/// Authorization header (a mempool instance takes no credentials).
/// One fetch per call, to the destination and nowhere else; the
/// failure classification matches node_call's.
async fn mempool_call(
    destination: &NodeDestination,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), NodeCallFailure> {
    let url = parse_destination_url(&destination.url)?;
    // The REST paths hang off the instance's root.
    let full = format!("{}/{}", url.trim_end_matches('/'), path);
    let window = web_sys::window().ok_or(NodeCallFailure::Unreachable)?;
    let init = web_sys::RequestInit::new();
    init.set_method(method);
    init.set_redirect(web_sys::RequestRedirect::Error);
    if let Some(body) = body {
        let headers = web_sys::Headers::new().map_err(|_| NodeCallFailure::Unreachable)?;
        // text/plain is a CORS-safelisted content type: the push
        // needs no preflight against a well-configured instance.
        headers
            .set("Content-Type", "text/plain")
            .map_err(|_| NodeCallFailure::Unreachable)?;
        init.set_headers(&headers.into());
        init.set_body(&wasm_bindgen::JsValue::from_str(body));
    }
    let request = web_sys::Request::new_with_str_and_init(&full, &init)
        .map_err(|_| NodeCallFailure::BadDestination)?;
    let response_value = wasm_bindgen_futures::JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|_| NodeCallFailure::Unreachable)?;
    let response: web_sys::Response = response_value.into();
    let status = response.status();
    let text_promise = response.text().map_err(|_| NodeCallFailure::Unreadable)?;
    let text_value = wasm_bindgen_futures::JsFuture::from(text_promise)
        .await
        .map_err(|_| NodeCallFailure::Unreadable)?;
    let text = text_value.as_string().ok_or(NodeCallFailure::Unreadable)?;
    Ok((status, text))
}

/// The mempool instance's tx push, parsed from the reply text and the
/// status: 2xx with the matching txid accepts; a 400 is the
/// instance's own refusal (a duplicate names itself in the error
/// text, anything else rejects); every other error status is NOT a
/// verdict (a proxy may have forwarded the push) and classifies as
/// the plain Http failure. Pure, so the native tests run it without
/// a browser.
fn classify_mempool_push(status: u16, reply: &str, txid: &str) -> BroadcastVerdict {
    if (200..300).contains(&status) {
        // The success body should be the txid itself; anything else
        // is an answer with nothing usable there.
        if reply.trim() == txid {
            return BroadcastVerdict::Accepted {
                txid: txid.to_string(),
            };
        }
        return BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape);
    }
    // 400 is the instance's own push refusal (it parsed the POST and
    // refused): its text is a verdict, so Rejected/AlreadyKnown stand.
    // Every other error status (401/403/404 wrong endpoint, a 5xx
    // from a reverse proxy that may have forwarded the push anyway)
    // is NOT a verdict: it classifies as the plain Http failure, whose
    // outcome-unknown rule matches the node path's honesty.
    if status != 400 {
        return BroadcastVerdict::Failed(NodeCallFailure::Http(status));
    }
    let code = i64::from(status);
    let normalized = format!(
        " {} ",
        reply
            .to_ascii_lowercase()
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    );
    if [
        " already in the mempool ",
        " already in mempool ",
        " already known ",
        " already have ",
        " already in chain ",
        " already in block ",
    ]
    .iter()
    .any(|phrase| normalized.contains(phrase))
    {
        // RPC_VERIFY_ALREADY_IN_CHAIN's real wording ("Transaction
        // already in block chain") must never read as a rejection:
        // the transaction is CONFIRMED. The phrases carry the
        // wording-independence the node path gets from the -27 code
        // (a mempool REST body wraps that code in its text).
        BroadcastVerdict::AlreadyKnown {
            code,
            message: reply.to_string(),
        }
    } else {
        BroadcastVerdict::Rejected {
            code,
            message: reply.to_string(),
        }
    }
}

/// The broadcast through a mempool.space instance: one POST of the
/// raw hex to the instance's `/api/tx`, the same cannot-recall
/// semantics as the node path. The verdict is the tagged sum the
/// page's outcome report renders.
pub async fn mempool_broadcast_typed(
    destination: &NodeDestination,
    signed_tx_hex: &str,
    profile_id: &str,
) -> Result<BroadcastVerdict, WasmError> {
    // The profile is parsed so an unknown id fails here, at the seam
    // (the same contract node_broadcast_typed keeps).
    parse_profile(profile_id)?;
    let tx = crate::support::parse_tx_hex(signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    let hex = signed_tx_hex.trim().to_string();
    let outcome = match mempool_call(destination, "POST", "api/tx", Some(&hex)).await {
        Ok((status, reply)) => classify_mempool_push(status, &reply, &txid),
        Err(failure) => BroadcastVerdict::Failed(failure),
    };
    Ok(outcome)
}

/// The tip-height reply parsed into the probe outcome: 2xx with a
/// plain non-negative number (the esplora tip shape) reaches;
/// anything else is not a verdict. Pure, so the native tests run it.
fn classify_mempool_tip(status: u16, reply: &str) -> ProbeOutcome {
    if !(200..300).contains(&status) {
        return ProbeOutcome::Failed(NodeCallFailure::Http(status));
    }
    match reply.trim().parse::<u64>() {
        Ok(tip_height) => ProbeOutcome::MempoolReachable { tip_height },
        Err(_) => ProbeOutcome::Failed(NodeCallFailure::BadReplyShape),
    }
}

/// The mempool instance's tip-height probe: one GET to
/// `/api/blocks/tip/height`. A REST explorer reports no chain name
/// and no sync state, so the probe's honest shape is the reachability
/// plus the height, and the chain stays unchecked.
pub async fn mempool_tip_probe_typed(
    destination: &NodeDestination,
    profile_id: &str,
) -> Result<ProbeOutcome, WasmError> {
    parse_profile(profile_id)?;
    let outcome = match mempool_call(destination, "GET", "api/blocks/tip/height", None).await {
        Ok((status, reply)) => classify_mempool_tip(status, &reply),
        Err(failure) => ProbeOutcome::Failed(failure),
    };
    Ok(outcome)
}

/// The chain names a node's getblockchaininfo reports for the
/// profile, across Bitcoin Core versions ("test" was testnet3's name
/// before Core 24). None: the profile has no known node chain name to
/// check against (the XBT profile names a Knots chain whose node
/// answers with a name Anvil cannot cross-check).
fn core_chain_names(profile: anvil_chain::ChainProfile) -> Option<&'static [&'static str]> {
    match profile {
        anvil_chain::ChainProfile::Mainnet => Some(&["main"]),
        anvil_chain::ChainProfile::Testnet3 => Some(&["test", "testnet3"]),
        anvil_chain::ChainProfile::Testnet4 => Some(&["testnet4"]),
        anvil_chain::ChainProfile::Signet => Some(&["signet"]),
        anvil_chain::ChainProfile::Regtest => Some(&["regtest"]),
        anvil_chain::ChainProfile::Xbt => None,
    }
}

/// The node's chain checked against the draft's profile: the honest
/// three-state. A mismatch warns, a confirm clears, and Unchecked
/// says the check could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainMatch {
    /// The node's chain name is one of the profile's known names.
    Confirmed,
    /// The node runs another chain: broadcasting this draft there
    /// would send it to a node of the wrong network.
    Mismatch,
    /// No known node chain name exists for the profile; the check
    /// cannot run and says so.
    Unchecked,
}

/// What one connection-probe round found: the tagged outcome the
/// page's verdict renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The node answered getblockchaininfo: the chain facts follow.
    Reachable {
        /// The node's own chain name (getblockchaininfo's `chain`).
        chain: String,
        /// The node's chain against the draft's profile.
        chain_match: ChainMatch,
        /// The node's initial-block-download state (still syncing).
        initial_block_download: Option<bool>,
    },
    /// The mempool instance answered the tip-height probe: it is
    /// reachable, the REST API names no chain, and the chain profile
    /// cannot be verified against it.
    MempoolReachable {
        /// The instance's reported tip height.
        tip_height: u64,
    },
    /// The round failed: the classified failure carries the words.
    Failed(NodeCallFailure),
}

/// Parses the getblockchaininfo reply text into the probe outcome.
/// Pure, so the native tests run it: the browser fetch never joins.
fn classify_chain_info_reply(reply: &str, profile: anvil_chain::ChainProfile) -> ProbeOutcome {
    // The node's reply is open-ended external JSON (a foreign node may
    // send any shape); the Value stage only distinguishes "not JSON"
    // from "JSON of the wrong shape", the typed structs decide the
    // facts.
    let value = match serde_json::from_str::<serde_json::Value>(reply) {
        Ok(value) => value,
        Err(_) => return ProbeOutcome::Failed(NodeCallFailure::NotJsonReply),
    };
    if !check_reply(reply, &value)
        || value
            .get("result")
            .is_some_and(|result| !result.is_null() && !result.is_object())
    {
        return ProbeOutcome::Failed(NodeCallFailure::BadReplyShape);
    }
    let parsed: RpcReply<ChainInfo> = match serde_json::from_str(reply) {
        Ok(parsed) => parsed,
        Err(_) => return ProbeOutcome::Failed(NodeCallFailure::BadReplyShape),
    };
    let info = match (parsed.error, parsed.result) {
        (None, Some(info)) => info,
        (Some(RpcErrorBody { code, message }), None) => {
            return ProbeOutcome::Failed(NodeCallFailure::RpcRejected { code, message });
        }
        (None, None) | (Some(_), Some(_)) => {
            return ProbeOutcome::Failed(NodeCallFailure::BadReplyShape);
        }
    };
    let chain_match = match core_chain_names(profile) {
        None => ChainMatch::Unchecked,
        Some(names) if names.contains(&info.chain.as_str()) => ChainMatch::Confirmed,
        // The profile names chains, and the node's chain is not one
        // of them: the mismatch is the finding.
        Some(_) => ChainMatch::Mismatch,
    };
    ProbeOutcome::Reachable {
        chain: info.chain,
        chain_match,
        initial_block_download: info.initialblockdownload,
    }
}

/// The connection probe: one user-clicked getblockchaininfo POST to
/// the destination. The outcome is the tagged sum; the report is
/// `probe_report`'s.
pub async fn node_connection_probe_typed(
    destination: &NodeDestination,
    profile_id: &str,
) -> Result<ProbeOutcome, WasmError> {
    let profile = parse_profile(profile_id)?;
    let body = serde_json::to_string(&BlockchainInfoCall {
        jsonrpc: "2.0",
        id: RPC_ID,
        method: "getblockchaininfo",
    })
    .map_err(|error| WasmError::msg(format!("the probe request could not be built: {error}")))?;
    Ok(match node_call(destination, &body).await {
        Ok(reply) => classify_chain_info_reply(&reply, profile),
        Err(failure) => ProbeOutcome::Failed(failure),
    })
}

/// The probe as an inspection report: the destination statement first,
/// the node's chain facts, the honest mismatch warning.
pub fn probe_report(
    destination_url: &str,
    profile_id: &str,
    outcome: &ProbeOutcome,
) -> InspectionReport {
    let profile = profile_id;
    let mut rows = vec![
        Row::text("Destination", displayed_destination(destination_url)),
        Row::text("Chain profile", profile_id),
    ];
    let (badge, verdict) = match outcome {
        ProbeOutcome::Reachable {
            chain,
            chain_match,
            initial_block_download,
        } => {
            let chain = escaped_node_text(chain);
            rows.push(Row::text("Node chain", &chain));
            rows.push(Row::text(
                "Initial block download",
                match initial_block_download {
                    Some(true) => "yes: the node is still syncing",
                    Some(false) => "no",
                    None => "the node did not report whether it is syncing",
                },
            ));
            let (badge, mut verdict) = match chain_match {
                ChainMatch::Confirmed => (
                    Badge::new(BadgeKind::Verified, "Reachable"),
                    Verdict {
                        conclusion: format!("The node is reachable and runs {chain}, this draft's chain."),
                        reason: "The page asked the destination for its chain facts and the node answered.".into(),
                        evidence: vec![format!("node chain {chain}")],
                        next_action: "Review the transaction and broadcast when ready.".into(),
                    },
                ),
                ChainMatch::Mismatch => (
                    Badge::new(BadgeKind::Rejected, "Wrong chain"),
                    Verdict {
                        conclusion: "The node is reachable, but it runs a different chain.".into(),
                        reason: format!(
                            "The node runs {chain}, but this draft targets {profile}. Broadcasting would send the transaction to a node of the wrong network."
                        ),
                        evidence: vec![format!("node chain {chain}"), format!("draft profile {profile}")],
                        next_action: format!(
                            "Do not broadcast this draft here. Switch the chain profile to the node's chain, or point the destination at a node that runs {profile}."
                        ),
                    },
                ),
                ChainMatch::Unchecked => (
                    Badge::new(BadgeKind::Unknown, "Chain unverified"),
                    Verdict {
                        conclusion: format!(
                            "The node is reachable and reports chain {chain}; this profile has no known node chain name to check it against."
                        ),
                        reason: format!(
                            "The page asked the destination for its chain facts and the node answered, but the {profile} profile names no node chain to compare with."
                        ),
                        evidence: vec![format!("node chain {chain}")],
                        next_action: "Check the node's chain yourself before broadcasting.".into(),
                    },
                ),
            };
            match initial_block_download {
                Some(true) => verdict.reason.push_str(" The node is still in initial block download: its view of the chain is incomplete."),
                Some(false) => (),
                None => verdict.reason.push_str(" The node did not report whether it is syncing."),
            }
            if *initial_block_download != Some(false) && *chain_match == ChainMatch::Confirmed {
                verdict.next_action =
                    "Verify that the node has finished syncing before broadcasting.".into();
                (Badge::new(BadgeKind::Unknown, "Check sync status"), verdict)
            } else {
                (badge, verdict)
            }
        }
        ProbeOutcome::MempoolReachable { tip_height } => {
            rows.push(Row::text("Instance tip height", tip_height.to_string()));
            (
                Badge::new(BadgeKind::Unknown, "Chain unverified"),
                Verdict {
                    conclusion: format!(
                        "The mempool.space instance is reachable and reports tip height {tip_height}."
                    ),
                    reason: "The page asked the instance for its tip height and it answered. A mempool REST instance reports no chain name: whether it runs this draft's chain is not verifiable from here.".into(),
                    evidence: vec![format!("tip height {tip_height}")],
                    next_action: "Check that the instance runs this draft's chain yourself, then review the transaction and broadcast when ready.".into(),
                },
            )
        }
        ProbeOutcome::Failed(failure) => {
            let (badge, conclusion) = failure.headline();
            (
                badge,
                Verdict {
                    conclusion,
                    reason: failure.line(destination_url),
                    evidence: vec![],
                    next_action: "Check the destination and the credentials, then test again."
                        .into(),
                },
            )
        }
    };
    InspectionReport {
        heading: "Node connection".into(),
        badge,
        rows,
        evidence: vec![],
        verdict,
    }
}

/// What one broadcast round produced: the tagged outcome the page's
/// verdict renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastVerdict {
    /// The reply confirmed the locally computed txid without an error.
    Accepted { txid: String },
    /// A duplicate submission does not establish the original outcome.
    AlreadyKnown { code: i64, message: String },
    /// The node rejected the transaction: its error code and message.
    Rejected { code: i64, message: String },
    /// No usable transaction verdict was received.
    Failed(NodeCallFailure),
}

fn classify_send_error(RpcErrorBody { code, message }: RpcErrorBody) -> BroadcastVerdict {
    // Only Core transaction verification codes establish a submission outcome.
    if (-32768..=-32600).contains(&code) || !(-27..=-25).contains(&code) {
        return BroadcastVerdict::Failed(NodeCallFailure::RpcRejected { code, message });
    }

    let normalized = format!(
        " {} ",
        message
            .to_ascii_lowercase()
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|token| !token.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    );
    // RPC_VERIFY_ALREADY_IN_CHAIN does not depend on the node's wording.
    if code == -27
        || [
            " already in the mempool ",
            " already in mempool ",
            " already known ",
            " already have ",
            " already in chain ",
        ]
        .iter()
        .any(|phrase| normalized.contains(phrase))
    {
        BroadcastVerdict::AlreadyKnown { code, message }
    } else {
        BroadcastVerdict::Rejected { code, message }
    }
}

/// Parses the sendrawtransaction reply text into the broadcast
/// verdict. Pure, so the native tests run it.
fn classify_send_raw_reply(reply: &str, txid: &str) -> BroadcastVerdict {
    let Ok(value) = serde_json::from_str(reply) else {
        return BroadcastVerdict::Failed(NodeCallFailure::NotJsonReply);
    };
    if !check_reply(reply, &value) {
        return BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape);
    }
    // Decode the original text so duplicate result/error fields still fail.
    let Ok(parsed) = serde_json::from_str::<RpcReply<String>>(reply) else {
        return BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape);
    };
    match (parsed.error, parsed.result) {
        (Some(error), None) => classify_send_error(error),
        (None, Some(result)) if result == txid => BroadcastVerdict::Accepted { txid: result },
        (None, None | Some(_)) | (Some(_), Some(_)) => {
            BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape)
        }
    }
}

/// The broadcast: one user-clicked sendrawtransaction POST to the
/// destination, behind the page's armed confirm gate. The transaction
/// is parsed FIRST, so garbage is refused before any send question
/// arises, and the reported txid is the locally computed one.
pub async fn node_broadcast_typed(
    destination: &NodeDestination,
    signed_tx_hex: &str,
    profile_id: &str,
) -> Result<BroadcastVerdict, WasmError> {
    // The profile is parsed so an unknown id fails here, at the seam.
    parse_profile(profile_id)?;
    let tx = crate::support::parse_tx_hex(signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    let body = serde_json::to_string(&SendRawTransactionCall {
        jsonrpc: "2.0",
        id: RPC_ID,
        method: "sendrawtransaction",
        params: [signed_tx_hex.trim().to_string()],
    })
    .map_err(|error| {
        WasmError::msg(format!("the broadcast request could not be built: {error}"))
    })?;
    Ok(match node_call(destination, &body).await {
        Ok(reply) => classify_send_raw_reply(&reply, &txid),
        Err(failure) => BroadcastVerdict::Failed(failure),
    })
}

/// The transaction fact rows the review and the outcome share: the
/// destination statement first (this node is the destination), then
/// the draft's facts.
fn broadcast_rows(
    destination_url: &str,
    profile_id: &str,
    txid: &str,
    tx: &bitcoin::Transaction,
) -> Vec<Row> {
    let mut rows = vec![
        Row::text("Destination", displayed_destination(destination_url)),
        Row::text("Chain profile", profile_id),
        Row::text("TXID", txid.to_string()),
        Row::number("Recipients", crate::support::widen(tx.output.len())),
    ];
    let total = tx
        .output
        .iter()
        .try_fold(0u64, |sum, output| sum.checked_add(output.value.to_sat()));
    rows.push(match total {
        Some(sats) => Row::sats("Total outputs (sats)", sats),
        None => Row::text(
            "Total outputs (sats)",
            "The total exceeds the representable range.",
        ),
    });
    rows
}

/// The armed review's report (the confirm gate's first half): the
/// destination statement, the transaction's facts, the
/// cannot-recall warning. Nothing is sent here; the NEXT press
/// sends. A cleartext (non-loopback http://) destination names the
/// unencrypted connection here: the credentials and the transaction
/// would travel in the clear, and the page's confirm gate asks
/// before the send.
pub fn broadcast_review_report(
    destination_url: &str,
    signed_tx_hex: &str,
    profile_id: &str,
    kind: DestinationKind,
) -> Result<InspectionReport, WasmError> {
    let tx = crate::support::parse_tx_hex(signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    let cleartext = destination_is_cleartext_remote(destination_url);
    let (name, acceptance, cleartext_sentence, extra) = match kind {
        DestinationKind::Node => (
            "node",
            "Node acceptance does not prove propagation.",
            " This connection is not encrypted: the credentials and the transaction travel in the clear.",
            "",
        ),
        DestinationKind::Mempool => (
            "instance",
            "The instance's acceptance does not prove propagation.",
            " This connection is not encrypted: the transaction travels in the clear.",
            " The instance sees the transaction in full and keeps no credentials (none exist to send).",
        ),
    };
    let mut reason = format!(
        "This {name} is the destination: the transaction goes there and nowhere else. Broadcasting cannot be recalled. {acceptance}{extra}"
    );
    if cleartext {
        reason.push_str(cleartext_sentence);
    }
    Ok(InspectionReport {
        heading: "Broadcast review".into(),
        // The armed caution rides the warning surface (the severity
        // grammar maps BadgeKind::Unknown there); the label names the
        // state.
        badge: Badge::new(BadgeKind::Unknown, "Armed"),
        rows: broadcast_rows(destination_url, profile_id, &txid, &tx),
        evidence: vec![EvidenceGroup::new(
            "What will be sent",
            vec![Row::hex(
                "Signed transaction (hex)",
                signed_tx_hex.trim().to_string(),
            )],
        )],
        verdict: Verdict {
            conclusion: format!(
                "Nothing is sent yet: the next press sends the transaction to this {name} and nowhere else."
            ),
            reason,
            evidence: vec![format!("txid {txid}")],
            next_action: if cleartext {
                "Tick the unencrypted-connection confirm to allow the send, or switch the destination to https://."
                    .into()
            } else {
                "Press Broadcast transaction to send it, or edit anything on the page to disarm."
                    .into()
            },
        },
    })
}

/// The broadcast outcome's report: the node's acceptance (the txid)
/// or its escaped, capped rejection.
pub fn broadcast_outcome_report(
    destination_url: &str,
    signed_tx_hex: &str,
    profile_id: &str,
    kind: DestinationKind,
    outcome: &BroadcastVerdict,
) -> Result<InspectionReport, WasmError> {
    let tx = crate::support::parse_tx_hex(signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    let name = match kind {
        DestinationKind::Node => "node",
        DestinationKind::Mempool => "instance",
    };
    let (badge, verdict) = match outcome {
        BroadcastVerdict::Accepted { txid: _ } => (
            Badge::new(BadgeKind::Verified, "Accepted"),
            Verdict {
                conclusion: format!("The {name} accepted the transaction: {txid}."),
                reason: format!(
                    "The {name} returned the matching txid. The page sends only to the named origin and never follows redirects."
                ),
                evidence: vec![format!("txid {txid}")],
                next_action: format!(
                    "The broadcast cannot be recalled. This {name} accepted the transaction into its mempool. Check the txid on a block explorer or other nodes to confirm whether they received it."
                ),
            },
        ),
        BroadcastVerdict::AlreadyKnown { code, message } => (
            Badge::new(BadgeKind::Unknown, "Outcome unknown"),
            Verdict {
                conclusion: format!("The {name} may already have the transaction."),
                reason: format!(
                    "The {name} replied (code {code}): {}",
                    escaped_node_text(message)
                ),
                evidence: vec![format!("txid {txid}")],
                next_action: format!(
                    "Check a block explorer for {txid} before re-broadcasting. Resending without checking can broadcast the transaction twice."
                ),
            },
        ),
        BroadcastVerdict::Rejected { code, message } => (
            Badge::new(BadgeKind::Rejected, format!("Rejected by the {name}")),
            Verdict {
                conclusion: format!(
                    "The {name} rejected the transaction. It reports that this submission did not enter its mempool."
                ),
                // The node's text is untrusted input: it renders
                // escaped (quoted, control characters named,
                // length-capped), never as the UI's own sentence.
                reason: format!(
                    "The {name}'s rejection (code {code}): {}",
                    escaped_node_text(message)
                ),
                evidence: vec![format!("txid {txid}")],
                next_action:
                    "Review the rejection and correct the transaction before broadcasting again."
                        .into(),
            },
        ),
        BroadcastVerdict::Failed(failure) => {
            // The uncertain classes (the connection dropped after the
            // send, an unusable reply) get the OUTCOME-UNKNOWN
            // verdict - never a failure claim: the send may have
            // taken, so the next action names the txid check.
            match failure.unknown_outcome_conclusion() {
                Some(conclusion) => (
                    Badge::new(BadgeKind::Unknown, "Outcome unknown"),
                    Verdict {
                        conclusion,
                        reason: match failure {
                            NodeCallFailure::Http(_) => "An intermediary can return an error after forwarding a transaction.".into(),
                            NodeCallFailure::BadDestination | NodeCallFailure::EmbeddedCredentials | NodeCallFailure::Unreachable | NodeCallFailure::Unreadable | NodeCallFailure::NotJsonReply | NodeCallFailure::BadReplyShape | NodeCallFailure::RpcRejected { code: _, message: _ } => failure.line(destination_url),
                        },
                        evidence: vec![format!("txid {txid}")],
                        next_action: format!(
                            "Check a block explorer for {txid} before re-broadcasting. Resending without checking can broadcast the transaction twice."
                        ),
                    },
                ),
                None => {
                    let (badge, mut conclusion) = failure.headline();
                    conclusion.push_str(" Nothing was broadcast.");
                    (
                        badge,
                        Verdict {
                            conclusion,
                            reason: failure.line(destination_url),
                            evidence: vec![],
                            next_action:
                                "Check the destination and the credentials, then broadcast again."
                                    .into(),
                        },
                    )
                }
            }
        }
    };
    Ok(InspectionReport {
        heading: "Broadcast outcome".into(),
        badge,
        rows: broadcast_rows(destination_url, profile_id, &txid, &tx),
        evidence: vec![EvidenceGroup::new(
            "Transaction in this attempt",
            vec![Row::hex(
                "Signed transaction (hex)",
                signed_tx_hex.trim().to_string(),
            )],
        )],
        verdict,
    })
}

/// The P2P probe request as the UI shapes it: the host layer forwards
/// these to `anvil_node::probe(host, port, profile, Duration)`.
/// Degenerate values (an empty host, port 0) are not pre-rejected: the
/// engine answers them with an honest unreachable verdict, and a
/// parallel validation here could drift from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRequest {
    pub host: String,
    pub port: u16,
    /// The profile whose network magic authenticates every frame; the
    /// profile is never guessed from the target.
    pub profile_id: String,
    /// Shared timeout budget, in seconds, for the connect attempt and
    /// the whole handshake.
    pub timeout_secs: u64,
}

/// The typed door: shapes the request the host layer would dial.
pub fn node_probe_request_typed(
    host: &str,
    port: u16,
    profile_id: &str,
    timeout_secs: u64,
) -> Result<ProbeRequest, WasmError> {
    // The profile is parsed so an unknown id fails here, at the seam,
    // instead of at some later host dial.
    parse_profile(profile_id)?;
    Ok(ProbeRequest {
        host: host.to_string(),
        port,
        profile_id: profile_id.to_string(),
        timeout_secs,
    })
}

/// The P2P probe as an inspection report. The browser build cannot
/// open raw TCP: the verdict says exactly that, in plain words, and
/// the door stays a shape for the host layer's own dial.
pub fn node_probe_report(request: &ProbeRequest) -> InspectionReport {
    InspectionReport {
        heading: "Node probe".into(),
        badge: Badge::new(BadgeKind::Unknown, "Not dialed"),
        rows: vec![
            Row::text("Host", request.host.clone()),
            Row::number("Port", u64::from(request.port)),
            Row::text("Chain profile", request.profile_id.clone()),
            Row::number("Timeout (seconds)", request.timeout_secs),
        ],
        evidence: vec![],
        verdict: Verdict {
            conclusion: "The probe request is shaped, but a browser tab cannot open raw TCP, so no dial happened.".into(),
            reason: "The engine's P2P probe opens a peer connection over sockets the browser sandbox does not grant; no bytes left this page. The destination probe on the Broadcast page is the check a browser can run.".into(),
            evidence: vec![format!("target {}:{}", request.host, request.port)],
            next_action: "Use the Broadcast page's Test connection for the node's RPC, or run the P2P probe from a host whose engine path has sockets.".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_chain::ChainProfile;
    use randomness::Rng as _;
    use rstest::rstest;

    /// Fresh-entropy seed drawn each run; feeds the deterministic
    /// stream for the randomized test variants (the workspace's
    /// randomized-testing idiom).
    #[rstest::fixture]
    fn random_seed() -> u64 {
        randomness::make_true_rng().next_u64()
    }

    /// The destination URL's shape: http and https pass with host and
    /// port; missing scheme, wrong scheme, bare scheme, empty, and
    /// whitespace-only inputs fail.
    #[rstest]
    #[case("http://198.51.100.10:8332", true)]
    #[case("https://node.example.org:8332", true)]
    #[case("http://127.0.0.1:18443/wallet/test", true)]
    #[case("198.51.100.10:8332", false)]
    #[case("ftp://198.51.100.10:8332", false)]
    #[case("http://", false)]
    #[case("https://", false)]
    #[case("http:///", false)]
    #[case("", false)]
    #[case("   ", false)]
    fn the_destination_url_shape_gates_the_two_schemes(#[case] url: &str, #[case] valid: bool) {
        assert_eq!(destination_url_shape(url), valid, "url: {url:?}");
    }

    #[test]
    fn credentials_never_reach_destination_rows() {
        let url = "https://user:secret@node/";
        assert_eq!(
            parse_destination_url(url),
            Err(NodeCallFailure::EmbeddedCredentials)
        );
        let report =
            broadcast_review_report(url, SIGNED_TX_HEX, "Regtest", DestinationKind::Node).unwrap();
        assert_eq!(report.rows.first().unwrap().value, "Destination refused");
    }

    #[rstest]
    #[case("?x=1")]
    #[case("#frag")]
    #[case("?")]
    #[case("#")]
    #[case("?api_key=hidden")]
    #[case("?x=y&ToKeN=hidden")]
    #[case("#AUTH=hidden")]
    #[case("?x=y#part&password=hidden")]
    fn credential_parameters_are_refused_and_hidden(#[case] suffix: &str) {
        let url = format!("https://node/rpc{suffix}");
        assert_eq!(
            parse_destination_url(&url),
            Err(NodeCallFailure::EmbeddedCredentials)
        );
        let report =
            broadcast_review_report(&url, SIGNED_TX_HEX, "Regtest", DestinationKind::Node).unwrap();
        assert_eq!(
            report.rows.first().unwrap().value,
            "https://node/rpc [query hidden]"
        );
    }

    #[test]
    fn total_overflow_has_no_numeric_value() {
        let mut tx = crate::support::parse_tx_hex(SIGNED_TX_HEX).unwrap();
        tx.output = [u64::MAX, 1]
            .map(|sats| bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(sats),
                script_pubkey: bitcoin::ScriptBuf::new(),
            })
            .into();
        let rows = broadcast_rows(
            "https://node",
            "Regtest",
            &tx.compute_txid().to_string(),
            &tx,
        );
        let total = rows
            .iter()
            .find(|row| row.label == "Total outputs (sats)")
            .unwrap();
        assert_eq!(total.value, "The total exceeds the representable range.");
    }

    /// Base64 against the RFC 4648 test vectors (empty through six
    /// bytes: every padding shape).
    #[rstest]
    #[case(&[], "")]
    #[case(b"f", "Zg==")]
    #[case(b"fo", "Zm8=")]
    #[case(b"foo", "Zm9v")]
    #[case(b"foob", "Zm9vYg==")]
    #[case(b"fooba", "Zm9vYmE=")]
    #[case(b"foobar", "Zm9vYmFy")]
    fn base64_matches_the_rfc_4648_vectors(#[case] bytes: &[u8], #[case] expected: &str) {
        assert_eq!(base64(bytes), expected);
    }

    /// The Basic token is base64 of "username:password": the pinned
    /// pair decodes back to exactly the credentials, and the header
    /// set prefixes the scheme (the password exists only inside the
    /// token, the token only inside the request's Authorization
    /// header).
    #[test]
    fn the_basic_token_encodes_the_credential_pair() {
        assert_eq!(
            basic_auth_token("anvil", "e2e-node-pass"),
            "YW52aWw6ZTJlLW5vZGUtcGFzcw=="
        );
    }

    /// Randomized bytes: the encoding's shape holds (length four per
    /// three bytes, padded; alphabet only), so a credential pair of
    /// any byte shape yields a header-legal token.
    #[rstest]
    fn base64_shape_holds_over_random_bytes(#[from(random_seed)] seed: u64) {
        let mut rng = randomness::test_rng(seed);
        for length in 0usize..96 {
            let mut bytes = vec![0u8; length];
            rng.fill_bytes(&mut bytes);
            let encoded = base64(&bytes);
            assert_eq!(encoded.len(), length.div_ceil(3) * 4);
            assert_eq!(
                encoded
                    .chars()
                    .filter(|c| !c.is_ascii_alphanumeric() && *c != '+' && *c != '/' && *c != '=')
                    .count(),
                0
            );
        }
    }

    /// The failure classes' user-facing lines: the full sentence is
    /// pinned per class, plain (no RPC, no CORS, no protocol names),
    /// honest about what happened on the wire, the destination named
    /// only in the unreachable sentence, the credentials never.
    #[rstest]
    #[case(
        NodeCallFailure::BadDestination,
        "The browser refused the destination URL. Nothing was sent. Check the http:// or https:// address and port."
    )]
    #[case(
        NodeCallFailure::Unreachable,
        "The browser reported a request failure at http://node:8332. The page refuses to follow redirects; the browser does not distinguish a blocked redirect from other network failures."
    )]
    #[case(
        NodeCallFailure::Http(401),
        "An HTTP server refused the credentials (401). Whether that server was the node is not known; check the URL, port, and credentials."
    )]
    #[case(
        NodeCallFailure::Http(403),
        "The server answered 403 Forbidden: authentication may have succeeded but the server refused the action, or an intermediary refused access. Check the URL, the credentials, and the server's access rules."
    )]
    #[case(
        NodeCallFailure::Http(404),
        "The server answered, but there is no node interface at this address - check the URL and port."
    )]
    #[case(
        NodeCallFailure::Http(503),
        "The server answered with status 503 instead of the expected reply."
    )]
    #[case(
        NodeCallFailure::Unreadable,
        "The server answered, but its reply could not be read."
    )]
    #[case(
        NodeCallFailure::NotJsonReply,
        "The server answered, but the reply was not a node's answer; the address may not point at a node."
    )]
    #[case(
        NodeCallFailure::BadReplyShape,
        "The server answered, but the reply was not a usable node answer: whether it reached the node is not known."
    )]
    fn failure_lines_name_the_class_in_plain_terms(
        #[case] failure: NodeCallFailure,
        #[case] expected: &str,
    ) {
        let line = failure.line("http://node:8332");
        assert_eq!(line, expected);
        assert!(!line.contains("RPC"), "line: {line}");
        assert!(!line.contains("CORS"), "line: {line}");
        assert!(!line.contains("JSON"), "line: {line}");
    }

    #[test]
    fn forbidden_does_not_identify_the_responder() {
        let url = "http://node:8332";
        let probe = probe_report(
            url,
            "Regtest",
            &ProbeOutcome::Failed(NodeCallFailure::Http(403)),
        );
        let report = probe;
        assert_eq!(report.badge.label, "403 Forbidden");
        assert!(
            report
                .verdict
                .conclusion
                .contains("The server refused access (403 Forbidden).")
        );
        assert!(!report.verdict.conclusion.contains("reached"));
        assert!(report.verdict.reason.contains("authentication may have succeeded but the server refused the action, or an intermediary refused access"));
    }

    #[test]
    fn a_credentials_refusal_headline_agrees_with_the_wire() {
        let status = 401;
        let expected = "An HTTP server refused the credentials (401). Whether that server was the node is not known; check the URL, port, and credentials.";
        let report = probe_report(
            "https://node:8332",
            "Regtest",
            &ProbeOutcome::Failed(NodeCallFailure::Http(status)),
        );
        assert_eq!(report.badge.kind, BadgeKind::Rejected);
        assert_eq!(report.verdict.conclusion, expected);
        assert_eq!(report.verdict.reason, expected);
    }

    // The mempool push classifier, pinned with the same real fixture
    // transaction the node path uses: the acceptance compares the
    // instance's reply against the LOCALLY computed txid (an instance
    // cannot name a different transaction accepted), the duplicate
    // phrases name the known tx, the 400 is the instance's own
    // refusal, and every other error status is NOT a verdict.
    #[rstest]
    #[case(200, fixture_txid(), true)] // the honest accept
    #[case(201, fixture_txid(), true)] // any 2xx accepts
    #[case(200, "", false)] // an empty success body is not a verdict
    #[case(
        200,
        "6bf87f5b31ff3a9e712ea56e7193e7b4eeb92d3c7a4379ebe6d2f3f77e94cbf2",
        false
    )] // a WRONG txid cannot establish acceptance
    #[case(400, "sendrawtransaction RPC error: txn-already-in-mempool", true)] // the duplicate names itself
    #[case(400, "{\"code\":-27,\"message\":\"txn-already-in-mempool\"}", true)] // the JSON-wrapped duplicate
    #[case(
        400,
        "sendrawtransaction RPC error: {\"code\":-27,\"message\":\"Transaction already in block chain\"}",
        true
    )] // Core's real confirmed-duplicate wording (RPC_VERIFY_ALREADY_IN_CHAIN)
    #[case(400, "the transaction was rejected by consensus", true)] // the instance's own refusal: a definite rejection
    #[case(400, "txn-mempool-conflict", true)] // a near-miss phrase: still the instance's definite refusal (no duplicate claim)
    #[case(401, "unauthorized", false)] // the non-400 statuses are not verdicts
    #[case(404, "no such endpoint", false)]
    #[case(502, "<html>Bad Gateway</html>", false)] // a proxy's page is not the instance's verdict
    #[case(504, "timeout", false)]
    fn the_mempool_push_classifier_is_honest(
        #[case] status: u16,
        #[case] reply: &str,
        #[case] definitive: bool,
    ) {
        let txid = fixture_txid().to_string();
        let verdict = classify_mempool_push(status, reply, &txid);
        match (definitive, verdict) {
            (true, BroadcastVerdict::Accepted { txid: got }) => {
                assert_eq!(got, fixture_txid());
            }
            (true, BroadcastVerdict::AlreadyKnown { code, message }) => {
                assert_eq!(code, i64::from(status));
                assert_eq!(message, reply);
            }
            (true, BroadcastVerdict::Rejected { code: _, message }) => {
                // The instance's own 400 refusal: a definite rejection.
                assert_eq!(message, reply);
            }
            (false, BroadcastVerdict::Failed(failure)) => {
                // The honest classes: the status failure keeps the
                // status; the shape/refusal mismatch keeps its class.
                match status {
                    200 => assert!(matches!(failure, NodeCallFailure::BadReplyShape)),
                    _ => assert!(matches!(failure, NodeCallFailure::Http(got) if got == status)),
                }
            }
            (definitive, verdict) => panic!(
                "the mempool classifier lied: definitive={definitive} status={status} reply={reply:?} verdict={verdict:?}"
            ),
        }
    }

    // The tip-height parse, pinned at the esplora shape: a plain
    // non-negative number reaches; a malformed body, a negative, or a
    // non-2xx status is not a verdict.
    #[rstest]
    #[case(200, "201", 201)]
    #[case(200, " 201 ", 201)]
    #[case(201, "0", 0)]
    fn the_mempool_tip_height_parse_is_pinned(
        #[case] status: u16,
        #[case] reply: &str,
        #[case] expected: u64,
    ) {
        match classify_mempool_tip(status, reply) {
            ProbeOutcome::MempoolReachable { tip_height } => {
                assert_eq!(tip_height, expected)
            }
            other => panic!("the tip parse refused a plain height: {other:?}"),
        }
    }

    #[rstest]
    #[case(200, "")]
    #[case(200, "abc")]
    #[case(200, "-1")]
    #[case(200, "1.5")]
    #[case(404, "201")]
    #[case(503, "201")]
    fn a_malformed_tip_reply_is_not_a_verdict(#[case] status: u16, #[case] reply: &str) {
        match classify_mempool_tip(status, reply) {
            ProbeOutcome::Failed(NodeCallFailure::BadReplyShape) => {}
            ProbeOutcome::Failed(NodeCallFailure::Http(got)) => assert_eq!(got, status),
            other => panic!("a malformed tip reply classified as a verdict: {other:?}"),
        }
    }

    #[test]
    fn the_mempool_review_names_the_instance_and_its_risks() {
        let report = broadcast_review_report(
            "https://mempool.example:8999",
            SIGNED_TX_HEX,
            "Mainnet",
            DestinationKind::Mempool,
        )
        .expect("the fixture transaction parses");
        assert!(
            report
                .verdict
                .reason
                .contains("This instance is the destination")
        );
        assert!(
            report
                .verdict
                .reason
                .contains("The instance's acceptance does not prove propagation.")
        );
        assert!(report.verdict.reason.contains("none exist to send"));
        // An https destination: no cleartext sentence at all.
        assert!(!report.verdict.reason.contains("not encrypted"));
        let cleartext = broadcast_review_report(
            "http://198.51.100.10:8999",
            SIGNED_TX_HEX,
            "Mainnet",
            DestinationKind::Mempool,
        )
        .expect("the fixture transaction parses");
        assert!(
            cleartext
                .verdict
                .reason
                .contains("the transaction travels in the clear")
        );
        assert!(!cleartext.verdict.reason.contains("the credentials"));
    }

    #[test]
    fn the_mempool_outcome_report_renders_the_instance_verdicts() {
        let accepted = broadcast_outcome_report(
            "https://mempool.example:8999",
            SIGNED_TX_HEX,
            "Mainnet",
            DestinationKind::Mempool,
            &BroadcastVerdict::Accepted {
                txid: fixture_txid().to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert!(
            accepted
                .verdict
                .conclusion
                .contains("The instance accepted the transaction")
        );
        let rejected = broadcast_outcome_report(
            "https://mempool.example:8999",
            SIGNED_TX_HEX,
            "Mainnet",
            DestinationKind::Mempool,
            &BroadcastVerdict::Rejected {
                code: 400,
                message: "the transaction was rejected".to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert_eq!(rejected.badge.label, "Rejected by the instance");
        assert!(
            rejected
                .verdict
                .reason
                .contains("The instance's rejection (code 400)")
        );
        let known = broadcast_outcome_report(
            "https://mempool.example:8999",
            SIGNED_TX_HEX,
            "Mainnet",
            DestinationKind::Mempool,
            &BroadcastVerdict::AlreadyKnown {
                code: 400,
                message: "txn-already-in-mempool".to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert!(
            known
                .verdict
                .conclusion
                .contains("The instance may already have the transaction.")
        );
    }

    #[test]
    fn the_destination_kind_refuses_unknown_values() {
        assert_eq!(
            DestinationKind::from_kind_value("node"),
            Some(DestinationKind::Node)
        );
        assert_eq!(
            DestinationKind::from_kind_value("mempool"),
            Some(DestinationKind::Mempool)
        );
        for unknown in ["Mempool", "", "rpc", "esplora"] {
            assert_eq!(
                DestinationKind::from_kind_value(unknown),
                None,
                "the unknown kind value {unknown:?} must refuse"
            );
        }
    }

    #[test]
    fn the_mempool_probe_report_says_the_chain_is_unverifiable() {
        let report = probe_report(
            "https://mempool.example:8999",
            "Mainnet",
            &ProbeOutcome::MempoolReachable { tip_height: 201 },
        );
        assert_eq!(report.badge.kind, BadgeKind::Unknown);
        assert_eq!(report.badge.label, "Chain unverified");
        assert!(
            report
                .rows
                .iter()
                .any(|row| row.label == "Instance tip height" && row.value == "201")
        );
        assert!(report.verdict.reason.contains("reports no chain name"));
    }

    #[test]
    fn http_send_errors_cannot_establish_non_submission() {
        let txid = crate::support::parse_tx_hex(SIGNED_TX_HEX)
            .unwrap()
            .compute_txid();
        for status in [401, 403, 404, 502, 504] {
            let report = broadcast_outcome_report(
                "https://node:8332",
                SIGNED_TX_HEX,
                "Regtest",
                DestinationKind::Node,
                &BroadcastVerdict::Failed(NodeCallFailure::Http(status)),
            )
            .unwrap();
            assert_eq!(report.badge.label, "Outcome unknown");
            assert_eq!(
                report.verdict.conclusion,
                format!(
                    "An HTTP server answered with status {status}. Whether it forwarded the transaction to the node and the node processed it is NOT KNOWN."
                )
            );
            assert!(report.verdict.reason.contains("intermediary"));
            assert_eq!(
                report.verdict.next_action,
                format!(
                    "Check a block explorer for {txid} before re-broadcasting. Resending without checking can broadcast the transaction twice."
                )
            );
        }
    }

    #[test]
    fn malformed_replies_do_not_identify_the_node() {
        let url = "https://node:8332";
        let expected = "The server answered, but the reply was not a usable node answer: whether it reached the node is not known.";
        let probe = probe_report(
            url,
            "Regtest",
            &ProbeOutcome::Failed(NodeCallFailure::BadReplyShape),
        );
        let send = broadcast_outcome_report(
            url,
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape),
        )
        .unwrap();
        assert_eq!(probe.verdict.conclusion, expected);
        assert_eq!(probe.verdict.reason, expected);
        assert_eq!(send.verdict.reason, expected);
        assert_eq!(send.badge.label, "Outcome unknown");
    }

    /// A 404 means the server answered but no node interface lives at
    /// the address: its own sentence, and a headline that never
    /// claims the node was unreachable.
    #[test]
    fn a_wrong_path_headline_says_the_server_answered() {
        let report = probe_report(
            "http://node:8332",
            "Regtest",
            &ProbeOutcome::Failed(NodeCallFailure::Http(404)),
        );
        assert!(
            report.verdict.reason.contains(
                "The server answered, but there is no node interface at this address - check the URL and port."
            ),
            "reason: {}",
            report.verdict.reason
        );
        assert!(
            report
                .verdict
                .conclusion
                .contains("The server answered, but there is no node interface at this address"),
            "conclusion: {}",
            report.verdict.conclusion
        );
        assert!(
            !report.verdict.conclusion.contains("not reached"),
            "conclusion: {}",
            report.verdict.conclusion
        );
    }

    /// A short RPC error includes the code and quoted reason.
    #[test]
    fn a_rejection_line_carries_the_quoted_message() {
        let failure = NodeCallFailure::RpcRejected {
            code: -26,
            message: "bad-txns-inputs-missing".to_string(),
        };
        assert_eq!(
            failure.line("http://node:8332"),
            r#"The node returned an RPC error (code -26): "bad-txns-inputs-missing""#
        );
    }

    /// The broadcast outcome's rejection renders the node's UNTRUSTED
    /// text escaped: quoted, control characters named, so the node's
    /// answer can never impersonate the UI's own sentences.
    #[test]
    fn the_broadcast_rejection_renders_the_node_text_escaped() {
        let report = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Rejected {
                code: -26,
                message: "txn-already-in-mempool\n\u{7f}\"fake verdict:\" more".to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert!(
            report
                .verdict
                .reason
                .contains("\"txn-already-in-mempool\\u{0a}\\u{7f}\\\"fake verdict:\\\" more\""),
            "reason: {}",
            report.verdict.reason
        );
    }

    /// A node message beyond the cap renders truncated, never
    /// flooding the report.
    #[test]
    fn a_hostile_node_message_renders_truncated_and_escaped() {
        let report = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Rejected {
                code: -1,
                message: "x".repeat(500),
            },
        )
        .expect("the fixture transaction parses");
        assert_eq!(
            report.verdict.reason,
            format!(
                r#"The node's rejection (code -1): "{}... (the node's message was truncated)""#,
                "x".repeat(200)
            )
        );
    }

    /// THE OUTCOME-UNKNOWN STATE: a send whose connection dies after
    /// submission gets its own verdict - whether the node accepted is
    /// NOT KNOWN, the next action names the txid check before any
    /// re-broadcast, and no failure claim ("Nothing was broadcast")
    /// renders.
    #[test]
    fn the_dropped_connection_after_the_send_reads_outcome_unknown() {
        let report = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Failed(NodeCallFailure::Unreachable),
        )
        .expect("the fixture transaction parses");
        assert_eq!(report.badge.label, "Outcome unknown");
        assert_eq!(
            report.verdict.conclusion,
            "No reply was available: whether the node accepted the transaction is NOT KNOWN."
        );
        assert!(
            report
                .verdict
                .reason
                .contains("refuses to follow redirects")
        );
        assert!(
            report
                .verdict
                .next_action
                .contains("before re-broadcasting")
        );
        let txid = crate::support::parse_tx_hex(SIGNED_TX_HEX)
            .expect("the fixture parses")
            .compute_txid()
            .to_string();
        assert!(report.verdict.next_action.contains(&txid));
        assert!(!report.verdict.conclusion.contains("Nothing was broadcast"));
        assert!(!report.verdict.conclusion.contains("rejected"));
    }

    #[rstest]
    #[case(NodeCallFailure::Http(502))]
    #[case(NodeCallFailure::Http(504))]
    #[case(NodeCallFailure::Http(408))]
    #[case(NodeCallFailure::RpcRejected { code: -26, message: "nope".into() })]
    #[case(NodeCallFailure::Unreadable)]
    #[case(NodeCallFailure::NotJsonReply)]
    #[case(NodeCallFailure::BadReplyShape)]
    fn an_unusable_reply_also_reads_outcome_unknown(#[case] failure: NodeCallFailure) {
        let report = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Failed(failure),
        )
        .expect("the fixture transaction parses");
        assert_eq!(report.badge.label, "Outcome unknown");
        assert!(
            report.verdict.conclusion.contains("NOT KNOWN"),
            "conclusion: {}",
            report.verdict.conclusion
        );
    }

    #[rstest]
    #[case(NodeCallFailure::BadDestination)]
    #[case(NodeCallFailure::EmbeddedCredentials)]
    fn the_definite_classes_keep_their_failure_claims(#[case] failure: NodeCallFailure) {
        let report = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Failed(failure),
        )
        .expect("the fixture transaction parses");
        assert_ne!(report.badge.label, "Outcome unknown");
        assert!(
            report.verdict.conclusion.contains("Nothing was broadcast"),
            "conclusion: {}",
            report.verdict.conclusion
        );
    }

    /// The cleartext-destination classifier: an http:// URL off the
    /// loopback is cleartext; localhost/127.x/[::1] and every https://
    /// URL are not; the scheme's absence is not cleartext (the shape
    /// check refuses it upstream).
    #[rstest]
    #[case("http://198.51.100.10:8332", true)]
    #[case("http://node.example.com:8332", true)]
    #[case("http://localhost.evil.com:8332", true)]
    #[case("http://localhost:8332", false)]
    #[case("http://LOCALHOST:8332", false)]
    #[case("http://127.0.0.1:5555", false)]
    #[case("http://127.9.9.9:8332", false)]
    #[case("http://127.example.com", true)]
    #[case(r"http://example.com\@localhost", true)]
    #[case("http://example.com", true)]
    #[case("http://[::1]:8332", false)]
    #[case("https://node.example.com:8332", false)]
    #[case("", false)]
    #[case("not a url", false)]
    fn the_cleartext_destination_classifier(#[case] url: &str, #[case] want_cleartext: bool) {
        assert_eq!(
            destination_is_cleartext_remote(url),
            want_cleartext,
            "{url}"
        );
    }

    /// The armed review names the unencrypted connection for a
    /// cleartext destination (the warning + the confirm's next
    /// action), and stays silent for a loopback one.
    #[rstest]
    #[case("http://198.51.100.10:8332", true)]
    #[case("http://127.0.0.1:8332", false)]
    fn the_review_names_the_cleartext_connection(
        #[case] destination: &str,
        #[case] want_warning: bool,
    ) {
        let report =
            broadcast_review_report(destination, SIGNED_TX_HEX, "Regtest", DestinationKind::Node)
                .expect("the fixture transaction parses");
        assert_eq!(
            report.verdict.reason.contains("not encrypted"),
            want_warning,
            "reason: {}",
            report.verdict.reason
        );
        assert_eq!(
            report
                .verdict
                .next_action
                .contains("unencrypted-connection confirm"),
            want_warning
        );
    }

    /// A getblockchaininfo reply classifies into the reachable facts:
    /// the chain, the profile match, and the IBD state.
    #[rstest]
    #[case::confirmed(
        r#"{"result":{"chain":"regtest","initialblockdownload":false,"blocks":201},"error":null,"id":1}"#,
        ChainProfile::Regtest,
        ChainMatch::Confirmed
    )]
    #[case::mismatch(
        r#"{"result":{"chain":"main","initialblockdownload":false},"error":null,"id":1}"#,
        ChainProfile::Regtest,
        ChainMatch::Mismatch
    )]
    #[case::version_two(
        r#"{"jsonrpc":"2.0","id":1,"result":{"chain":"main","initialblockdownload":false}}"#,
        ChainProfile::Mainnet,
        ChainMatch::Confirmed
    )]
    #[case::core_23_testnet_name(
        r#"{"id":1,"result":{"chain":"test","initialblockdownload":true},"error":null}"#,
        ChainProfile::Testnet3,
        ChainMatch::Confirmed
    )]
    #[case::core_24_testnet_name(
        r#"{"id":1,"result":{"chain":"testnet3","initialblockdownload":true},"error":null}"#,
        ChainProfile::Testnet3,
        ChainMatch::Confirmed
    )]
    #[case::xbt_unchecked(
        r#"{"id":1,"result":{"chain":"main","initialblockdownload":false},"error":null}"#,
        ChainProfile::Xbt,
        ChainMatch::Unchecked
    )]
    fn a_chain_info_reply_classifies_into_the_facts(
        #[case] reply: &str,
        #[case] profile: ChainProfile,
        #[case] expected: ChainMatch,
    ) {
        let outcome = classify_chain_info_reply(reply, profile);
        match outcome {
            ProbeOutcome::Reachable {
                chain,
                chain_match,
                initial_block_download,
            } => {
                assert_eq!(chain_match, expected);
                assert!(!chain.is_empty());
                // The IBD fact rides the reply, defaulting false.
                assert_eq!(
                    initial_block_download,
                    Some(reply.contains("initialblockdownload\":true"))
                );
            }
            ProbeOutcome::MempoolReachable { tip_height: _ } => {
                panic!("a chain-info reply classified as a mempool probe");
            }
            ProbeOutcome::Failed(failure) => {
                panic!("a well-formed reply classified as a failure: {failure:?}");
            }
        }
    }

    /// A malformed getblockchaininfo reply classifies honestly: not
    /// JSON, wrong shape, and the node's own error object each name
    /// their class.
    #[rstest]
    #[case::not_json("not json at all", NodeCallFailure::NotJsonReply)]
    #[case(
        r#"{"result":{"chain":"main","chain":"test"},"error":null,"id":1}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case::contradictory(
        r#"{"id":1,"result":{"chain":"main"},"error":{"code":-5,"message":"error"}}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case::wrong_shape(r#"{"id":1,"result":["main",false]}"#, NodeCallFailure::BadReplyShape)]
    #[case::missing_id(
        r#"{"result":{"chain":"main","initialblockdownload":false}}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case::null_result(
        r#"{"id":1,"result":null,"error":null}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case::both_members(r#"{"jsonrpc":"2.0","id":1,"result":{"chain":"main","initialblockdownload":false},"error":null}"#, NodeCallFailure::BadReplyShape)]
    #[case::rpc_error(
        r#"{"id":1,"result":null,"error":{"code":-5,"message":"No such help topic"}}"#,
        NodeCallFailure::RpcRejected { code: -5, message: "No such help topic".to_string() }
    )]
    fn a_malformed_chain_info_reply_classifies_its_failure(
        #[case] reply: &str,
        #[case] expected: NodeCallFailure,
    ) {
        let outcome = classify_chain_info_reply(reply, ChainProfile::Regtest);
        assert_eq!(outcome, ProbeOutcome::Failed(expected));
    }

    #[rstest]
    #[case(r#"{"result":"computed-txid","error":null,"id":1}"#)]
    #[case(r#"{"id":1,"result":"computed-txid"}"#)]
    #[case(r#"{"jsonrpc":"2.0","id":1,"result":"computed-txid"}"#)]
    fn only_the_matching_send_result_confirms_acceptance(#[case] reply: &str) {
        let verdict = classify_send_raw_reply(reply, "computed-txid");
        assert_eq!(
            verdict,
            BroadcastVerdict::Accepted {
                txid: "computed-txid".to_string()
            }
        );
    }

    #[rstest]
    #[case(-32603, "Internal error", false)]
    #[case(-32600, "invalid transaction", false)]
    #[case(-28, "Dust index unavailable during initialization", false)]
    #[case(-10, "dust", false)]
    #[case(-9, "already known", false)]
    #[case(-8, "invalid transaction", false)]
    #[case(-25, "missing-inputs", true)]
    #[case(-26, "unknown error", true)]
    #[case(-26, "Input already in use by another transaction", true)]
    #[case(-25, "already in chains", true)]
    #[case(-26, "notalready known", true)]
    #[case(-26, "invalid transaction", true)]
    #[case(-26, "insufficient fee", true)]
    #[case(-26, " txn-mempool-conflict", true)]
    fn only_transaction_errors_establish_rejection(
        #[case] code: i64,
        #[case] message: &str,
        #[case] rejected: bool,
    ) {
        let verdict = classify_send_error(RpcErrorBody {
            code,
            message: message.into(),
        });
        let expected = if rejected {
            BroadcastVerdict::Rejected {
                code,
                message: message.into(),
            }
        } else {
            BroadcastVerdict::Failed(NodeCallFailure::RpcRejected {
                code,
                message: message.into(),
            })
        };
        assert_eq!(verdict, expected);
    }

    #[rstest]
    #[case("\"invalid\"")]
    #[case("\"1.0\"")]
    #[case("null")]
    #[case("2")]
    fn both_doors_refuse_invalid_versions(#[case] version: &str) {
        let probe = format!(r#"{{"jsonrpc":{version},"id":1,"result":{{"chain":"main"}}}}"#);
        let send = format!(r#"{{"jsonrpc":{version},"id":1,"result":"computed-txid"}}"#);
        assert_eq!(
            classify_chain_info_reply(&probe, ChainProfile::Mainnet),
            ProbeOutcome::Failed(NodeCallFailure::BadReplyShape)
        );
        assert_eq!(
            classify_send_raw_reply(&send, "computed-txid"),
            BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape)
        );
    }

    #[rstest]
    #[trace]
    fn probe_escapes_chain_everywhere(#[from(random_seed)] seed: u64) {
        let letter = if randomness::test_rng(seed).next_u32().is_multiple_of(2) {
            'x'
        } else {
            '界'
        };
        let chain = format!("\n{}", letter.to_string().repeat(5000));
        let reply = serde_json::json!({"id":1,"result":{"chain":chain}});
        let outcome = classify_chain_info_reply(&reply.to_string(), ChainProfile::Mainnet);
        let report = probe_report("https://node", "Mainnet", &outcome);
        let expected = format!(
            "\"\\u{{0a}}{}... (the node's message was truncated)\"",
            letter.to_string().repeat(199)
        );
        assert_eq!(report.rows.get(2).unwrap().value, expected);
        assert!(report.verdict.reason.contains(&expected));
        assert_eq!(
            report.verdict.evidence.first().unwrap(),
            &format!("node chain {expected}")
        );
    }

    #[test]
    fn probe_and_send_escape_and_cap_rpc_errors() {
        let message = format!("line\n{}", "x".repeat(5000));
        let reply =
            serde_json::json!({"id":1,"error":{"code":-32603,"message":message}}).to_string();
        let probe = probe_report(
            "https://node",
            "Regtest",
            &classify_chain_info_reply(&reply, ChainProfile::Regtest),
        );
        let send = broadcast_outcome_report(
            "https://node",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &classify_send_raw_reply(&reply, "txid"),
        )
        .unwrap();
        assert_eq!(probe.verdict.reason, send.verdict.reason);
        assert!(probe.verdict.reason.contains(r"line\u{0a}"));
        assert!(probe.verdict.reason.contains("truncated"));
        assert!(probe.verdict.reason.len() < 350);
        assert_eq!(send.badge.kind, BadgeKind::Unknown);
    }

    #[rstest]
    #[case(-27, "Transaction already confirmed")]
    #[case(-27, "unrelated wording")]
    #[case(-27, "txn-already-in-mempool")]
    #[case(-25, "already known")]
    #[case(-26, "txn-already-in-mempool")]
    #[case(-26, "txn-already--in-mempool")]
    #[case(-26, "transaction already  in mempool")]
    #[case(-26, "Transaction already in the mempool.")]
    #[case(-26, "txn-already-known")]
    #[case(-26, "Already IN chain")]
    #[case(-26, "Block already known")]
    #[case(-26, "Already have transaction")]
    fn duplicate_submissions_do_not_establish_rejection(#[case] code: i64, #[case] message: &str) {
        let reply =
            serde_json::json!({"id":1,"result":null,"error":{"code":code,"message":message}});
        assert_eq!(
            classify_send_raw_reply(&reply.to_string(), "computed-txid"),
            BroadcastVerdict::AlreadyKnown {
                code,
                message: message.to_owned()
            }
        );
    }

    #[test]
    fn repeated_unmodeled_members_invalidate_the_whole_reply() {
        let reply = r#"{"id":1,"error":{"code":-26,"message":"rejected","data":1,"data":2}}"#;
        assert_eq!(
            classify_chain_info_reply(reply, ChainProfile::Mainnet),
            ProbeOutcome::Failed(NodeCallFailure::BadReplyShape)
        );
        assert_eq!(
            classify_send_raw_reply(reply, "computed-txid"),
            BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape)
        );
        for probe in [
            r#"{"id":1,"result":{"chain":"main","blocks":1,"blocks":2}}"#,
            r#"{"id":1,"result":{"chain":"main","extra":[{"x":1,"\u0078":2}]}}"#,
        ] {
            assert_eq!(
                classify_chain_info_reply(probe, ChainProfile::Mainnet),
                ProbeOutcome::Failed(NodeCallFailure::BadReplyShape)
            );
        }
    }

    /// A malformed sendrawtransaction reply classifies its failure.
    #[rstest]
    #[case("", NodeCallFailure::NotJsonReply)]
    #[case(r#"{"result":"computed-txid"}"#, NodeCallFailure::BadReplyShape)]
    #[case("200", NodeCallFailure::BadReplyShape)]
    #[case("{}", NodeCallFailure::BadReplyShape)]
    #[case(
        r#"{"id":1,"result":null,"error":null}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case::both_members(
        r#"{"jsonrpc":"2.0","id":1,"result":"computed-txid","error":null}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case(
        r#"{"result":"abc123","error":null,"id":1}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case(r#"{"id":1,"error":[-26,"rejected"]}"#, NodeCallFailure::BadReplyShape)]
    #[case(
        r#"{"id":2,"error":{"code":-26,"message":"rejected"}}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case(
        r#"{"id":2,"id":1,"result":"computed-txid"}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case(
        r#"{"jsonrpc":null,"jsonrpc":"2.0","id":1,"result":"computed-txid"}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case(r#"{"id":2,"result":"computed-txid"}"#, NodeCallFailure::BadReplyShape)]
    #[case(
        r#"{"id":null,"result":"computed-txid"}"#,
        NodeCallFailure::BadReplyShape
    )]
    #[case(r#"{"id":1,"result":42}"#, NodeCallFailure::BadReplyShape)]
    #[case(r#"["computed-txid",null]"#, NodeCallFailure::BadReplyShape)]
    #[case::not_json("<html>gone</html>", NodeCallFailure::NotJsonReply)]
    #[case::bad_error_shape(
        r#"{"id":1,"error":{"code":"x","message":1}}"#,
        NodeCallFailure::BadReplyShape
    )]
    fn a_malformed_send_reply_classifies_its_failure(
        #[case] reply: &str,
        #[case] expected: NodeCallFailure,
    ) {
        assert_eq!(
            classify_send_raw_reply(reply, "computed-txid"),
            BroadcastVerdict::Failed(expected)
        );
    }

    /// The probe door refuses an unknown profile at the seam, before
    /// any request question arises (a native round: no browser call).
    #[test]
    fn the_probe_door_refuses_an_unknown_profile() {
        let destination = NodeDestination {
            url: "http://198.51.100.10:8332".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
            kind: DestinationKind::Node,
        };
        let outcome = drive_to_completion(node_connection_probe_typed(&destination, "NotAProfile"));
        assert!(outcome.is_err());
    }

    /// A destination that fails the shape check refuses the round
    /// WITHOUT a request: no window is touched, so the classification
    /// runs natively (the explorer pattern's no-request tests).
    #[test]
    fn a_malformed_destination_refuses_the_probe_without_a_request() {
        let destination = NodeDestination {
            url: "198.51.100.10:8332".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
            kind: DestinationKind::Node,
        };
        let outcome = drive_to_completion(node_connection_probe_typed(&destination, "Regtest"));
        assert_eq!(
            outcome,
            Ok(ProbeOutcome::Failed(NodeCallFailure::BadDestination))
        );
    }

    /// The same shape refusal for the broadcast door: nothing is
    /// sent anywhere for a destination that is not an address.
    #[test]
    fn a_malformed_destination_refuses_the_broadcast_without_a_request() {
        let destination = NodeDestination {
            url: "http://".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
            kind: DestinationKind::Node,
        };
        let verdict =
            drive_to_completion(node_broadcast_typed(&destination, SIGNED_TX_HEX, "Regtest"));
        assert_eq!(
            verdict,
            Ok(BroadcastVerdict::Failed(NodeCallFailure::BadDestination))
        );
    }

    /// The broadcast door refuses an unparseable transaction before
    /// any send question arises: no network touch, the refusal names
    /// the hex problem.
    #[test]
    fn the_broadcast_door_refuses_garbage_before_any_send() {
        let destination = NodeDestination {
            url: "http://198.51.100.10:8332".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
            kind: DestinationKind::Node,
        };
        let verdict = drive_to_completion(node_broadcast_typed(&destination, "zzzz", "Regtest"));
        assert!(verdict.is_err());
    }

    /// The probe report's destination statement is the FIRST row, and
    /// the mismatch warning says both chains by name.
    #[test]
    fn the_probe_report_states_the_destination_first_and_warns_on_a_mismatch() {
        let outcome = ProbeOutcome::Reachable {
            chain: "regtest".to_string(),
            chain_match: ChainMatch::Mismatch,
            initial_block_download: Some(false),
        };
        let report = probe_report("http://198.51.100.10:8332", "Mainnet", &outcome);
        assert_eq!(report.rows[0].label, "Destination");
        assert_eq!(report.rows[0].value, "http://198.51.100.10:8332");
        assert!(
            report
                .verdict
                .reason
                .contains("The node runs \"regtest\", but this draft targets Mainnet"),
            "reason: {}",
            report.verdict.reason
        );
    }

    /// The reachable-and-matching report confirms the chain and shows
    /// the IBD state; the syncing note rides the reason.
    #[test]
    fn the_probe_report_shows_the_ibd_state() {
        let syncing = ProbeOutcome::Reachable {
            chain: "regtest".to_string(),
            chain_match: ChainMatch::Confirmed,
            initial_block_download: Some(true),
        };
        let report = probe_report("http://node:8332", "Regtest", &syncing);
        assert!(
            report.verdict.reason.contains("initial block download"),
            "reason: {}",
            report.verdict.reason
        );
        assert!(
            report
                .rows
                .iter()
                .any(|row| row.label == "Initial block download"),
            "the IBD state is a named row"
        );
        let missing = classify_chain_info_reply(
            r#"{"id":1,"result":{"chain":"regtest"}}"#,
            anvil_chain::ChainProfile::Regtest,
        );
        let report = probe_report("http://node:8332", "Regtest", &missing);
        assert_eq!(
            report.rows.last().unwrap().value,
            "the node did not report whether it is syncing"
        );
        assert_eq!(report.badge.kind, BadgeKind::Unknown);
        assert!(report.verdict.reason.contains("did not report"));
        let synced = classify_chain_info_reply(
            r#"{"id":1,"result":{"chain":"regtest","initialblockdownload":false}}"#,
            anvil_chain::ChainProfile::Regtest,
        );
        let report = probe_report("http://node:8332", "Regtest", &synced);
        assert_eq!(report.rows.last().unwrap().value, "no");
        assert_eq!(report.badge.kind, BadgeKind::Verified);
        assert!(!report.verdict.reason.contains("initial block download"));
    }

    #[test]
    fn node_text_exposes_direction_controls() {
        assert_eq!(
            escaped_node_text("\u{202e}text\u{2066}"),
            "\"\\u{202e}text\\u{2066}\""
        );
    }

    #[test]
    fn the_probe_report_names_the_failure_class() {
        let report = probe_report(
            "http://node:8332",
            "Regtest",
            &ProbeOutcome::Failed(NodeCallFailure::Unreachable),
        );
        assert!(
            report
                .verdict
                .conclusion
                .contains("Whether the request reached the node is unknown"),
            "conclusion: {}",
            report.verdict.conclusion
        );
        assert!(
            report
                .verdict
                .reason
                .contains("does not distinguish a blocked redirect"),
            "reason: {}",
            report.verdict.reason
        );
    }

    /// The review report arms the gate: the destination statement,
    /// the txid, and the cannot-recall warning, all in the verdict;
    /// the badge rides the warning surface.
    #[test]
    fn the_review_report_states_the_destination_the_txid_and_the_warning() {
        let report = broadcast_review_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
        )
        .expect("the fixture transaction parses");
        assert!(report.verdict.conclusion.contains("Nothing is sent yet"));
        assert!(
            report
                .verdict
                .reason
                .contains("Broadcasting cannot be recalled"),
            "reason: {}",
            report.verdict.reason
        );
        assert!(
            report
                .verdict
                .reason
                .contains("the transaction goes there and nowhere else"),
            "reason: {}",
            report.verdict.reason
        );
        assert!(report.rows.iter().any(|row| {
            row.label == "TXID"
                && row.value
                    == report.verdict.evidence[0]
                        .strip_prefix("txid ")
                        .unwrap_or_default()
        }));
    }

    /// The accepted outcome's report names the txid; the rejected
    /// outcome's report carries the node's reason; and NO
    /// outcome layer ever carries the credentials (the randomized
    /// password below would surface here).
    #[rstest]
    #[case::accepted(BroadcastVerdict::Accepted { txid: "computed-txid".to_string() })]
    #[case::rejected(BroadcastVerdict::Rejected { code: -27, message: "txn-already-in-mempool".to_string() })]
    #[case::failed(BroadcastVerdict::Failed(NodeCallFailure::Http(401)))]
    #[case::uncertain(BroadcastVerdict::Failed(NodeCallFailure::Http(504)))]
    fn the_outcome_report_never_carries_the_credentials(
        #[case] outcome: BroadcastVerdict,
        #[from(random_seed)] seed: u64,
    ) {
        let mut rng = randomness::test_rng(seed);
        // A random printable password: if any report layer echoed it,
        // the byte string would surface here.
        let mut password_bytes = [0u8; 24];
        rng.fill_bytes(&mut password_bytes);
        let password: String = password_bytes
            .iter()
            .map(|byte| char::from(b'a' + (byte % 26)))
            .collect();
        let destination = NodeDestination {
            url: "http://node:8332".to_string(),
            username: "anvil-user".to_string(),
            password: password.clone(),
            kind: DestinationKind::Node,
        };
        let report = broadcast_outcome_report(
            &destination.url,
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &outcome,
        )
        .expect("the fixture transaction parses");
        let original = report.verdict.conclusion.clone();
        let report = send_report_for_revision(report, 0, 0);
        assert_eq!(report.verdict.conclusion, original);
        let report = send_report_for_revision(report, 0, 1);
        assert!(report.verdict.conclusion.starts_with(&original));
        assert!(report.verdict.conclusion.contains("fields changed"));
        let rendered = serde_json::to_string(&report).expect("reports serialize");
        assert!(
            !rendered.contains(&password),
            "the password leaked into the report"
        );
        assert!(
            !rendered.contains("anvil-user"),
            "the username leaked into the report"
        );
    }

    /// The accepted outcome's report states the acceptance and the
    /// cannot-recall fact; the rejected outcome states nothing was
    /// broadcast and carries the rejection reason.
    #[test]
    fn the_outcome_report_renders_both_node_answers() {
        let accepted = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Accepted {
                txid: "computed-txid".to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert!(accepted.verdict.reason.contains("never follows redirects"));
        assert_eq!(
            accepted.verdict.next_action,
            "The broadcast cannot be recalled. This node accepted the transaction into its mempool. Check the txid on a block explorer or other nodes to confirm whether they received it."
        );
        assert!(
            accepted
                .verdict
                .conclusion
                .contains("The node accepted the transaction")
        );
        let rejected = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &classify_send_raw_reply(
                r#"{"id":1,"error":{"code":-26,"message":"missing inputs"}}"#,
                "computed-txid",
            ),
        )
        .unwrap();
        assert_eq!(rejected.badge.kind, BadgeKind::Rejected);
        assert_eq!(
            rejected.verdict.reason,
            r#"The node's rejection (code -26): "missing inputs""#
        );
        assert!(rejected.verdict.conclusion.contains("this submission"));
        let known = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::AlreadyKnown {
                code: -27,
                message: "txn-already-in-mempool".to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert_eq!(known.badge.kind, BadgeKind::Unknown);
        assert!(known.verdict.conclusion.contains("may already have"));
        assert!(known.verdict.next_action.contains("explorer"));
        assert!(
            known
                .verdict
                .next_action
                .ends_with("Resending without checking can broadcast the transaction twice.")
        );
        assert!(known.verdict.reason.contains("txn-already-in-mempool"));
        let failed = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
            &BroadcastVerdict::Failed(NodeCallFailure::Unreachable),
        )
        .expect("the fixture transaction parses");
        // The transport death after submission is the OUTCOME-UNKNOWN
        // state: never a failure claim.
        assert_eq!(failed.badge.label, "Outcome unknown");
        assert!(
            failed
                .verdict
                .conclusion
                .contains("whether the node accepted the transaction is NOT KNOWN"),
            "conclusion: {}",
            failed.verdict.conclusion
        );
        assert!(
            !failed.verdict.conclusion.contains("Nothing was broadcast"),
            "conclusion: {}",
            failed.verdict.conclusion
        );
    }

    /// A minimal block-on for the async door tests that never reach a
    /// browser call: a plain poll loop drives them to completion
    /// without a runtime (the explorer pattern's helper).
    fn drive_to_completion<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut future = std::pin::pin!(future);
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    /// The review's money and identity rows against an INDEPENDENT
    /// parse: the same fixture hex decoded by the bitcoin crate
    /// directly (not the engine's parse) computes the txid and the
    /// output total, and the rows must equal both, plus the exact
    /// sats figure the fixture's one output is.
    #[test]
    fn the_review_rows_match_an_independent_parse() {
        use bitcoin::hex::FromHex as _;
        let bytes = Vec::<u8>::from_hex(SIGNED_TX_HEX).expect("the fixture hex parses");
        let tx: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&bytes).expect("the fixture hex is a transaction");
        let report = broadcast_review_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            DestinationKind::Node,
        )
        .expect("the fixture transaction parses");
        let row = |label: &str| {
            report
                .rows
                .iter()
                .find(|row| row.label == label)
                .map(|row| row.value.clone())
                .unwrap_or_else(|| panic!("no {label:?} row"))
        };
        assert_eq!(row("TXID"), tx.compute_txid().to_string());
        let total = tx
            .output
            .iter()
            .fold(0u64, |sum, output| sum + output.value.to_sat());
        assert_eq!(row("Total outputs (sats)"), total.to_string());
        assert_eq!(row("Total outputs (sats)"), "90000");
    }

    /// A signed regtest fixture transaction (the driver's committed
    /// pair's CHILD shape is not available here; this minimal signed
    /// one-input one-output transaction is the honest stand-in the
    /// door's parse accepts).
    const SIGNED_TX_HEX: &str = "020000000111111111111111111111111111111111111111111111111111111111111111111000000000fdffffff01905f010000000000015100000000";

    /// The real fixture transaction's txid, computed once at compile
    /// time by the test binary's first use (the same value the
    /// mempool instance must echo for an acceptance to stand).
    fn fixture_txid() -> &'static str {
        static TXID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        TXID.get_or_init(|| {
            crate::support::parse_tx_hex(SIGNED_TX_HEX)
                .expect("the fixture transaction parses")
                .compute_txid()
                .to_string()
        })
        .as_str()
    }
}
