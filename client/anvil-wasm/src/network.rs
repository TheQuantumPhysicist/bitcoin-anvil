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
//!   node's acceptance or its rejection reason verbatim.
//!
//! Nothing dials on its own: both doors run one POST per click, to
//! the destination and nowhere else. The P2P probe door at the bottom
//! keeps its offline shape: a browser tab cannot open raw TCP, and
//! the verdict says exactly that.

use crate::error::WasmError;
use crate::profile::parse_profile;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use serde::{Deserialize, Serialize};

/// The destination the user named: the node's RPC URL plus its RPC
/// credentials. The pair is credential material (D-1-6): never
/// persisted, never rendered, never logged. The type deliberately
/// derives no Debug, so no failure dump can ever carry the password.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeDestination {
    /// The node's RPC URL: http:// or https://, like
    /// http://192.168.1.46:8332.
    pub url: String,
    /// The node's RPC username. Session-only (D-1-6).
    pub username: String,
    /// The node's RPC password. Secret: session-only (D-1-6).
    pub password: String,
}

/// The destination URL's shape, hand-coded (no regex): an http:// or
/// https:// prefix and a non-empty remainder. Shared by the doors and
/// the page (one rule, one home: the page pre-runs it to focus the
/// field, the door re-runs it before any request).
pub fn destination_url_shape(url: &str) -> bool {
    let url = url.trim();
    let rest = if let Some(rest) = url.strip_prefix("http://") {
        rest
    } else if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else {
        return false;
    };
    // A bare "http://" names no host, and a leading slash means the
    // authority (the host) is empty.
    !rest.is_empty() && !rest.starts_with('/')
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
    #[serde(default)]
    initialblockdownload: bool,
}

/// The getblockchaininfo reply's typed shape.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ChainInfoReply {
    result: Option<ChainInfo>,
    error: Option<RpcErrorBody>,
}

/// The sendrawtransaction reply's typed shape. The result field is
/// deliberately unread: acceptance is the error's absence (the result
/// is the txid on modern nodes, null on older ones, whatever a fork
/// pleases), and the verdict reports the locally computed txid.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SendRawReply {
    error: Option<RpcErrorBody>,
}

/// Why one node call could not complete, classified for its
/// user-facing line (D-2-6): plain words, honest about what happened
/// on the wire, no wire jargon. The line names the destination only
/// where the sentence needs it (the page already shows that field),
/// and never the credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeCallFailure {
    /// The destination is not an http:// or https:// address: no
    /// request was sent.
    BadDestination,
    /// No answer at all: a network failure, or the node refused the
    /// browser's cross-origin request (CORS).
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
    RpcRejected { code: i64, message: String },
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
            Self::BadDestination => "No request was sent: the destination is not an http:// or https:// address. Enter the node's address, like http://192.168.1.46:8332.".to_string(),
            Self::Unreachable => format!(
                "The browser could not reach the node at {}. Check the address and port, and that the node accepts requests from this page.",
                destination_url.trim()
            ),
            Self::Http(status) => {
                if *status == 401 || *status == 403 {
                    "The node refused the credentials (the server answered). Check the username and password.".to_string()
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
            Self::BadReplyShape => {
                "The node answered, but the reply did not carry the expected answer.".to_string()
            }
            Self::RpcRejected { code, message } => {
                format!("The node rejected the request (code {code}): {message}")
            }
        }
    }

    /// The failed round's verdict surface: the badge and headline
    /// sentence per class, so the headline agrees with what the wire
    /// did and never claims a refusal was an unreachable node. The
    /// reason's detail is `line`'s. Shared by the probe and the
    /// broadcast outcome.
    fn headline(&self) -> (Badge, String) {
        match self {
            Self::BadDestination => (
                Badge::new(BadgeKind::Unknown, "Not sent"),
                "No request was sent: the destination is not an http:// or https:// address."
                    .to_string(),
            ),
            Self::Unreachable => (
                Badge::new(BadgeKind::Unknown, "Not reachable"),
                "The node was not reached; no answer came back.".to_string(),
            ),
            Self::Http(status) if *status == 401 || *status == 403 => (
                Badge::new(BadgeKind::Rejected, "Refused the credentials"),
                "The node was reached, and it refused the credentials.".to_string(),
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
                "The node answered, but the reply did not carry the expected answer.".to_string(),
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

    /// The broadcast round's send fact, per class: the honest word on
    /// whether the transaction left. A refusal or a non-processing
    /// answer broadcast nothing; an unread reply leaves the node's
    /// acceptance unknown.
    fn send_fact(&self) -> &'static str {
        match self {
            Self::BadDestination
            | Self::Unreachable
            | Self::Http(_)
            | Self::RpcRejected {
                code: _,
                message: _,
            } => "Nothing was broadcast.",
            Self::Unreadable | Self::NotJsonReply | Self::BadReplyShape => {
                "Whether the node accepted the transaction is not known."
            }
        }
    }
}

/// One POST to the destination: the typed JSON-RPC body, the
/// Authorization header built from the entered credentials, the reply
/// read as text. One fetch per call, to the destination and nowhere
/// else. A failure classifies itself for the user-facing line (D-2-6);
/// the raw JsValue error is intentionally dropped: its only content is
/// the browser's opaque dump, and Unreachable is the classification
/// (CORS included, like the explorer fetch's).
async fn node_call(destination: &NodeDestination, body: &str) -> Result<String, NodeCallFailure> {
    let url = destination.url.trim();
    if !destination_url_shape(url) {
        return Err(NodeCallFailure::BadDestination);
    }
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
    init.set_body(&wasm_bindgen::JsValue::from_str(body));
    init.set_headers(&headers.into());
    let request = web_sys::Request::new_with_str_and_init(url, &init)
        .map_err(|_| NodeCallFailure::Unreachable)?;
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
        initial_block_download: bool,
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
    let parsed: ChainInfoReply = match serde_json::from_value(value) {
        Ok(parsed) => parsed,
        Err(_) => return ProbeOutcome::Failed(NodeCallFailure::BadReplyShape),
    };
    if let Some(error) = parsed.error {
        return ProbeOutcome::Failed(NodeCallFailure::RpcRejected {
            code: error.code,
            message: error.message,
        });
    }
    let Some(info) = parsed.result else {
        return ProbeOutcome::Failed(NodeCallFailure::BadReplyShape);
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
        id: 1,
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
        Row::text("Destination", destination_url.trim()),
        Row::text("Chain profile", profile_id),
    ];
    let (badge, verdict) = match outcome {
        ProbeOutcome::Reachable {
            chain,
            chain_match,
            initial_block_download,
        } => {
            rows.push(Row::text("Node chain", chain.clone()));
            rows.push(Row::text(
                "Initial block download",
                if *initial_block_download {
                    "yes: the node is still syncing"
                } else {
                    "no"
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
            if *initial_block_download {
                verdict.reason.push_str(" The node is still in initial block download: its view of the chain is incomplete.");
            }
            (badge, verdict)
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
    /// The node accepted the transaction: the locally computed txid
    /// (the node's acceptance is the error's absence; its result field
    /// echoes the txid on modern nodes and is null on older ones).
    Accepted { txid: String },
    /// The node rejected the transaction: its error, verbatim.
    Rejected { code: i64, message: String },
    /// The round failed before the node could judge the transaction:
    /// the classified failure.
    Failed(NodeCallFailure),
}

/// Parses the sendrawtransaction reply text into the broadcast
/// verdict. Pure, so the native tests run it.
fn classify_send_raw_reply(reply: &str, txid: &str) -> BroadcastVerdict {
    let value = match serde_json::from_str::<serde_json::Value>(reply) {
        Ok(value) => value,
        Err(_) => return BroadcastVerdict::Failed(NodeCallFailure::NotJsonReply),
    };
    let parsed: SendRawReply = match serde_json::from_value(value) {
        Ok(parsed) => parsed,
        Err(_) => return BroadcastVerdict::Failed(NodeCallFailure::BadReplyShape),
    };
    match parsed.error {
        Some(error) => BroadcastVerdict::Rejected {
            code: error.code,
            message: error.message,
        },
        None => BroadcastVerdict::Accepted {
            txid: txid.to_string(),
        },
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
        id: 1,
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
        Row::text("Destination", destination_url.trim()),
        Row::text("Chain profile", profile_id),
        Row::text("TXID", txid.to_string()),
        Row::number("Recipients", crate::support::widen(tx.output.len())),
    ];
    let mut total_out_sat = 0u64;
    for output in &tx.output {
        total_out_sat = total_out_sat.saturating_add(output.value.to_sat());
    }
    rows.push(Row::sats("Total outputs (sats)", total_out_sat));
    rows
}

/// The armed review's report (the confirm gate's first half): the
/// destination statement, the transaction's facts, the
/// cannot-recall warning. Nothing is sent here; the NEXT press sends.
pub fn broadcast_review_report(
    destination_url: &str,
    signed_tx_hex: &str,
    profile_id: &str,
) -> Result<InspectionReport, WasmError> {
    let tx = crate::support::parse_tx_hex(signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    Ok(InspectionReport {
        heading: "Broadcast review".into(),
        // The armed caution rides the warning surface (the severity
        // grammar maps BadgeKind::Unknown there); the label names the
        // state.
        badge: Badge::new(BadgeKind::Unknown, "Armed"),
        rows: broadcast_rows(destination_url, profile_id, &txid, &tx),
        evidence: vec![EvidenceGroup::new(
            "What will be sent",
            vec![Row::hex("Signed transaction (hex)", signed_tx_hex.trim().to_string())],
        )],
        verdict: Verdict {
            conclusion: "Nothing is sent yet: the next press sends the transaction to this node and nowhere else.".into(),
            reason: "This node is the destination: the transaction goes there and nowhere else. Broadcasting cannot be recalled: once the node accepts, the transaction is on the network.".into(),
            evidence: vec![format!("txid {txid}")],
            next_action: "Press Broadcast transaction to send it, or edit anything on the page to disarm.".into(),
        },
    })
}

/// The broadcast outcome's report: the node's acceptance (the txid)
/// or its rejection, verbatim.
pub fn broadcast_outcome_report(
    destination_url: &str,
    signed_tx_hex: &str,
    profile_id: &str,
    outcome: &BroadcastVerdict,
) -> Result<InspectionReport, WasmError> {
    let tx = crate::support::parse_tx_hex(signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    let (badge, verdict) = match outcome {
        BroadcastVerdict::Accepted { txid: _ } => (
            Badge::new(BadgeKind::Verified, "Accepted"),
            Verdict {
                conclusion: format!("The node accepted the transaction: {txid}."),
                reason: "The page sent the transaction to the destination and the node returned success. The transaction went there and nowhere else.".to_string(),
                evidence: vec![format!("txid {txid}")],
                next_action: "The broadcast cannot be recalled. The node relays it from here; confirm the txid on the node or an explorer.".into(),
            },
        ),
        BroadcastVerdict::Rejected { code, message } => (
            Badge::new(BadgeKind::Rejected, "Rejected by the node"),
            Verdict {
                conclusion: "The node rejected the transaction; nothing was broadcast.".into(),
                reason: format!("The node's rejection, verbatim (code {code}): {message}"),
                evidence: vec![format!("txid {txid}")],
                next_action: "Fix the transaction and broadcast again; everything you entered is still in place.".into(),
            },
        ),
        BroadcastVerdict::Failed(failure) => {
            let (badge, mut conclusion) = failure.headline();
            conclusion.push(' ');
            conclusion.push_str(failure.send_fact());
            (
                badge,
                Verdict {
                    conclusion,
                    reason: failure.line(destination_url),
                    evidence: vec![],
                    next_action: "Check the destination and the credentials, then broadcast again."
                        .into(),
                },
            )
        }
    };
    Ok(InspectionReport {
        heading: "Broadcast outcome".into(),
        badge,
        rows: broadcast_rows(destination_url, profile_id, &txid, &tx),
        evidence: vec![EvidenceGroup::new(
            "What was sent",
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
    #[case("http://192.168.1.46:8332", true)]
    #[case("https://node.example.org:8332", true)]
    #[case("http://127.0.0.1:18443/wallet/test", true)]
    #[case("192.168.1.46:8332", false)]
    #[case("ftp://192.168.1.46:8332", false)]
    #[case("http://", false)]
    #[case("https://", false)]
    #[case("http:///", false)]
    #[case("", false)]
    #[case("   ", false)]
    fn the_destination_url_shape_gates_the_two_schemes(#[case] url: &str, #[case] valid: bool) {
        assert_eq!(destination_url_shape(url), valid, "url: {url:?}");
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
        "No request was sent: the destination is not an http:// or https:// address. Enter the node's address, like http://192.168.1.46:8332."
    )]
    #[case(
        NodeCallFailure::Unreachable,
        "The browser could not reach the node at http://node:8332. Check the address and port, and that the node accepts requests from this page."
    )]
    #[case(
        NodeCallFailure::Http(401),
        "The node refused the credentials (the server answered). Check the username and password."
    )]
    #[case(
        NodeCallFailure::Http(403),
        "The node refused the credentials (the server answered). Check the username and password."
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
        "The node answered, but the reply did not carry the expected answer."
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

    /// An HTTP 401/403 means the node WAS reached and refused the
    /// credentials: the probe's and the broadcast's headlines must
    /// say exactly that, never that the node was unreachable, and
    /// the broadcast adds the honest send fact.
    #[rstest]
    #[case(401)]
    #[case(403)]
    fn a_credentials_refusal_headline_agrees_with_the_wire(#[case] status: u16) {
        let report = probe_report(
            "http://node:8332",
            "Regtest",
            &ProbeOutcome::Failed(NodeCallFailure::Http(status)),
        );
        assert!(
            report
                .verdict
                .conclusion
                .contains("The node was reached, and it refused the credentials"),
            "conclusion: {}",
            report.verdict.conclusion
        );
        assert!(
            !report.verdict.conclusion.contains("not reached"),
            "conclusion: {}",
            report.verdict.conclusion
        );
        assert!(
            report
                .verdict
                .reason
                .contains("The node refused the credentials (the server answered)"),
            "reason: {}",
            report.verdict.reason
        );
        let outcome = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            &BroadcastVerdict::Failed(NodeCallFailure::Http(status)),
        )
        .expect("the fixture transaction parses");
        assert!(
            outcome
                .verdict
                .conclusion
                .contains("The node was reached, and it refused the credentials"),
            "conclusion: {}",
            outcome.verdict.conclusion
        );
        assert!(
            outcome.verdict.conclusion.contains("Nothing was broadcast"),
            "conclusion: {}",
            outcome.verdict.conclusion
        );
        assert!(
            !outcome.verdict.conclusion.contains("did not reach"),
            "conclusion: {}",
            outcome.verdict.conclusion
        );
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

    /// The node's rejection renders its reason verbatim, code
    /// included.
    #[test]
    fn a_rejection_line_carries_the_verbatim_message() {
        let failure = NodeCallFailure::RpcRejected {
            code: -26,
            message: "bad-txns-inputs-missing".to_string(),
        };
        assert_eq!(
            failure.line("http://node:8332"),
            "The node rejected the request (code -26): bad-txns-inputs-missing"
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
    #[case::core_23_testnet_name(
        r#"{"result":{"chain":"test","initialblockdownload":true},"error":null}"#,
        ChainProfile::Testnet3,
        ChainMatch::Confirmed
    )]
    #[case::core_24_testnet_name(
        r#"{"result":{"chain":"testnet3","initialblockdownload":true},"error":null}"#,
        ChainProfile::Testnet3,
        ChainMatch::Confirmed
    )]
    #[case::xbt_unchecked(
        r#"{"result":{"chain":"main","initialblockdownload":false},"error":null}"#,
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
                    reply.contains("initialblockdownload\":true")
                );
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
    #[case::wrong_shape(r#"{"result":[1,2,3]}"#, NodeCallFailure::BadReplyShape)]
    #[case::null_result(r#"{"result":null,"error":null}"#, NodeCallFailure::BadReplyShape)]
    #[case::rpc_error(
        r#"{"result":null,"error":{"code":-5,"message":"No such help topic"}}"#,
        NodeCallFailure::RpcRejected { code: -5, message: "No such help topic".to_string() }
    )]
    fn a_malformed_chain_info_reply_classifies_its_failure(
        #[case] reply: &str,
        #[case] expected: NodeCallFailure,
    ) {
        let outcome = classify_chain_info_reply(reply, ChainProfile::Regtest);
        assert_eq!(outcome, ProbeOutcome::Failed(expected));
    }

    /// A sendrawtransaction reply classifies: the error's absence is
    /// the acceptance (whatever the result field holds), the error's
    /// presence is the verbatim rejection.
    #[rstest]
    #[case::accepted_modern(r#"{"result":"abc123","error":null,"id":1}"#)]
    #[case::accepted_legacy(r#"{"result":null,"error":null}"#)]
    fn an_error_free_send_reply_is_the_acceptance(#[case] reply: &str) {
        let verdict = classify_send_raw_reply(reply, "computed-txid");
        assert_eq!(
            verdict,
            BroadcastVerdict::Accepted {
                txid: "computed-txid".to_string()
            }
        );
    }

    /// The node's sendrawtransaction rejection carries its reason
    /// verbatim (the relay-policy message the verdict shows).
    #[test]
    fn a_send_rejection_carries_the_verbatim_reason() {
        let reply = r#"{"result":null,"error":{"code":-27,"message":"txn-already-in-mempool"}}"#;
        let verdict = classify_send_raw_reply(reply, "computed-txid");
        assert_eq!(
            verdict,
            BroadcastVerdict::Rejected {
                code: -27,
                message: "txn-already-in-mempool".to_string()
            }
        );
    }

    /// A malformed sendrawtransaction reply classifies its failure.
    /// (A foreign result FIELD does not: acceptance is the error's
    /// absence, so the case that fails the shape is a malformed
    /// error object.)
    #[rstest]
    #[case::not_json("<html>gone</html>", NodeCallFailure::NotJsonReply)]
    #[case::bad_error_shape(
        r#"{"error":{"code":"x","message":1}}"#,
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
            url: "http://192.168.1.46:8332".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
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
            url: "192.168.1.46:8332".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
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
            url: "http://192.168.1.46:8332".to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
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
            initial_block_download: false,
        };
        let report = probe_report("http://192.168.1.46:8332", "Mainnet", &outcome);
        assert_eq!(report.rows[0].label, "Destination");
        assert_eq!(report.rows[0].value, "http://192.168.1.46:8332");
        assert!(
            report
                .verdict
                .reason
                .contains("The node runs regtest, but this draft targets Mainnet"),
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
            initial_block_download: true,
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
        let synced = ProbeOutcome::Reachable {
            chain: "regtest".to_string(),
            chain_match: ChainMatch::Confirmed,
            initial_block_download: false,
        };
        let report = probe_report("http://node:8332", "Regtest", &synced);
        assert!(!report.verdict.reason.contains("initial block download"));
    }

    /// The failed probe's report keeps headline and reason on the
    /// same page as the wire: an unreachable destination headlines
    /// the no-answer fact, and the reason names the node it could
    /// not reach.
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
                .contains("The node was not reached"),
            "conclusion: {}",
            report.verdict.conclusion
        );
        assert!(
            report
                .verdict
                .reason
                .contains("The browser could not reach the node at http://node:8332"),
            "reason: {}",
            report.verdict.reason
        );
    }

    /// The review report arms the gate: the destination statement,
    /// the txid, and the cannot-recall warning, all in the verdict;
    /// the badge rides the warning surface.
    #[test]
    fn the_review_report_states_the_destination_the_txid_and_the_warning() {
        let report = broadcast_review_report("http://node:8332", SIGNED_TX_HEX, "Regtest")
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
    /// outcome's report carries the node's reason verbatim; and NO
    /// outcome layer ever carries the credentials (the randomized
    /// password below would surface here).
    #[rstest]
    #[case::accepted(BroadcastVerdict::Accepted { txid: "computed-txid".to_string() })]
    #[case::rejected(BroadcastVerdict::Rejected { code: -27, message: "txn-already-in-mempool".to_string() })]
    #[case::failed(BroadcastVerdict::Failed(NodeCallFailure::Http(401)))]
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
        };
        let report = broadcast_outcome_report(&destination.url, SIGNED_TX_HEX, "Regtest", &outcome)
            .expect("the fixture transaction parses");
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
    /// broadcast and carries the verbatim reason.
    #[test]
    fn the_outcome_report_renders_both_node_answers() {
        let accepted = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            &BroadcastVerdict::Accepted {
                txid: "computed-txid".to_string(),
            },
        )
        .expect("the fixture transaction parses");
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
            &BroadcastVerdict::Rejected {
                code: -27,
                message: "txn-already-in-mempool".to_string(),
            },
        )
        .expect("the fixture transaction parses");
        assert!(
            rejected
                .verdict
                .conclusion
                .contains("nothing was broadcast")
        );
        assert!(
            rejected.verdict.reason.contains("txn-already-in-mempool"),
            "reason: {}",
            rejected.verdict.reason
        );
        let failed = broadcast_outcome_report(
            "http://node:8332",
            SIGNED_TX_HEX,
            "Regtest",
            &BroadcastVerdict::Failed(NodeCallFailure::Unreachable),
        )
        .expect("the fixture transaction parses");
        assert!(
            failed
                .verdict
                .conclusion
                .contains("The node was not reached"),
            "conclusion: {}",
            failed.verdict.conclusion
        );
        assert!(
            failed.verdict.conclusion.contains("Nothing was broadcast"),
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
        let report = broadcast_review_report("http://node:8332", SIGNED_TX_HEX, "Regtest")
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
}
