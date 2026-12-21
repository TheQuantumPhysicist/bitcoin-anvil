//! Node-facing surfaces for the browser build: the probe request
//! shape and the honest web verdicts. The engine's dial
//! (`anvil_node::probe`) opens raw TCP, which a browser sandbox cannot
//! grant; nothing here dials, and both modules return typed
//! "unavailable in the browser" verdicts (D-2-5's unavailable class)
//! alongside the exact request a host with sockets would make.

use crate::error::WasmError;
use crate::profile::parse_profile;
use crate::report::{Badge, BadgeKind, EvidenceGroup, InspectionReport, Row, Verdict};
use serde::{Deserialize, Serialize};

/// The probe request as the UI shapes it: the host layer forwards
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

/// The probe as an inspection report. The browser build cannot open
/// raw TCP: the verdict says exactly that, and names the command the
/// engine's own runner executes where sockets exist.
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
            reason: "The engine's probe opens a P2P v1 connection over sockets the browser sandbox does not grant; no bytes left this page.".into(),
            evidence: vec![format!("target {}:{}", request.host, request.port)],
            next_action: format!(
                "Run `anvil node probe {host} {port} --profile {profile}` where the engine has sockets.",
                host = request.host,
                port = request.port,
                profile = request.profile_id
            ),
        },
    }
}

/// The broadcast request as the UI shapes it: the sendrawtransaction
/// call the engine's RPC path makes, with the signed transaction's
/// facts. Nothing here transmits (spec section 2; the ONLY broadcast
/// path in the product is the explicit `anvil rpc broadcast --yes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastRequest {
    /// The node's RPC endpoint as the user names it.
    pub node_label: String,
    /// The signed transaction, hex (public material; not a secret).
    pub signed_tx_hex: String,
    /// The chain profile the request would run under; the CLI command
    /// takes it as `--profile`.
    pub profile_id: String,
}

/// The typed door: shapes the request the display renders. No byte
/// leaves the page here or anywhere else in the wasm layer.
pub fn rpc_broadcast_request_typed(
    node_label: &str,
    signed_tx_hex: &str,
    profile_id: &str,
) -> Result<BroadcastRequest, WasmError> {
    // The profile is parsed so an unknown id fails here, at the seam,
    // like the probe request above.
    parse_profile(profile_id)?;
    // The transaction must parse here: the prepared request is the
    // offline half of the flow, and it refuses garbage before any
    // host-layer question of sending arises.
    crate::support::parse_tx_hex(signed_tx_hex)?;
    Ok(BroadcastRequest {
        node_label: node_label.to_string(),
        signed_tx_hex: signed_tx_hex.trim().to_string(),
        profile_id: profile_id.to_string(),
    })
}

/// The broadcast request as an inspection report: the offline facts a
/// send WOULD carry, and the honest web verdict. Nothing here knows
/// the node's answer: acceptance is only learned when the prepared
/// request is run against the node.
pub fn rpc_broadcast_report(request: &BroadcastRequest) -> Result<InspectionReport, WasmError> {
    let tx = crate::support::parse_tx_hex(&request.signed_tx_hex)?;
    let txid = tx.compute_txid().to_string();
    let mut rows = vec![
        Row::text("Chain profile", request.profile_id.clone()),
        Row::text(
            "Node",
            if request.node_label.trim().is_empty() {
                "Not specified"
            } else {
                &request.node_label
            },
        ),
        Row::text("TXID (computed locally)", txid.clone()),
        Row::number("Recipients", crate::support::widen(tx.output.len())),
    ];
    let mut total_out_sat = 0u64;
    for output in &tx.output {
        total_out_sat = total_out_sat.saturating_add(output.value.to_sat());
    }
    rows.push(Row::sats("Total outputs (sats)", total_out_sat));
    Ok(InspectionReport {
        heading: "Prepared broadcast request".into(),
        badge: Badge::new(BadgeKind::Unknown, "Not sent"),
        rows,
        evidence: vec![EvidenceGroup::new(
            "What would be sent",
            vec![Row::hex("Signed transaction (hex)", request.signed_tx_hex.clone())],
        )],
        verdict: Verdict {
            conclusion: "The broadcast request is prepared, but nothing is submitted: this page sends nothing.".into(),
            reason: "The node's acceptance is not known until the request is run against the node. Broadcasting is the explicit `anvil rpc broadcast --yes` path over a configured node; the browser sandbox has neither the socket nor the credential file that path requires.".into(),
            evidence: vec![format!("txid {txid}")],
            next_action: format!(
                "Run the prepared request through `anvil rpc broadcast <TX|-> --profile {profile} --yes` on a host with the node configured, or let a wallet submit it.",
                profile = request.profile_id
            ),
        },
    })
}
