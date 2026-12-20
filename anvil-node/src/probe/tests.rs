//! End-to-end probe tests: verdicts for unreachable targets and a full
//! `probe()` pass against a scripted peer, through the public API only.

use crate::error::UnreachableCause;
use crate::probe::probe;
use crate::report::ProbeOutcome;
use crate::test_util::{MAGIC_FOR_TESTS, happy_peer_script, spawn_peer};
use anvil_chain::ChainProfile;
use std::net::TcpListener;
use std::time::Duration;

/// A closed port yields the unreachable verdict (connection refused keeps
/// its OS error), and the report echoes the dialed target and magic.
#[test]
fn refused_connection_is_a_verdict_not_an_error() {
    // Bind to an OS-assigned port, then drop the listener: the port is
    // closed, nothing else races for it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let report = probe(
        "127.0.0.1",
        addr.port(),
        ChainProfile::Regtest,
        Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(report.host, "127.0.0.1");
    assert_eq!(report.port, addr.port());
    assert_eq!(report.magic, MAGIC_FOR_TESTS);
    match report.outcome {
        ProbeOutcome::Unreachable(UnreachableCause::Io(_)) => {}
        other => panic!("expected unreachable with an io cause, got {other:?}"),
    }
}

/// A reserved-TLD name that cannot resolve yields the unresolved verdict.
#[test]
fn unresolved_host_is_a_verdict_not_an_error() {
    let report = probe(
        "anvil-node-probe.invalid",
        1,
        ChainProfile::Regtest,
        Duration::from_secs(2),
    )
    .unwrap();
    match report.outcome {
        ProbeOutcome::Unreachable(UnreachableCause::HostUnresolved) => {}
        other => panic!("expected unresolved host, got {other:?}"),
    }
}

/// Full pass through the public API against the scripted happy peer.
#[test]
fn probe_reports_a_completed_handshake() {
    let (addr, peer) = spawn_peer(happy_peer_script);
    let report = probe(
        "127.0.0.1",
        addr.port(),
        ChainProfile::Regtest,
        Duration::from_secs(2),
    )
    .unwrap();
    peer.join().unwrap();
    match report.outcome {
        ProbeOutcome::Handshaked(session) => {
            assert_eq!(session.peer.protocol_version, 70016);
            assert_eq!(session.peer.user_agent, "/anvil-node:0.1.0/");
            assert!(session.ping_received);
        }
        other => panic!("expected a completed handshake, got {other:?}"),
    }
}
