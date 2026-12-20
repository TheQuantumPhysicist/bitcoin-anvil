//! Bridge-level tests for the probe mirrors: engine reports (built
//! through the public API) render field by field, the cause mirror is
//! exhaustive, and the randomized round trip pins the mirror fidelity.

use super::{
    PeerInfoFrb, ProbeOutcomeFrb, ProbeReportFrb, ProbeRequestFrb, SessionReportFrb,
    UnreachableCauseFrb,
};
use crate::api::ChainProfileFrb;
use anvil_node::{PeerInfo, ProbeOutcome, ProbeReport, SessionReport, UnreachableCause};
use randomness::Rng;
use randomness::distributions::{Distribution as _, StandardUniform};
use randomness::{make_true_rng, test_rng};
use rstest::{fixture, rstest};
use std::time::Duration;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible `ChaCha` stream. The rstest arg prints on failure.
#[fixture]
fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic `ChaCha20` stream from a fixed seed.
fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// A fixed handshake report: the facts a live bitcoind announces.
fn handshaked_report() -> ProbeReport {
    ProbeReport {
        host: "127.0.0.1".to_owned(),
        port: 18444,
        magic: [0xFA, 0xBF, 0xB5, 0xDA],
        outcome: ProbeOutcome::Handshaked(SessionReport {
            connect_latency: Duration::from_micros(412),
            peer: PeerInfo {
                protocol_version: 70017,
                services: 0xc09,
                user_agent: "/Satoshi:32.1.0/".to_owned(),
                start_height: 0,
                relay: true,
            },
            wtxidrelay: true,
            sendaddrv2: false,
            ping_received: true,
        }),
    }
}

/// A handshaked report mirrors field by field, including the named
/// services decode and the microsecond latency.
#[test]
fn handshaked_report_mirrors_field_by_field() {
    let mirrored = ProbeReportFrb::from(handshaked_report());
    assert_eq!(mirrored.host, "127.0.0.1");
    assert_eq!(mirrored.port, 18444);
    assert_eq!(mirrored.magic_hex, "fabfb5da");
    match mirrored.outcome {
        ProbeOutcomeFrb::Handshaked { session } => {
            assert_eq!(session.connect_latency_us, 412);
            assert_eq!(session.peer.protocol_version, 70017);
            assert_eq!(session.peer.services, 0xc09);
            assert_eq!(
                session.peer.services_named,
                "NETWORK|WITNESS|NETWORK_LIMITED|P2P_V2"
            );
            assert_eq!(session.peer.user_agent, "/Satoshi:32.1.0/");
            assert_eq!(session.peer.start_height, 0);
            assert!(session.peer.relay);
            assert!(session.wtxidrelay);
            assert!(!session.sendaddrv2);
            assert!(session.ping_received);
        }
        ProbeOutcomeFrb::Unreachable { cause: _ } => {
            panic!("expected the handshaked mirror, got the unreachable one")
        }
    }
}

/// The user agent crosses ONLY in its terminal-safe form.
#[test]
fn hostile_user_agent_is_escaped_in_the_mirror() {
    let mut report = handshaked_report();
    if let ProbeOutcome::Handshaked(session) = &mut report.outcome {
        session.peer.user_agent = "\u{1b}[31mpeer".to_owned();
    }
    let mirrored = ProbeReportFrb::from(report);
    match mirrored.outcome {
        ProbeOutcomeFrb::Handshaked { session } => {
            assert_eq!(session.peer.user_agent, r"\u{1b}[31mpeer");
        }
        ProbeOutcomeFrb::Unreachable { cause: _ } => {
            panic!("expected the handshaked mirror, got the unreachable one")
        }
    }
}

/// Every unreachable cause mirrors to its typed variant, exhaustively;
/// the OS error survives as text.
#[test]
fn unreachable_causes_mirror_exhaustively() {
    let causes = [
        (
            UnreachableCause::HostUnresolved,
            UnreachableCauseFrb::HostUnresolved,
        ),
        (UnreachableCause::TimedOut, UnreachableCauseFrb::TimedOut),
        (
            UnreachableCause::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connection refused",
            )),
            UnreachableCauseFrb::Io {
                error: "connection refused".to_owned(),
            },
        ),
    ];
    for (cause, expected) in causes {
        let report = ProbeReport {
            host: "node.invalid".to_owned(),
            port: 1,
            magic: [0; 4],
            outcome: ProbeOutcome::Unreachable(cause),
        };
        match ProbeReportFrb::from(report).outcome {
            ProbeOutcomeFrb::Unreachable { cause } => assert_eq!(cause, expected),
            ProbeOutcomeFrb::Handshaked { session: _ } => {
                panic!("expected the unreachable mirror, got the handshaked one")
            }
        }
    }
}

/// The request shape carries the four parameters the UI collects; the
/// profile mirror stays the shared picker vocabulary.
#[test]
fn the_request_carries_the_shaped_parameters() {
    let request = ProbeRequestFrb {
        host: "node.example".to_owned(),
        port: 8333,
        profile: ChainProfileFrb::Mainnet,
        timeout_secs: 10,
    };
    assert_eq!(request.host, "node.example");
    assert_eq!(request.port, 8333);
    assert_eq!(request.profile, ChainProfileFrb::Mainnet);
    assert_eq!(request.timeout_secs, 10);
}

/// Randomized mirror fidelity: a random services bitmask and latency
/// render exactly what the engine's own accessors report.
#[rstest]
#[trace]
fn randomized_reports_mirror_exactly(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let services: u64 = StandardUniform.sample(&mut rng);
        let raw_micros: u64 = StandardUniform.sample(&mut rng);
        let micros = raw_micros % 5_000_000;
        let engine_peer = PeerInfo {
            protocol_version: 70016,
            services,
            user_agent: "/anvil-node:0.1.0/".to_owned(),
            start_height: 0,
            relay: true,
        };
        let report = ProbeReport {
            host: "127.0.0.1".to_owned(),
            port: 18444,
            magic: [0xFA, 0xBF, 0xB5, 0xDA],
            outcome: ProbeOutcome::Handshaked(SessionReport {
                connect_latency: Duration::from_micros(micros),
                peer: engine_peer.clone(),
                wtxidrelay: false,
                sendaddrv2: false,
                ping_received: false,
            }),
        };
        let mirrored = ProbeReportFrb::from(report);
        match mirrored.outcome {
            ProbeOutcomeFrb::Handshaked { session } => {
                assert_eq!(
                    session,
                    SessionReportFrb {
                        connect_latency_us: micros,
                        peer: PeerInfoFrb::from(engine_peer),
                        wtxidrelay: false,
                        sendaddrv2: false,
                        ping_received: false,
                    }
                );
                assert_eq!(session.peer.services, services);
            }
            ProbeOutcomeFrb::Unreachable { cause: _ } => {
                panic!("expected the handshaked mirror, got the unreachable one")
            }
        }
    }
}
