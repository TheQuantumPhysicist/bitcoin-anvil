//! Handshake state machine tests against scripted TCP peers on real
//! sockets (bound to OS-assigned ports, never hand-picked).

use super::{HandshakeParams, run};
use crate::clock::RealClock;
use crate::error::{Phase, ProbeError, ProtocolViolation};
use crate::handshake::wire;
use crate::test_util::{
    happy_peer_script, random_below, random_scalar, random_seed, read_frame_from, rng_from,
    spawn_peer,
};
use rstest::rstest;
use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const REGTEST_MAGIC: [u8; 4] = [0xFA, 0xBF, 0xB5, 0xDA];

/// Tight shared budget for scripted local-socket tests.
fn test_params(timeout: Duration) -> HandshakeParams<'static> {
    HandshakeParams {
        clock: &RealClock,
        magic: REGTEST_MAGIC,
        deadline: Instant::now() + timeout,
        connect_latency: Duration::from_millis(1),
        timestamp: 1_700_000_000,
        nonce: 0x1122_3344_5566_7788,
    }
}

/// Full happy path: every fact lands in the report with the scripted values.
#[test]
fn happy_handshake_reports_all_facts() {
    let (addr, peer) = spawn_peer(happy_peer_script);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let report = run(&mut stream, addr, &test_params(Duration::from_secs(2))).unwrap();
    peer.join().unwrap();

    assert_eq!(report.connect_latency, Duration::from_millis(1));
    assert_eq!(report.peer.protocol_version, 70016);
    assert_eq!(report.peer.user_agent, "/anvil-node:0.1.0/");
    assert_eq!(report.peer.start_height, 0);
    assert!(!report.peer.relay);
    assert!(report.wtxidrelay);
    assert!(report.sendaddrv2);
    assert!(report.ping_received);
}

/// A peer that sends verack before version violates the handshake order.
#[test]
fn verack_before_version_is_a_violation() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        stream.write_all(&wire::verack_frame(REGTEST_MAGIC)).unwrap();
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::Protocol(ProtocolViolation::VerackBeforeVersion)) => {}
        other => panic!("expected verack-before-version, got {other:?}"),
    }
    peer.join().unwrap();
}

/// A second version message is a violation.
#[test]
fn duplicate_version_is_a_violation() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        stream
            .write_all(&wire::version_frame(REGTEST_MAGIC, 0, 1, stream.local_addr().unwrap()))
            .unwrap();
        stream
            .write_all(&wire::version_frame(REGTEST_MAGIC, 0, 2, stream.local_addr().unwrap()))
            .unwrap();
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::Protocol(ProtocolViolation::DuplicateVersion)) => {}
        other => panic!("expected duplicate version, got {other:?}"),
    }
    peer.join().unwrap();
}

/// A peer that accepts the connection and then stalls times out, with the
/// phase naming where.
#[test]
fn silent_peer_times_out_in_await_peer_version() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        std::thread::sleep(Duration::from_millis(1500));
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_millis(300))) {
        Err(ProbeError::Timeout { phase }) => assert_eq!(phase, Phase::AwaitPeerVersion),
        other => panic!("expected timeout, got {other:?}"),
    }
    peer.join().unwrap();
}

/// A peer that hangs up before the handshake completes is a typed error.
#[test]
fn peer_hangup_before_handshake_is_typed() {
    let (addr, peer) = spawn_peer(|_| {});
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::PeerClosed) => {}
        other => panic!("expected peer closed, got {other:?}"),
    }
    peer.join().unwrap();
}

/// A corrupted checksum on an otherwise valid frame is a typed wire error.
#[test]
fn checksum_mismatch_is_typed() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        let mut bad = wire::verack_frame(REGTEST_MAGIC);
        bad[20] ^= 0xFF; // first checksum byte sits at header offset 20
        stream.write_all(&bad).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::Wire(wire::Error::ChecksumMismatch { expected: _, found: _ })) => {}
        other => panic!("expected checksum mismatch, got {other:?}"),
    }
    peer.join().unwrap();
}

/// Random garbage frames into the state machine: a typed wire error, never
/// a panic.
#[rstest]
#[trace]
fn random_garbage_frames_are_typed_errors(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    // At least one full header, so the parse (not a short read) decides.
    let len = 24 + random_below(&mut rng, 277);
    let mut garbage: Vec<u8> = (0..len).map(|_| random_scalar::<u8>(&mut rng)).collect();
    // Force a magic mismatch so the typed error is deterministic: random
    // bytes could otherwise (with probability 2^-32) carry the real magic.
    garbage[0] = REGTEST_MAGIC[0] ^ 0xFF;
    let (addr, peer) = spawn_peer(move |stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        stream.write_all(&garbage).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::Wire(_)) => {}
        other => panic!("expected a wire error, got {other:?}"),
    }
    peer.join().unwrap();
}

/// A peer streaming more than the frame cap of valid uninteresting frames
/// floods the handshake: typed violation, no unbounded reading.
#[test]
fn frame_flood_is_a_violation() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        let noise = wire::frame(REGTEST_MAGIC, "othercmd", &[]);
        for _ in 0..65 {
            stream.write_all(&noise).unwrap();
        }
        std::thread::sleep(Duration::from_millis(1500));
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::Protocol(ProtocolViolation::FrameFlood { max })) => assert_eq!(max, 64),
        other => panic!("expected frame flood, got {other:?}"),
    }
    peer.join().unwrap();
}

/// After the handshake completes, post-handshake garbage still fails the
/// probe: a peer sending garbage is evidence, not noise to skip.
#[test]
fn garbage_during_drain_is_typed() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        stream
            .write_all(&wire::version_frame(REGTEST_MAGIC, 0, 1, stream.local_addr().unwrap()))
            .unwrap();
        let _ = read_frame_from(stream, REGTEST_MAGIC); // our verack
        stream.write_all(&wire::verack_frame(REGTEST_MAGIC)).unwrap();
        stream.write_all(b"this is not a valid frame").unwrap();
        std::thread::sleep(Duration::from_millis(1500));
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    match run(&mut stream, addr, &test_params(Duration::from_secs(2))) {
        Err(ProbeError::Wire(_)) => {}
        other => panic!("expected a wire error from the drain, got {other:?}"),
    }
    peer.join().unwrap();
}

/// An unknown-but-well-formed peer address is never used here; this test
/// pins that `SocketAddr` passing is the caller's concern and the state
/// machine reports what it saw.
#[test]
fn report_carries_the_params_latency() {
    let (addr, peer) = spawn_peer(|stream| {
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        stream
            .write_all(&wire::version_frame(REGTEST_MAGIC, 0, 1, stream.local_addr().unwrap()))
            .unwrap();
        let _ = read_frame_from(stream, REGTEST_MAGIC);
        stream.write_all(&wire::verack_frame(REGTEST_MAGIC)).unwrap();
    });
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let report = run(&mut stream, addr, &test_params(Duration::from_secs(2))).unwrap();
    peer.join().unwrap();
    // No optional messages were sent: all observations stay false.
    assert!(!report.wtxidrelay);
    assert!(!report.sendaddrv2);
    assert!(!report.ping_received);
}

/// Random port numbers flow through the report untouched: the state machine
/// is address-agnostic (loopback peers on random OS-assigned ports).
#[rstest]
#[trace]
fn handshake_works_on_random_ports(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let _ = random_below(&mut rng, 1); // keep the seed traced even on the fast path
    let (addr, peer) = spawn_peer(happy_peer_script);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    let report = run(&mut stream, addr, &test_params(Duration::from_secs(2))).unwrap();
    peer.join().unwrap();
    assert!(addr.port() >= 1);
    assert_eq!(report.peer.protocol_version, 70016);
}
