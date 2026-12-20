//! Probe command tests: a std TcpListener plays the bitcoind side, driving
//! the real handshake against the pinned wire vectors of anvil-node's own
//! test suite (the live bitcoind version capture and the handshake script
//! shape), plus the exit-code table and the clap boundary.

use super::probe;
use crate::cli::{Cli, NodeProbeArgs};
use crate::error::CliError;
use crate::test_util::{random_below, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::hashes::{Hash as _, sha256d};
use bitcoin::hex::FromHex as _;
use clap::Parser as _;
use rstest::rstest;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

/// Regtest magic (the profile the scripted probes run under).
const REGTEST_MAGIC: [u8; 4] = [0xFA, 0xBF, 0xB5, 0xDA];

/// Header length: magic 4 + command 12 + length 4 + checksum 4.
const HEADER_LEN: usize = 24;

/// Live bitcoind capture from anvil-node's wire tests: the peer's version
/// payload of a Bitcoin Core v32.1.0 regtest handshake, verbatim bytes.
const BITCOIND_VERSION_PAYLOAD_HEX: &str = "81110100090c000000000000703c286b000000000000000000000000000000000000000000000000000000000000090c00000000000000000000000000000000000000000000000044ba9cba83d30b21102f5361746f7368693a33322e312e302f0000000001";

/// Builds one wire frame: header (magic, zero-padded command, u32 length,
/// first four bytes of the double-SHA256 checksum) plus payload.
fn frame(magic: [u8; 4], command: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&magic);
    let mut command_bytes = [0u8; 12];
    command_bytes[..command.len()].copy_from_slice(command.as_bytes());
    out.extend_from_slice(&command_bytes);
    let payload_len = u32::try_from(payload.len()).expect("test payloads fit u32");
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&sha256d::Hash::hash(payload).to_byte_array()[..4]);
    out.extend_from_slice(payload);
    out
}

/// Reads one full frame from the probe side of the socket; returns the
/// command name and payload.
fn read_frame(stream: &mut TcpStream, magic: [u8; 4]) -> (String, Vec<u8>) {
    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(&header[..4], &magic, "the probe dials the requested magic");
    let payload_len = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let mut payload = vec![0u8; usize::try_from(payload_len).unwrap()];
    stream.read_exact(&mut payload).unwrap();
    let command_end = header[4..16]
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(12);
    (
        String::from_utf8(header[4..4 + command_end].to_vec()).unwrap(),
        payload,
    )
}

/// Sends the peer's version (the pinned bitcoind capture), completes the
/// handshake, and plays the drain window: wtxidrelay, sendaddrv2, a ping
/// (answered by the probe's pong), then hang up -- the EOF ends the drain.
fn peer_version_and_drain_script(stream: &mut TcpStream) {
    let payload = Vec::from_hex(BITCOIND_VERSION_PAYLOAD_HEX).unwrap();
    stream
        .write_all(&frame(REGTEST_MAGIC, "version", &payload))
        .unwrap();
    let (command, _) = read_frame(stream, REGTEST_MAGIC);
    assert_eq!(command, "verack");
    stream
        .write_all(&frame(REGTEST_MAGIC, "verack", &[]))
        .unwrap();
    stream
        .write_all(&frame(REGTEST_MAGIC, "wtxidrelay", &[]))
        .unwrap();
    stream
        .write_all(&frame(REGTEST_MAGIC, "sendaddrv2", &[]))
        .unwrap();
    stream
        .write_all(&frame(REGTEST_MAGIC, "ping", &[7; 8]))
        .unwrap();
    let (command, pong_payload) = read_frame(stream, REGTEST_MAGIC);
    assert_eq!(command, "pong");
    assert_eq!(pong_payload, [7; 8]);
}

/// The scripted peer's full happy path.
fn happy_peer_script(stream: &mut TcpStream) {
    let (command, _) = read_frame(stream, REGTEST_MAGIC);
    assert_eq!(command, "version");
    peer_version_and_drain_script(stream);
}

/// Spawns the scripted peer on an OS-assigned loopback port.
fn spawn_peer(script: impl FnOnce(&mut TcpStream) + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        script(&mut stream);
    });
    addr
}

fn probe_args(host: String, port: u16, timeout: u64) -> NodeProbeArgs {
    NodeProbeArgs {
        host,
        port,
        profile: ChainProfile::Regtest,
        timeout,
    }
}

/// Full pass against the pinned bitcoind capture: exit 0, the human form
/// names every handshake fact, the stderr JSON mirrors the same report.
#[test]
fn probe_reports_the_handshake_facts_and_exits_0() {
    let addr = spawn_peer(happy_peer_script);
    let output = probe(probe_args("127.0.0.1".to_owned(), addr.port(), 5)).unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("profile: Regtest"));
    assert!(output.stdout.contains(&format!(
        "target: 127.0.0.1:{} (magic fabfb5da)",
        addr.port()
    )));
    assert!(output.stdout.contains("verdict: reachable"));
    assert!(output.stdout.contains("protocol version: 70017"));
    assert!(output.stdout.contains("user agent: /Satoshi:32.1.0/"));
    assert!(
        output
            .stdout
            .contains("services: NETWORK|WITNESS|NETWORK_LIMITED|P2P_V2")
    );
    assert!(output.stdout.contains("start height: 0"));
    assert!(output.stdout.contains("relay: yes"));
    assert!(output.stdout.contains("wtxidrelay: yes"));
    assert!(output.stdout.contains("sendaddrv2: yes"));
    assert!(output.stdout.contains("ping answered: yes"));
    assert!(output.stdout.contains("connect latency: "));

    let parsed: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(parsed["host"], "127.0.0.1");
    assert_eq!(parsed["port"], addr.port());
    assert_eq!(parsed["profile"], "Regtest");
    assert_eq!(parsed["magic"], "fabfb5da");
    assert_eq!(parsed["outcome"]["verdict"], "handshaked");
    assert_eq!(parsed["outcome"]["peer"]["protocol_version"], 70017);
    assert_eq!(parsed["outcome"]["peer"]["services"], 0xc09);
    assert_eq!(
        parsed["outcome"]["peer"]["services_named"],
        "NETWORK|WITNESS|NETWORK_LIMITED|P2P_V2"
    );
    assert_eq!(parsed["outcome"]["peer"]["user_agent"], "/Satoshi:32.1.0/");
    assert_eq!(parsed["outcome"]["peer"]["start_height"], 0);
    assert_eq!(parsed["outcome"]["peer"]["relay"], true);
    assert_eq!(parsed["outcome"]["wtxidrelay"], true);
    assert_eq!(parsed["outcome"]["sendaddrv2"], true);
    assert_eq!(parsed["outcome"]["ping_received"], true);
}

/// The user agent is rendered terminal-safe: a hostile peer's control
/// characters are escaped in both output channels.
#[test]
fn hostile_user_agent_is_escaped_in_both_channels() {
    let addr = spawn_peer(|stream| {
        let (command, _) = read_frame(stream, REGTEST_MAGIC);
        assert_eq!(command, "version");
        // A minimal version payload (protocol 70016, zero everywhere else)
        // whose user agent carries a terminal escape sequence.
        let mut payload = Vec::new();
        payload.extend_from_slice(&70016i32.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&0i64.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&[0u8; 16]);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&[0u8; 16]);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&5u8.to_le_bytes());
        payload.extend_from_slice(b"\x1b[31m");
        payload.extend_from_slice(&0i32.to_le_bytes());
        payload.push(0);
        stream
            .write_all(&frame(REGTEST_MAGIC, "version", &payload))
            .unwrap();
        let (command, _) = read_frame(stream, REGTEST_MAGIC);
        assert_eq!(command, "verack");
        stream
            .write_all(&frame(REGTEST_MAGIC, "verack", &[]))
            .unwrap();
        // Hold the socket open: the read returns at EOF when the probe's
        // drain ends and it drops its side.
        let _ = stream.read_to_end(&mut Vec::new());
    });
    let output = probe(probe_args("127.0.0.1".to_owned(), addr.port(), 5)).unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains(r"user agent: \u{1b}[31m"));
    let parsed: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(parsed["outcome"]["peer"]["user_agent"], r"\u{1b}[31m");
}

/// A closed port is the unreachable verdict (exit 0) with the OS cause
/// named, never a failure.
#[test]
fn unreachable_refusal_is_a_verdict_with_exit_0() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let output = probe(probe_args("127.0.0.1".to_owned(), addr.port(), 2)).unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("verdict: unreachable"));
    let parsed: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(parsed["outcome"]["verdict"], "unreachable");
    assert_eq!(parsed["outcome"]["cause"]["cause"], "io");
    assert!(!output.stdout.contains("protocol version"));
}

/// A host that cannot resolve is the unreachable verdict (exit 0) with
/// the cause named.
#[test]
fn unresolved_host_is_a_verdict_with_exit_0() {
    let output = probe(probe_args("anvil-cli-probe.invalid".to_owned(), 1, 2)).unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("verdict: unreachable"));
    assert!(
        output
            .stdout
            .contains("cause: host name did not resolve to any address")
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(parsed["outcome"]["cause"]["cause"], "host_unresolved");
}

/// A peer that sends a frame with the wrong magic sent malformed data:
/// data error, exit 3.
#[test]
fn malformed_peer_is_a_data_error_with_exit_3() {
    let addr = spawn_peer(|stream| {
        let (command, _) = read_frame(stream, REGTEST_MAGIC);
        assert_eq!(command, "version");
        stream
            .write_all(&frame([0, 0, 0, 0], "version", &[]))
            .unwrap();
    });
    let error = probe(probe_args("127.0.0.1".to_owned(), addr.port(), 5))
        .expect_err("a wrong-magic frame is a data error");
    assert!(matches!(error, CliError::Data(_)));
    assert!(error.to_string().contains("malformed protocol data"));
}

/// A peer that accepts and then stalls past the deadline is a transport
/// failure: exit 4, the phase named.
#[test]
fn stalled_peer_is_a_transport_error_with_exit_4() {
    let addr = spawn_peer(|stream| {
        let (command, _) = read_frame(stream, REGTEST_MAGIC);
        assert_eq!(command, "version");
        // Hold the socket open without replying; the read returns at EOF
        // when the timed-out probe drops its side.
        let _ = stream.read_to_end(&mut Vec::new());
    });
    let error = probe(probe_args("127.0.0.1".to_owned(), addr.port(), 1))
        .expect_err("a stalled peer exhausts the deadline");
    assert!(matches!(error, CliError::ProbeTransport(_)));
    assert!(error.to_string().contains("ran out of time during"));
}

/// The handshake tolerates a randomized reply latency well inside the
/// budget: the probe succeeds and the pinned facts survive.
#[rstest]
#[trace]
fn randomized_reply_latency_is_tolerated(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let delay = u64::try_from(random_below(&mut rng, 30)).unwrap();
    let addr = spawn_peer(move |stream| {
        let (command, _) = read_frame(stream, REGTEST_MAGIC);
        assert_eq!(command, "version");
        std::thread::sleep(Duration::from_millis(delay));
        peer_version_and_drain_script(stream);
    });
    let output = probe(probe_args("127.0.0.1".to_owned(), addr.port(), 5)).unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("verdict: reachable"));
    let parsed: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    assert_eq!(parsed["outcome"]["peer"]["protocol_version"], 70017);
}

/// The profile is never guessed: omitting `--profile` is a usage error
/// (exit 2), and an unknown name is refused there too.
#[test]
fn profile_is_required_at_the_clap_boundary() {
    let error = Cli::try_parse_from(["anvil", "node", "probe", "127.0.0.1", "18444"])
        .expect_err("a probe without --profile must not parse");
    assert_eq!(error.exit_code(), 2);

    let error = Cli::try_parse_from([
        "anvil",
        "node",
        "probe",
        "127.0.0.1",
        "18444",
        "--profile",
        "nope",
    ])
    .expect_err("an unknown profile name must not parse");
    assert_eq!(error.exit_code(), 2);
}

/// The timeout flag defaults to 10 seconds and the parsed arguments flow
/// through as typed values.
#[test]
fn probe_arguments_parse_to_typed_values() {
    let parsed = Cli::try_parse_from([
        "anvil",
        "node",
        "probe",
        "127.0.0.1",
        "18444",
        "--profile",
        "regtest",
    ])
    .expect("the minimal probe form parses");
    let crate::cli::Command::Node(crate::cli::NodeCommand {
        subcommand: crate::cli::NodeSubcommand::Probe(args),
    }) = parsed.command
    else {
        panic!("wrong command shape");
    };
    assert_eq!(args.timeout, 10);
    assert_eq!(args.host, "127.0.0.1");
    assert_eq!(args.port, 18444);
    assert_eq!(args.profile, ChainProfile::Regtest);
}
