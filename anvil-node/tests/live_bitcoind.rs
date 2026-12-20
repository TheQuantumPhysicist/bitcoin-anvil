//! Live handshake against real bitcoind in a podman container.
//!
//! - Gated: runs only when `ANVIL_NODE_LIVE_BITCOIND=1` is set (the
//!   backend-contract pattern: real backend, env-var guarded, runs in CI or
//!   on request). Without the variable the test returns silently.
//! - The container port is never hand-picked: podman assigns a free host
//!   port for published port 18444 and the test reads it back with
//!   `podman port` (the OS-assigned-port rule, containerized).
//! - Readiness is checked BY PROBING, not by a bare TCP connect: the
//!   rootless port proxy accepts connections before the container's backend
//!   is listening and then resets them mid-handshake, so a connect success
//!   proves nothing; bitcoind binds its P2P port late in startup. The probe
//!   is retried until a real handshake completes or the budget runs out.
//! - The host podman CLI fails at "creating events dirs"; the working
//!   invocation goes through the user's podman system-service socket:
//!   `podman --url unix:///run/user/501/podman/podman.sock ...`
//!   (recorded in the crate README; override the URL with
//!   `ANVIL_NODE_PODMAN_URL` if the socket path differs).

#![forbid(unsafe_code)]

use anvil_chain::ChainProfile;
use anvil_node::{Clock as _, ProbeOutcome, RealClock, probe};
use std::process::Command;
use std::time::Duration;

const GATE_ENV: &str = "ANVIL_NODE_LIVE_BITCOIND";
const PODMAN_URL_ENV: &str = "ANVIL_NODE_PODMAN_URL";
const PODMAN_URL_DEFAULT: &str = "unix:///run/user/501/podman/podman.sock";
const CONTAINER: &str = "anvil-node-live-bitcoind";
const IMAGE: &str = "docker.io/bitcoin/bitcoin:latest";
const READY_BUDGET: Duration = Duration::from_secs(120);

/// A podman command routed through the system-service socket.
fn podman() -> Command {
    let url = std::env::var(PODMAN_URL_ENV).unwrap_or_else(|_| PODMAN_URL_DEFAULT.to_owned());
    let mut command = Command::new("podman");
    command.arg("--url").arg(&url);
    command
}

/// The running container; removal happens on drop, even on test failure.
struct Container;

impl Container {
    fn start() -> Self {
        // Idempotent cleanup of a leftover container from a crashed run:
        // the "no such container" failure is expected and ignored.
        let _ = podman().args(["rm", "-f", CONTAINER]).status();
        let started = podman()
            .args([
                "run",
                "-d",
                "--name",
                CONTAINER,
                "-p",
                "127.0.0.1::18444",
                IMAGE,
                "bitcoind",
                "-regtest",
                "-listen=1",
                "-listenonion=0",
                "-printtoconsole",
            ])
            .output()
            .expect("podman run must execute");
        assert!(
            started.status.success(),
            "podman run failed: {} {}",
            String::from_utf8_lossy(&started.stdout),
            String::from_utf8_lossy(&started.stderr)
        );
        Container
    }

    /// The host port podman assigned for the container's P2P port 18444,
    /// plus the first successful probe report.
    fn wait_p2p_ready(&self, clock: &RealClock) -> (u16, ProbeOutcome) {
        let deadline = clock.monotonic_now() + READY_BUDGET;
        let port = loop {
            assert!(
                clock.monotonic_now() < deadline,
                "container never reported its port mapping"
            );
            let mapped = podman()
                .args(["port", CONTAINER, "18444"])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&mapped.stdout).to_string();
            // Lines look like "127.0.0.1:37123".
            if let Some(line) = text.lines().next()
                && let Some((_host, port)) = line.rsplit_once(':')
                && let Ok(port) = port.parse::<u16>()
            {
                break port;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        loop {
            assert!(
                clock.monotonic_now() < deadline,
                "bitcoind never completed a handshake on port {port}"
            );
            match probe(
                "127.0.0.1",
                port,
                ChainProfile::Regtest,
                Duration::from_secs(2),
            ) {
                // Startup races (proxy reset before the backend listens) are
                // retried; the budget bounds them.
                Err(_) => {}
                Ok(report) => match report.outcome {
                    ProbeOutcome::Handshaked(_) => return (port, report.outcome),
                    ProbeOutcome::Unreachable(_) => {}
                },
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // Best-effort cleanup; a failure here must not mask the test result.
        let _ = podman().args(["rm", "-f", CONTAINER]).status();
    }
}

#[test]
fn live_bitcoind_regtest_handshake() {
    let Some(_) = std::env::var_os(GATE_ENV) else {
        // Gated live test: env var not set, nothing to do.
        return;
    };
    let _container = Container::start();
    let (port, outcome) = _container.wait_p2p_ready(&RealClock);
    let ProbeOutcome::Handshaked(session) = outcome else {
        panic!("the readiness loop only returns a completed handshake");
    };

    // Attach the run output as the artifact.
    println!("live probe against 127.0.0.1:{port} (profile regtest)");
    println!("  connect latency:  {:?}", session.connect_latency);
    println!("  protocol version: {}", session.peer.protocol_version);
    println!("  user agent:       {}", session.peer.user_agent_display());
    println!(
        "  services:         {} (0x{:x})",
        session.peer.services_named(),
        session.peer.services
    );
    println!("  start height:     {}", session.peer.start_height);
    println!("  relay:            {}", session.peer.relay);
    println!("  wtxidrelay:       {}", session.wtxidrelay);
    println!("  sendaddrv2:       {}", session.sendaddrv2);
    println!("  ping received:    {}", session.ping_received);

    assert!(
        session.peer.user_agent.starts_with("/Satoshi"),
        "expected a Satoshi user agent, got {:?}",
        session.peer.user_agent_display()
    );
    assert!(session.peer.start_height >= 0);
}
