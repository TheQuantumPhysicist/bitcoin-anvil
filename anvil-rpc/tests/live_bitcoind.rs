//! Live JSON-RPC against real bitcoind in a podman container.
//!
//! - Gated: runs only when `ANVIL_RPC_LIVE_BITCOIND=1` is set (the
//!   backend-contract pattern: real backend, env-var guarded, runs in CI
//!   or on request). Without the variable the test returns silently.
//! - The container port is never hand-picked: podman assigns a free host
//!   port for the container's RPC port 18443 and the test reads it back
//!   with `podman port` (the OS-assigned-port rule, containerized).
//! - Readiness is checked BY CALLING getblockchaininfo, not by a bare TCP
//!   connect: the rootless port proxy accepts connections before the
//!   container's backend is listening. The call is retried until the
//!   cookie exists and the chain info parses, or the budget runs out.
//! - Auth is the COOKIE FILE path: bitcoind writes its data-dir cookie
//!   through a mounted temp dir, so the client exercises Core's default
//!   credential mechanism end to end. No user/pass flags, no secrets on
//!   any command line of ours.
//! - The host podman CLI fails at "creating events dirs"; the working
//!   invocation goes through the user's podman system-service socket:
//!   `podman --url unix:///run/user/501/podman/podman.sock ...`
//!   (recorded in the crate README; override with `ANVIL_RPC_PODMAN_URL`
//!   if the socket path differs).

#![forbid(unsafe_code)]

use anvil_chain::ChainProfile;
use anvil_rpc::{
    Auth, Client, Clock as _, Config, RealClock, expected_chain_name, get_blockchain_info,
};
use std::process::Command;
use std::time::Duration;

const GATE_ENV: &str = "ANVIL_RPC_LIVE_BITCOIND";
const PODMAN_URL_ENV: &str = "ANVIL_RPC_PODMAN_URL";
const PODMAN_URL_DEFAULT: &str = "unix:///run/user/501/podman/podman.sock";
const CONTAINER: &str = "anvil-rpc-live-bitcoind";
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
struct Container {
    /// Host temp dir mounted at /data inside the container; the cookie
    /// file appears under <dir>/regtest/.cookie.
    _data_dir: std::path::PathBuf,
}

impl Container {
    fn start() -> Self {
        let data_dir = std::env::temp_dir().join(format!("anvil-rpc-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data_dir);
        std::fs::create_dir_all(&data_dir).expect("the temp data dir is creatable");
        // Idempotent cleanup of a leftover container from a crashed run:
        // the "no such container" failure is expected and ignored.
        let _ = podman().args(["rm", "-f", CONTAINER]).status();
        let started = podman()
            .args([
                "run",
                "-d",
                "--name",
                CONTAINER,
                "-v",
                &format!("{}:/data", data_dir.display()),
                "-p",
                "127.0.0.1::18443",
                IMAGE,
                "bitcoind",
                "-regtest",
                "-datadir=/data",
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
        Self {
            _data_dir: data_dir,
        }
    }

    /// The host port podman assigned for the container's RPC port.
    fn wait_rpc_ready(&self) -> u16 {
        let deadline = RealClock.monotonic_now() + READY_BUDGET;
        loop {
            assert!(
                RealClock.monotonic_now() < deadline,
                "container never reported its port mapping"
            );
            let mapped = podman()
                .args(["port", CONTAINER, "18443"])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&mapped.stdout).to_string();
            // Lines look like "127.0.0.1:37123".
            if let Some(line) = text.lines().next()
                && let Some((_host, port)) = line.rsplit_once(':')
                && let Ok(port) = port.parse::<u16>()
            {
                return port;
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
fn live_bitcoind_regtest_rpc() {
    let Some(_) = std::env::var_os(GATE_ENV) else {
        // Gated live test: env var not set, nothing to do.
        return;
    };
    let container = Container::start();
    let port = container.wait_rpc_ready();

    // Point the client at the mapped port with cookie auth; poll until the
    // node answers (the cookie appears when bitcoind's RPC is up).
    let cookie = container._data_dir.join("regtest").join(".cookie");
    let config = Config::from_json_str(&format!(
        r#"{{"host": "127.0.0.1", "port": {port}, "timeout_seconds": 5, "auth": {{"mode": "cookie-file", "path": {:?}}}}}"#,
        cookie
    ))
    .expect("the live config is valid");
    let client = Client::new(
        config.host.clone(),
        config.effective_port(ChainProfile::Regtest),
        Auth::CookieFile(cookie),
        config.timeout(),
    );
    let deadline = RealClock.monotonic_now() + READY_BUDGET;
    let info = loop {
        assert!(
            RealClock.monotonic_now() < deadline,
            "bitcoind never answered getblockchaininfo"
        );
        match get_blockchain_info(&client) {
            Ok(info) => break info,
            // Startup races (proxy resets, absent cookie, wallet-less
            // warmup) are retried; the budget bounds them.
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    };

    // The chain sanity anchor holds against the real node: the regtest
    // profile's expected name is what bitcoind reports.
    assert_eq!(info.chain, expected_chain_name(ChainProfile::Regtest));
    println!("live rpc against 127.0.0.1:{port} (profile regtest)");
    println!("  chain:      {}", info.chain);
    println!("  blocks:     {}", info.blocks);
    println!("  headers:    {}", info.headers);
    println!("  tip:        {}", info.bestblockhash);
    println!("  IBD:        {}", info.initial_block_download);

    // The typed refusal path against the real node: a garbage sendrawtransaction
    // is the node's own RPC error object (a data refusal, not a transport one).
    let error = anvil_rpc::send_raw_transaction(&client, "zz-not-hex").unwrap_err();
    let rendered = error.to_string();
    assert!(
        rendered.contains("RPC error") || rendered.contains("refused the call"),
        "expected a typed RPC refusal, got: {rendered}"
    );
}
