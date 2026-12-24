//! RPC command tests: a std TcpListener plays the node (scripted JSON-RPC
//! replies), the real command functions run over a temp cookie file or a
//! temp config, and the `--yes` boundary is proven by the mock server
//! seeing no request at all.

use super::{broadcast, check, fee, user_pass_from_text, utxos};
use crate::cli::{Cli, RpcBroadcastArgs, RpcCheckArgs, RpcFeeArgs, RpcUtxosArgs};
use crate::error::CliError;
use anvil_chain::ChainProfile;
use clap::Parser as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Coinbin test 18, signed (mainnet): the broadcast fixture, a fully
/// formed signed transaction (provenance in tests/security_regression.rs).
const SIGNED_TX_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// The Coinbin vector's prevout value: the input spends 1 BTC
/// (100000000 sats); the transaction's output is 0.999 BTC (99900000
/// sats), so the fee is exactly 100000 sats (same fixture as
/// anvil-core's COINBIN_MAINNET_UNSIGNED_HEX).
const PREVOUT_SPEC: &str =
    "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec:1:100000000";

/// A getblockchaininfo answer whose chain matches the Mainnet profile:
/// the pre-flight fixture for the `--yes` legs.
const MAINNET_INFO_JSON: &str = r#"{"chain":"main","blocks":870000,"headers":870000,"bestblockhash":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","verificationprogress":1,"initialblockdownload":false}"#;

/// One request the mock received.
#[derive(Debug, Clone)]
struct RecordedRequest {
    /// The JSON-RPC request body text.
    body: String,
}

/// The scripted mock node: records requests, answers each with the canned
/// HTTP response bytes, one connection per request.
struct MockNode {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    _handle: JoinHandle<()>,
}

impl MockNode {
    /// Spawns the mock answering every request with the same canned
    /// HTTP response body.
    fn canned(response_status: u16, body: String) -> Self {
        Self::serve(response_status, std::iter::repeat(body))
    }

    /// Spawns the mock with ONE scripted reply per request, in order:
    /// request N gets reply N, where a reply is the JSON-RPC RESULT text
    /// (wrapped in the success envelope exactly like `success` does; the
    /// broadcast's pre-flight legs need a different answer per method).
    /// A request beyond the script is a test bug: the accept loop
    /// panics, the client sees the dropped connection, and the
    /// request-count assertion fails loudly.
    fn scripted(result_jsons: Vec<String>) -> Self {
        let envelopes = result_jsons.into_iter().map(|result_json| {
            format!("{{\"result\":{result_json},\"error\":null,\"id\":\"anvil-rpc\"}}")
        });
        Self::serve(200, envelopes)
    }

    /// The accept loop both constructors share: records the request,
    /// answers it with the next scripted reply, one connection per
    /// request.
    fn serve(response_status: u16, replies: impl Iterator<Item = String> + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        let mut replies = replies;
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let request = read_request(&mut stream);
                log.lock().unwrap().push(RecordedRequest { body: request });
                let body = replies
                    .next()
                    .expect("the test scripted one reply per request");
                let response = format!(
                    "HTTP/1.1 {response_status} OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });
        Self {
            addr,
            requests,
            _handle: handle,
        }
    }

    /// A JSON-RPC success envelope around the result text.
    fn success(result_json: &str) -> Self {
        Self::canned(
            200,
            format!("{{\"result\":{result_json},\"error\":null,\"id\":\"anvil-rpc\"}}"),
        )
    }

    /// The requests seen so far.
    fn received(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

/// Reads one full HTTP request: head to the blank line, then
/// Content-Length body bytes.
fn read_request(stream: &mut std::net::TcpStream) -> String {
    let mut buffer: Vec<u8> = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "mock saw a closed connection before a full head");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8(buffer[..head_end].to_vec()).unwrap();
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .expect("the client always sends Content-Length");
    while buffer.len() - head_end - 4 < content_length {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "mock saw a closed connection mid-body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8(buffer[head_end + 4..].to_vec()).unwrap()
}

/// Writes a cookie file into the OS temp dir; returns its path.
fn cookie_file(content: &str, tag: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("anvil-cli-rpc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, content).unwrap();
    path
}

/// Writes a config file naming the mock, with cookie auth.
fn cookie_config(mock: &MockNode, tag: &str) -> std::path::PathBuf {
    cookie_config_at(mock.addr.ip().to_string(), mock.addr.port(), tag)
}

/// Writes a cookie-auth config naming an arbitrary host and port (the
/// unreachable-node leg points one at a port nothing listens on).
fn cookie_config_at(host: String, port: u16, tag: &str) -> std::path::PathBuf {
    let cookie = cookie_file("__cookie__:deadbeef", tag);
    let path = std::env::temp_dir().join(format!("anvil-cli-rpc-cfg-{tag}-{}", std::process::id()));
    std::fs::write(
        &path,
        format!(
            r#"{{"host": "{host}", "port": {port}, "auth": {{"mode": "cookie-file", "path": {:?}}}}}"#,
            cookie
        ),
    )
    .unwrap();
    path
}

/// The config path as the CLI argument form.
fn config_arg(path: &std::path::Path) -> String {
    path.to_string_lossy().to_string()
}

#[test]
fn check_happy_path_matches_the_profile() {
    let mock = MockNode::success(
        r#"{"chain":"regtest","blocks":101,"headers":101,"bestblockhash":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","verificationprogress":1,"initialblockdownload":false,"warnings":[]}"#,
    );
    let config = cookie_config(&mock, "check-happy");
    let run = check(RpcCheckArgs {
        config: config_arg(&config),
        profile: ChainProfile::Regtest,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("chains match: yes"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("chain reported: regtest"),
        "{}",
        output.stdout
    );
    // The JSON report went to stderr as the machine channel.
    assert!(
        output.stderr.contains("\"chains_match\": true"),
        "{}",
        output.stderr
    );
    assert_eq!(mock.received().len(), 1);
}

#[test]
fn check_chain_mismatch_is_a_refusal_naming_both_sides() {
    // A node reporting "test" while the profile says Mainnet: exit 3.
    let mock = MockNode::success(
        r#"{"chain":"test","blocks":0,"headers":0,"bestblockhash":"h","initialblockdownload":true}"#,
    );
    let config = cookie_config(&mock, "check-mismatch");
    let run = check(RpcCheckArgs {
        config: config_arg(&config),
        profile: ChainProfile::Mainnet,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 3);
    assert!(
        output.stdout.contains("chain expected: main"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("chain reported: test"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("chains match: no"),
        "{}",
        output.stdout
    );
}

#[test]
fn utxos_reports_exact_sats_script_type_and_confirmations() {
    // Two outpoints: the mock answers the first with a UTXO, the second
    // with null (absent). Same canned reply serves both orders? No: the
    // mock is canned; the FIRST reply is the UTXO and would also answer
    // the second. Use two mocks: one per single-outpoint call.
    let mock = MockNode::success(
        r#"{"bestblock":"0f91","confirmations":5,"value":0.94000000,"scriptPubKey":{"asm":"OP_DUP","hex":"76a914097072524438d003d23a2f23edb65aae1bb3e46988ac","type":"pubkeyhash"},"coinbase":false}"#,
    );
    let config = cookie_config(&mock, "utxos");
    let run = utxos(RpcUtxosArgs {
        outpoints: vec![String::from(
            "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec:1",
        )],
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("amount: 94000000 sat"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("script type: P2PKH"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("confirmations: 5"),
        "{}",
        output.stdout
    );
    assert_eq!(mock.received().len(), 1);
    assert!(
        mock.received()[0].body.contains(r#""method":"gettxout""#),
        "{}",
        mock.received()[0].body
    );
}

#[test]
fn utxos_absent_outpoint_is_a_typed_row() {
    let mock = MockNode::success("null");
    let config = cookie_config(&mock, "utxos-absent");
    let run = utxos(RpcUtxosArgs {
        outpoints: vec![String::from(
            "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec:0",
        )],
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(
        output
            .stdout
            .contains("status: absent (spent, or unknown to the node)"),
        "{}",
        output.stdout
    );
}

#[test]
fn malformed_outpoint_is_a_data_error() {
    let mock = MockNode::success("null");
    let config = cookie_config(&mock, "utxos-malformed");
    let error = utxos(RpcUtxosArgs {
        outpoints: vec![String::from("not-an-outpoint")],
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
    })
    .unwrap_err();
    match error {
        CliError::Data(_) => {}
        other => panic!("expected a data error, got {other:?}"),
    }
    // The malformed outpoint failed locally: nothing was sent.
    assert!(mock.received().is_empty());
}

#[test]
fn fee_view_reports_the_floor_rate() {
    let mock = MockNode::success(r#"{"feerate": 0.00012340, "blocks": 6}"#);
    let config = cookie_config(&mock, "fee");
    let run = fee(RpcFeeArgs {
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        target: 6,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(
        output.stdout.contains("feerate: 12340 sat/kvB"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("feerate floor: 12 sat/vB"),
        "{}",
        output.stdout
    );
}

#[test]
fn fee_insufficient_data_is_a_data_refusal() {
    let mock =
        MockNode::success(r#"{"errors": ["Insufficient data or no feerate found"], "blocks": 2}"#);
    let config = cookie_config(&mock, "fee-insufficient");
    let error = fee(RpcFeeArgs {
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        target: 2,
    })
    .unwrap_err();
    let message = format!("{error}");
    assert!(message.contains("Insufficient data"), "{message}");
}

#[test]
fn broadcast_dry_run_touches_no_socket() {
    // THE --yes boundary: the mock is reachable, but the dry run must not
    // send a single byte. The proof is server-side: zero requests seen.
    let mock = MockNode::success("null");
    let config = cookie_config(&mock, "dry-run");
    let run = broadcast(RpcBroadcastArgs {
        tx: SIGNED_TX_HEX.to_owned(),
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        prevout: vec![PREVOUT_SPEC.to_owned()],
        yes: false,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(
        output
            .stdout
            .contains("outcome: dry run (nothing sent; repeat with --yes to send)"),
        "{}",
        output.stdout
    );
    assert!(output.stdout.contains("txid: "), "{}", output.stdout);
    assert!(
        mock.received().is_empty(),
        "the dry run dialed the node: {:?}",
        mock.received()
    );
}

#[test]
fn broadcast_yes_tests_the_connection_then_sends_exactly_once() {
    // Core 32 answers sendrawtransaction with the accepted txid as a
    // JSON string (pinned regtest evidence). The mock scripts the
    // pre-flight's getblockchaininfo FIRST (chain matching the Mainnet
    // profile), then the send. The echoed id is distinct from the
    // fixture's locally computed one, so the assertion proves the
    // outcome line carries the NODE's answer, not the local txid.
    let node_echo = "d701a7b74c8061d16924363f9029defdb556e4f2ab82ec5cfab3bf60cbb8b1e2";
    let mock = MockNode::scripted(vec![
        MAINNET_INFO_JSON.to_owned(),
        format!(r#""{node_echo}""#),
    ]);
    let config = cookie_config(&mock, "yes");
    let run = broadcast(RpcBroadcastArgs {
        tx: SIGNED_TX_HEX.to_owned(),
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        prevout: vec![PREVOUT_SPEC.to_owned()],
        yes: true,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 0);
    // The pre-flight's verdict and destination facts print with the
    // report: the send was tested first, by construction.
    assert!(
        output.stdout.contains("connection check: passed"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("chain reported: main"),
        "{}",
        output.stdout
    );
    assert!(output.stdout.contains("outcome: sent"), "{}", output.stdout);
    assert!(
        output.stdout.contains(&format!("sent txid: {node_echo}")),
        "{}",
        output.stdout
    );
    let received = mock.received();
    assert_eq!(received.len(), 2);
    assert!(
        received[0].body.contains(r#""method":"getblockchaininfo""#),
        "{}",
        received[0].body
    );
    assert!(
        received[1]
            .body
            .contains(r#""method":"sendrawtransaction""#),
        "{}",
        received[1].body
    );
    assert!(
        received[1].body.contains(SIGNED_TX_HEX),
        "{}",
        received[1].body
    );
}

#[test]
fn broadcast_preflight_mismatch_refuses_and_sends_nothing() {
    // The node answers the pre-flight with a foreign chain: the
    // broadcast is refused (exit 3, the report still printed) and the
    // mock never sees sendrawtransaction.
    let mock = MockNode::scripted(vec![String::from(
        r#"{"chain":"test","blocks":0,"headers":0,"bestblockhash":"h","initialblockdownload":false}"#,
    )]);
    let config = cookie_config(&mock, "yes-mismatch");
    let run = broadcast(RpcBroadcastArgs {
        tx: SIGNED_TX_HEX.to_owned(),
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        prevout: vec![PREVOUT_SPEC.to_owned()],
        yes: true,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 3);
    assert!(
        output.stdout.contains("outcome: refused (nothing sent)"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .contains("refusal: chain mismatch (the node runs test, the profile requires main)"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .contains("next action: run anvil rpc check --profile Mainnet for the full probe"),
        "{}",
        output.stdout
    );
    // The typed refusal in the machine channel.
    assert!(
        output.stderr.contains(r#""reason": "chain_mismatch""#),
        "{}",
        output.stderr
    );
    let received = mock.received();
    assert_eq!(received.len(), 1);
    assert!(
        received[0].body.contains(r#""method":"getblockchaininfo""#),
        "{}",
        received[0].body
    );
}

#[test]
fn broadcast_preflight_unreachable_refuses_and_sends_nothing() {
    // The config names a port nothing listens on: the pre-flight cannot
    // verify the destination, the broadcast refuses with the report
    // printed, and no request can exist anywhere.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = listener.local_addr().unwrap();
    drop(listener);
    let config = cookie_config_at(dead.ip().to_string(), dead.port(), "yes-dead");
    let run = broadcast(RpcBroadcastArgs {
        tx: SIGNED_TX_HEX.to_owned(),
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        prevout: vec![PREVOUT_SPEC.to_owned()],
        yes: true,
    });
    let output = run.unwrap();
    assert_eq!(output.exit_code, 3);
    assert!(
        output.stdout.contains("outcome: refused (nothing sent)"),
        "{}",
        output.stdout
    );
    assert!(
        output
            .stdout
            .contains("refusal: the node could not be reached or verified"),
        "{}",
        output.stdout
    );
    assert!(output.stdout.contains("detail: "), "{}", output.stdout);
    assert!(
        output
            .stdout
            .contains("next action: run anvil rpc check --profile Mainnet for the full probe"),
        "{}",
        output.stdout
    );
    assert!(
        output.stderr.contains(r#""reason": "unreachable""#),
        "{}",
        output.stderr
    );
}

#[test]
fn broadcast_unparsable_tx_is_a_local_data_error() {
    let mock = MockNode::success("null");
    let config = cookie_config(&mock, "bad-tx");
    let error = broadcast(RpcBroadcastArgs {
        tx: String::from("zz-not-hex"),
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        prevout: Vec::new(),
        yes: false,
    })
    .unwrap_err();
    match error {
        CliError::Data(_) => {}
        other => panic!("expected a data error, got {other:?}"),
    }
    assert!(mock.received().is_empty());
}

#[test]
fn broadcast_fee_unknown_without_prevout_coverage() {
    let mock = MockNode::success("null");
    let config = cookie_config(&mock, "fee-unknown");
    let run = broadcast(RpcBroadcastArgs {
        tx: SIGNED_TX_HEX.to_owned(),
        profile: ChainProfile::Mainnet,
        config: config_arg(&config),
        prevout: Vec::new(),
        yes: false,
    });
    let output = run.unwrap();
    assert!(
        output.stdout.contains("total in: unknown"),
        "{}",
        output.stdout
    );
    assert!(
        output.stdout.contains("fee: unknown (1 missing)"),
        "{}",
        output.stdout
    );
}

#[test]
fn missing_config_file_is_an_io_error() {
    let error = check(RpcCheckArgs {
        config: String::from("/nonexistent/anvil-rpc-config.json"),
        profile: ChainProfile::Mainnet,
    })
    .unwrap_err();
    match error {
        CliError::Io(_) => {}
        other => panic!("expected an I/O error, got {other:?}"),
    }
}

#[test]
fn malformed_config_is_a_data_error() {
    let path = std::env::temp_dir().join(format!("anvil-cli-rpc-badcfg-{}", std::process::id()));
    std::fs::write(&path, "{not json").unwrap();
    let error = check(RpcCheckArgs {
        config: config_arg(&path),
        profile: ChainProfile::Mainnet,
    })
    .unwrap_err();
    match error {
        CliError::Data(_) => {}
        other => panic!("expected a data error, got {other:?}"),
    }
}

#[test]
fn user_pass_lines_parse_strictly() {
    let parsed = user_pass_from_text("anviluser\nanvilpass\n").unwrap();
    assert_eq!(
        parsed,
        (String::from("anviluser"), String::from("anvilpass"))
    );
    // A colon-containing password survives (the split is at the newline).
    let parsed = user_pass_from_text("anviluser\npass:word:here").unwrap();
    assert_eq!(parsed.1, String::from("pass:word:here"));
    // One line only is a refusal, never a guessed password.
    assert!(user_pass_from_text("only-a-username").is_err());
}

#[test]
fn clap_boundary_broadcast_needs_the_config_flag() {
    let error = Cli::try_parse_from([
        "anvil",
        "rpc",
        "broadcast",
        SIGNED_TX_HEX,
        "--profile",
        "Mainnet",
    ])
    .unwrap_err();
    // clap's own exit code class: a usage error.
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn clap_boundary_utxos_needs_at_least_one_outpoint() {
    let error = Cli::try_parse_from([
        "anvil",
        "rpc",
        "utxos",
        "--profile",
        "Mainnet",
        "--config",
        "cfg.json",
    ])
    .unwrap_err();
    assert_eq!(error.exit_code(), 2);
}
