//! Tests of the Electrum client: wire framing over a std TcpListener
//! mock, the failure taxonomy, and the TOFU pin cycle over TLS with
//! rcgen-generated self-signed certificates.

use super::*;
use crate::clock::RealClock;
use crate::error::{ElectrumError, Phase, PinSource};
use crate::pins::{Fingerprint, KnownHosts, server_key};
use crate::test_util::{random_seed, rng_from, temp_path};
use bitcoin::consensus::Decodable as _;
use randomness::distributions::Distribution as _;
use randomness::distributions::StandardUniform;
use rstest::rstest;
use std::io::BufReader;
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

/// Coinbin test.html "basic transaction building bitcoin" (test 18;
/// vector origin: https://bitcoin.stackexchange.com/questions/3374,
/// runeks). Unsigned, legacy, mainnet: 1 input (vout 1), 1 P2PKH output,
/// 0.999 BTC. Same vector as anvil-core's fixtures.rs (test-private
/// there), provenance unchanged.
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test.html "basic transaction building bitcoin-testnet"
/// (test 19). Unsigned, legacy, testnet3: 1 input (vout 0), 1 P2PKH
/// output. Second fetch fixture so a batch carries two DISTINCT
/// transactions.
const COINBIN_TESTNET_UNSIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

/// The 1-second budget of the timeout test: slow enough for a local
/// server to be alive, fast enough for the suite.
const TIMEOUT_TEST_SECONDS: u64 = 1;

/// The connect budget every other test uses: a local mock answers in
/// microseconds; ten seconds only bounds a pathological stall.
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Decodes a fixture hex into its txid (display order).
fn fixture_txid(hex: &str) -> Txid {
    let raw = Vec::from_hex(hex).unwrap();
    let transaction = bitcoin::Transaction::consensus_decode(&mut raw.as_slice()).unwrap();
    transaction.compute_txid()
}

/// Parses the echoed `"id":N` out of a captured request line (a test-side
/// shape read, the same field the client checks replies by).
fn request_id(line: &str) -> u64 {
    let marker = "\"id\":";
    let start = line.find(marker).expect("the request line carries an id") + marker.len();
    let digits: String = line[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().expect("the id is a decimal number")
}

/// The success reply for one captured request: the fixture hex, id echoed.
fn hex_reply(request_line: &str, hex: &str) -> String {
    format!(
        "{{\"jsonrpc\": \"2.0\", \"result\": \"{hex}\", \"id\": {}}}\n",
        request_id(request_line)
    )
}

/// The refusal reply for one captured request.
fn error_reply(request_line: &str, code: i64, message: &str) -> String {
    format!(
        "{{\"jsonrpc\": \"2.0\", \"error\": {{\"code\": {code}, \"message\": \"{message}\"}}, \"id\": {}}}\n",
        request_id(request_line)
    )
}

/// One `blockchain.transaction.get` request line for a txid, the exact
/// wire shape the client must send.
fn expected_request(id: u64, txid: &Txid) -> String {
    format!("{{\"id\":{id},\"method\":\"blockchain.transaction.get\",\"params\":[\"{txid}\"]}}\n")
}

/// Spawns the plaintext mock Electrum server: one accepted connection,
/// and for each request line one reply chosen by `reply_for` (the
/// request's id is available to it). Every captured request line goes to
/// the channel. The thread runs for the process's lifetime; the socket
/// dies with the test.
fn plaintext_mock(
    reply_for: impl Fn(&str) -> String + Send + 'static,
) -> (SocketAddr, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = Vec::new();
            let read = reader.read_until(b'\n', &mut line).unwrap();
            if read == 0 {
                return;
            }
            let request = String::from_utf8(line).unwrap();
            // A test that stopped listening may have dropped its side of
            // the channel; the mock keeps serving regardless.
            if sender.send(request.clone()).is_err() {
                // The captured lines were only for assertions.
            }
            let reply = reply_for(&request);
            reader.get_mut().write_all(reply.as_bytes()).unwrap();
            reader.get_mut().flush().unwrap();
        }
    });
    (addr, receiver)
}

/// Connects to the mock and fetches `txids` in order.
fn fetch_all(
    addr: SocketAddr,
    txids: &[Txid],
    mode: &ConnectMode,
) -> Result<Vec<FetchItem>, ElectrumError> {
    let mut connection =
        ElectrumConnection::connect("127.0.0.1", addr.port(), mode, TEST_TIMEOUT, &RealClock)?;
    connection.fetch_transactions(txids, &RealClock)
}

/// One fetch: the request line on the wire is the Electrum shape, and the
/// reply's hex comes back byte-exact, the computed-txid check passed.
#[test]
fn plaintext_fetch_round_trip() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let (addr, requests) =
        plaintext_mock(|request| hex_reply(request, COINBIN_MAINNET_UNSIGNED_HEX));
    let items = fetch_all(addr, &[txid], &ConnectMode::Plain).unwrap();
    assert_eq!(requests.recv().unwrap(), expected_request(0, &txid));
    assert_eq!(
        items,
        vec![FetchItem::Fetched {
            txid: txid.to_string(),
            raw_hex: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
        }]
    );
}

/// Two txids over one connection: request ids 0 and 1, both hexes back
/// in order.
#[test]
fn multi_fetch_preserves_order_and_ids() {
    let txid_a = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let txid_b = fixture_txid(COINBIN_TESTNET_UNSIGNED_HEX);
    let (addr, requests) = plaintext_mock(|request| {
        if request_id(request) == 0 {
            hex_reply(request, COINBIN_MAINNET_UNSIGNED_HEX)
        } else {
            hex_reply(request, COINBIN_TESTNET_UNSIGNED_HEX)
        }
    });
    let items = fetch_all(addr, &[txid_a, txid_b], &ConnectMode::Plain).unwrap();
    assert_eq!(requests.recv().unwrap(), expected_request(0, &txid_a));
    assert_eq!(requests.recv().unwrap(), expected_request(1, &txid_b));
    assert_eq!(
        items,
        vec![
            FetchItem::Fetched {
                txid: txid_a.to_string(),
                raw_hex: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
            },
            FetchItem::Fetched {
                txid: txid_b.to_string(),
                raw_hex: COINBIN_TESTNET_UNSIGNED_HEX.to_owned(),
            },
        ]
    );
}

/// The server's own JSON-RPC refusal is a failed ITEM, and the batch
/// continues: the next txid still fetches.
#[test]
fn json_rpc_error_is_a_failed_item_and_the_batch_continues() {
    let refused_txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let good_txid = fixture_txid(COINBIN_TESTNET_UNSIGNED_HEX);
    let (addr, _) = plaintext_mock(|request| {
        if request_id(request) == 0 {
            error_reply(request, 1, "No transaction")
        } else {
            hex_reply(request, COINBIN_TESTNET_UNSIGNED_HEX)
        }
    });
    let items = fetch_all(addr, &[refused_txid, good_txid], &ConnectMode::Plain).unwrap();
    assert_eq!(
        items,
        vec![
            FetchItem::Failed {
                txid: refused_txid.to_string(),
                cause: FetchCause::Rpc {
                    code: 1,
                    message: "No transaction".to_owned(),
                },
            },
            FetchItem::Fetched {
                txid: good_txid.to_string(),
                raw_hex: COINBIN_TESTNET_UNSIGNED_HEX.to_owned(),
            },
        ]
    );
}

/// A reply whose result is not transaction hex is a failed item, typed.
#[test]
fn not_hex_reply_is_a_failed_item() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let (addr, _) = plaintext_mock(|request| hex_reply(request, "not-hex-at-all"));
    let items = fetch_all(addr, &[txid], &ConnectMode::Plain).unwrap();
    assert_eq!(
        items,
        vec![FetchItem::Failed {
            txid: txid.to_string(),
            cause: FetchCause::NotTransactionHex,
        }]
    );
}

/// A reply serving a DIFFERENT transaction for the requested txid is
/// named: the computed txid of the reply does not match the request.
#[test]
fn wrong_transaction_reply_is_named() {
    let requested = fixture_txid(COINBIN_TESTNET_UNSIGNED_HEX);
    let served = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let (addr, _) = plaintext_mock(|request| hex_reply(request, COINBIN_MAINNET_UNSIGNED_HEX));
    let items = fetch_all(addr, &[requested], &ConnectMode::Plain).unwrap();
    assert_eq!(
        items,
        vec![FetchItem::Failed {
            txid: requested.to_string(),
            cause: FetchCause::WrongTransaction {
                actual_txid: served.to_string(),
            },
        }]
    );
}

/// A reply line that is not JSON at all is a malformed-reply error
/// (data-class at the CLI edge).
#[test]
fn malformed_json_reply_refuses() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let (addr, _) = plaintext_mock(|_| "hello, this is not json\n".to_owned());
    match fetch_all(addr, &[txid], &ConnectMode::Plain) {
        Err(ElectrumError::MalformedReply { server, reason }) => {
            assert_eq!(server, format!("127.0.0.1:{}", addr.port()));
            assert!(
                reason.contains("envelope"),
                "reason names the violation: {reason}"
            );
        }
        other => panic!("expected a malformed-reply refusal, got {other:?}"),
    }
}

/// A reply id that does not echo the request's is a desync, refused.
#[test]
fn mismatched_reply_id_refuses() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let (addr, _) =
        plaintext_mock(|_| "{\"jsonrpc\": \"2.0\", \"result\": \"abcd\", \"id\": 5}\n".to_owned());
    match fetch_all(addr, &[txid], &ConnectMode::Plain) {
        Err(ElectrumError::MalformedReply { reason, server: _ }) => {
            assert!(reason.contains("does not match"), "reason: {reason}");
        }
        other => panic!("expected a reply-id refusal, got {other:?}"),
    }
}

/// A reply line that is valid JSON but neither result nor error is
/// refused as malformed, never silently treated as empty.
#[test]
fn reply_without_result_or_error_refuses() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let (addr, _) = plaintext_mock(|request| {
        format!(
            "{{\"jsonrpc\": \"2.0\", \"id\": {}}}\n",
            request_id(request)
        )
    });
    match fetch_all(addr, &[txid], &ConnectMode::Plain) {
        Err(ElectrumError::MalformedReply { reason, server: _ }) => {
            assert!(
                reason.contains("neither a result nor an error"),
                "reason: {reason}"
            );
        }
        other => panic!("expected a malformed-reply refusal, got {other:?}"),
    }
}

/// The server closing the connection before any reply is PeerClosed.
#[test]
fn server_close_before_reply_is_peer_closed() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        // Dropped immediately: the client's request reaches a dead socket.
    });
    match fetch_all(addr, &[txid], &ConnectMode::Plain) {
        Err(ElectrumError::PeerClosed { phase, server: _ }) => {
            assert_eq!(phase, Phase::ReadReply)
        }
        other => panic!("expected a peer-closed refusal, got {other:?}"),
    }
}

/// A dropped listener refuses the connect, with its plain sentence.
#[test]
fn dropped_listener_is_connect_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    match fetch_all(addr, &[txid], &ConnectMode::Plain) {
        Err(error @ ElectrumError::ConnectRefused { server: _ }) => {
            let server = format!("127.0.0.1:{}", addr.port());
            assert_eq!(error.to_string(), format!("connection to {server} refused"));
        }
        other => panic!("expected a connect-refused error, got {other:?}"),
    }
}

/// A host that cannot even be parsed as an address names the failure
/// (the parse fails locally, no DNS lookup, hermetic).
#[test]
fn unparseable_host_names_the_failure() {
    let host = "exa\0mple";
    let error =
        ElectrumConnection::connect(host, 50002, &ConnectMode::Plain, TEST_TIMEOUT, &RealClock)
            .unwrap_err();
    assert!(matches!(error, ElectrumError::HostUnresolved { .. }));
    assert_eq!(
        error.to_string(),
        format!(
            "server {} did not resolve to any address",
            server_key(host, 50002)
        )
    );
}

/// A server that accepts and never answers hits the budget: a timeout
/// named by phase.
#[test]
fn silent_server_times_out() {
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Holds the connection open and never answers for a few seconds
    // (three times the test's budget), then exits so nothing leaks into
    // the test process.
    std::thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        for _ in 0..3 {
            std::thread::sleep(Duration::from_secs(TIMEOUT_TEST_SECONDS));
        }
    });
    let mut connection = ElectrumConnection::connect(
        "127.0.0.1",
        addr.port(),
        &ConnectMode::Plain,
        Duration::from_secs(TIMEOUT_TEST_SECONDS),
        &RealClock,
    )
    .unwrap();
    match connection.fetch_transactions(&[txid], &RealClock) {
        Err(ElectrumError::Timeout { phase, server: _ }) => {
            assert_eq!(phase, Phase::ReadReply)
        }
        other => panic!("expected a read-timeout, got {other:?}"),
    }
}

/// Randomized: a batch of alternating fixtures round-trips through the
/// echo mock, ids in order, every item fetched with its canned hex.
#[rstest]
fn randomized_batch_round_trips(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let draw: u64 = StandardUniform.sample(&mut rng);
    let count = 2 + (draw % 4) as usize;
    let fixture_for_index = |index: usize| {
        if index.is_multiple_of(2) {
            COINBIN_MAINNET_UNSIGNED_HEX
        } else {
            COINBIN_TESTNET_UNSIGNED_HEX
        }
    };
    let txids: Vec<Txid> = (0..count)
        .map(|index| fixture_txid(fixture_for_index(index)))
        .collect();
    let (addr, _) = plaintext_mock(move |request| {
        hex_reply(
            request,
            fixture_for_index(
                usize::try_from(request_id(request))
                    .expect("the mock only echoes this test's small request ids"),
            ),
        )
    });
    let items = fetch_all(addr, &txids, &ConnectMode::Plain).unwrap();
    assert_eq!(items.len(), count);
    for (index, item) in items.iter().enumerate() {
        assert_eq!(
            item,
            &FetchItem::Fetched {
                txid: txids[index].to_string(),
                raw_hex: fixture_for_index(index).to_owned(),
            }
        );
    }
}

// --- TLS: the TOFU cycle over rcgen self-signed certificates -------------

/// A self-signed certificate + key for the mock server, fresh entropy
/// per call.
fn fresh_cert(common_name: &str) -> (rustls::pki_types::CertificateDer<'static>, Vec<u8>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![common_name.to_owned()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let cert = params.self_signed(&key).unwrap();
    (cert.der().clone(), key.serialize_der())
}

/// The server config for one self-signed certificate.
fn server_config(
    cert: &rustls::pki_types::CertificateDer<'static>,
    key_der: &[u8],
) -> rustls::ServerConfig {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key_der.to_vec(),
            )),
        )
        .unwrap()
}

/// The TLS mock: one accepted connection per round; round `i` serves the
/// config the closure builds. Each request line gets the fixture hex
/// back, id echoed. Captured request lines go to the channel (when
/// given). The listener dies with the process.
fn tls_mock(
    connections: usize,
    round_config: impl Fn(usize) -> rustls::ServerConfig + Send + 'static,
    sink: Option<Sender<String>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for round in 0..connections {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let config = round_config(round);
            let mut conn = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
            let mut handshake_ok = true;
            while conn.is_handshaking() {
                match conn.complete_io(&mut stream) {
                    Ok(_) => {}
                    // A client-side refusal (a pin-mismatch test sends an
                    // alert) ends the round; the test asserts on the
                    // client's own error.
                    Err(_) => {
                        handshake_ok = false;
                        break;
                    }
                }
            }
            if !handshake_ok {
                continue;
            }
            let mut tls = rustls::StreamOwned::new(conn, stream);
            'connection: loop {
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match tls.read(&mut byte) {
                        // The test dropped its connection: a dead socket
                        // ends this round's serving loop and the mock
                        // moves to the next round.
                        Ok(0) | Err(_) => break 'connection,
                        Ok(_) => {}
                    }
                    if byte[0] == b'\n' {
                        break;
                    }
                    line.push(byte[0]);
                }
                let request = String::from_utf8(line).unwrap();
                // A test that stopped listening may have dropped its
                // side of the channel; the mock keeps serving regardless.
                if let Some(sink) = &sink {
                    // The newline rides along: captured lines keep the
                    // wire shape (the plaintext mock captures it too).
                    let _ = sink.send(format!("{request}\n"));
                }
                let reply = format!(
                    "{{\"jsonrpc\": \"2.0\", \"result\": \"{COINBIN_MAINNET_UNSIGNED_HEX}\", \"id\": {}}}\n",
                    request_id(&request)
                );
                tls.write_all(reply.as_bytes()).unwrap();
                tls.flush().unwrap();
            }
        }
    });
    addr
}

/// TOFU first use: the connect succeeds, the pin is announced with its
/// CA verdict (self-signed: not publicly verified), and the store holds
/// the line.
#[test]
fn tls_tofu_records_pin_on_first_use() {
    let (cert, key_der) = fresh_cert("anvil-tofu-first");
    let expected_fingerprint = Fingerprint::of(cert.as_ref());
    let store_path = temp_path("tls-tofu-first");
    let known = KnownHosts::at(store_path.clone());
    let config = server_config(&cert, &key_der);
    let addr = tls_mock(1, move |_| config.clone(), None);
    let mode = ConnectMode::Tls(CertCheck::Tofu {
        known_hosts: store_path.clone(),
    });
    let connection =
        ElectrumConnection::connect("127.0.0.1", addr.port(), &mode, TEST_TIMEOUT, &RealClock)
            .unwrap();
    let first_use = connection
        .first_use_pin()
        .expect("a first use was announced");
    assert_eq!(first_use.fingerprint, expected_fingerprint);
    assert!(
        !first_use.publicly_verified,
        "a self-signed cert is not publicly verified"
    );
    assert_eq!(
        known
            .pin_for(&server_key("127.0.0.1", addr.port()))
            .unwrap(),
        Some(expected_fingerprint)
    );
}

/// TOFU reconnect: the recorded pin matches, no new announcement, and
/// the fetch round-trips over TLS.
#[test]
fn tls_tofu_reconnect_matches_pin_and_fetches() {
    let (cert, key_der) = fresh_cert("anvil-tofu-reconnect");
    let store_path = temp_path("tls-tofu-reconnect");
    let config = server_config(&cert, &key_der);
    let (sender, requests) = channel();
    let addr = tls_mock(2, move |_| config.clone(), Some(sender));
    let mode = ConnectMode::Tls(CertCheck::Tofu {
        known_hosts: store_path.clone(),
    });
    let first =
        ElectrumConnection::connect("127.0.0.1", addr.port(), &mode, TEST_TIMEOUT, &RealClock)
            .unwrap();
    assert!(first.first_use_pin().is_some(), "first use recorded");
    drop(first);
    let txid = fixture_txid(COINBIN_MAINNET_UNSIGNED_HEX);
    let mut second =
        ElectrumConnection::connect("127.0.0.1", addr.port(), &mode, TEST_TIMEOUT, &RealClock)
            .unwrap();
    assert!(
        second.first_use_pin().is_none(),
        "a matching pin is silent: no second first-use"
    );
    let items = second.fetch_transactions(&[txid], &RealClock).unwrap();
    assert_eq!(
        items,
        vec![FetchItem::Fetched {
            txid: txid.to_string(),
            raw_hex: COINBIN_MAINNET_UNSIGNED_HEX.to_owned(),
        }]
    );
    assert_eq!(requests.recv().unwrap(), expected_request(0, &txid));
}

/// The pin-strip defense: a server presenting a DIFFERENT certificate
/// after the pin was recorded refuses loudly, with both fingerprints and
/// the store named.
#[test]
fn tls_tofu_changed_cert_refuses_loudly() {
    let (first_cert, first_key) = fresh_cert("anvil-tofu-change-a");
    let (second_cert, second_key) = fresh_cert("anvil-tofu-change-b");
    let pinned = Fingerprint::of(first_cert.as_ref());
    let presented = Fingerprint::of(second_cert.as_ref());
    let store_path = temp_path("tls-tofu-change");
    let config_a = server_config(&first_cert, &first_key);
    let config_b = server_config(&second_cert, &second_key);
    let addr = tls_mock(
        2,
        move |round| {
            if round == 0 {
                config_a.clone()
            } else {
                config_b.clone()
            }
        },
        None,
    );
    let mode = ConnectMode::Tls(CertCheck::Tofu {
        known_hosts: store_path.clone(),
    });
    let first =
        ElectrumConnection::connect("127.0.0.1", addr.port(), &mode, TEST_TIMEOUT, &RealClock)
            .unwrap();
    drop(first);
    let error =
        ElectrumConnection::connect("127.0.0.1", addr.port(), &mode, TEST_TIMEOUT, &RealClock)
            .unwrap_err();
    match &error {
        ElectrumError::CertMismatch {
            expected,
            actual,
            pin: PinSource::KnownHosts(path),
            server: _,
        } => {
            assert_eq!(*expected, pinned);
            assert_eq!(*actual, presented);
            assert_eq!(path, &store_path);
        }
        other => panic!("expected a cert-mismatch refusal, got {other:?}"),
    }
    let sentence = error.to_string();
    assert!(
        sentence.contains(&pinned.to_string()),
        "sentence: {sentence}"
    );
    assert!(
        sentence.contains(&presented.to_string()),
        "sentence: {sentence}"
    );
    assert!(
        sentence.contains(&store_path.display().to_string()),
        "sentence: {sentence}"
    );
}

/// An explicit pin: a matching certificate connects (and records
/// nothing), a different one refuses with the cert-file source named.
#[test]
fn tls_explicit_cert_pin_matches_or_refuses() {
    let (cert, key_der) = fresh_cert("anvil-cert-pin");
    let (other_cert, _other_key) = fresh_cert("anvil-cert-pin-other");
    let pinned = Fingerprint::of(cert.as_ref());
    let store_path = temp_path("tls-cert-pin-store");
    let config = server_config(&cert, &key_der);
    let addr = tls_mock(2, move |_| config.clone(), None);

    let matching = ConnectMode::Tls(CertCheck::Pinned {
        fingerprint: pinned,
        source: PinSource::CertFile("/tmp/anvil-test-cert.pem".into()),
    });
    let connection = ElectrumConnection::connect(
        "127.0.0.1",
        addr.port(),
        &matching,
        TEST_TIMEOUT,
        &RealClock,
    )
    .unwrap();
    assert!(
        connection.first_use_pin().is_none(),
        "an explicit pin records nothing"
    );
    assert!(
        !store_path.exists(),
        "the TOFU store is untouched by an explicit pin"
    );
    // The mock serves one connection at a time: this one must close
    // before the mismatch connect is accepted.
    drop(connection);

    let mismatched = ConnectMode::Tls(CertCheck::Pinned {
        fingerprint: Fingerprint::of(other_cert.as_ref()),
        source: PinSource::CertFile("/tmp/anvil-test-cert-other.pem".into()),
    });
    match ElectrumConnection::connect(
        "127.0.0.1",
        addr.port(),
        &mismatched,
        TEST_TIMEOUT,
        &RealClock,
    ) {
        Err(ElectrumError::CertMismatch {
            pin: source,
            server: _,
            expected: _,
            actual: _,
        }) => {
            assert!(matches!(source, PinSource::CertFile(_)));
        }
        other => panic!("expected a cert-mismatch refusal, got {other:?}"),
    }
}

/// The honest flag: no verification accepts ANY certificate (the session
/// is encrypted, the server is not authenticated), records nothing.
#[test]
fn tls_no_verify_accepts_any_certificate() {
    let (cert, key_der) = fresh_cert("anvil-no-verify");
    let config = server_config(&cert, &key_der);
    let addr = tls_mock(1, move |_| config.clone(), None);
    let connection = ElectrumConnection::connect(
        "127.0.0.1",
        addr.port(),
        &ConnectMode::Tls(CertCheck::Unverified),
        TEST_TIMEOUT,
        &RealClock,
    )
    .unwrap();
    assert!(connection.first_use_pin().is_none());
}
