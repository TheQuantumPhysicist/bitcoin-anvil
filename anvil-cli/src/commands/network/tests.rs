//! Tests of the `network electrum-fetch` command edge: the server-spec
//! parser, the flag sums, the certificate-file pin reader, the exit-code
//! classification, and the human report's paste-ready block.

use super::*;
use crate::cli::NetworkElectrumFetchArgs;
use anvil_network::Fingerprint;
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};

/// One CLI-shaped args struct: everything defaulted, overridden per test.
fn args(server: &str, txids: &[&str]) -> NetworkElectrumFetchArgs {
    NetworkElectrumFetchArgs {
        server: server.to_owned(),
        tls: false,
        no_tls: false,
        cert: None,
        no_verify: false,
        timeout: 10,
        txids: txids.iter().map(|txid| txid.to_string()).collect(),
        format: crate::cli::Format::Human,
    }
}

/// The valid bare-host spec parses; its port defaults per transport, and
/// a user port wins.
#[test]
fn server_spec_defaults_the_port_per_transport() {
    assert_eq!(
        parse_server_spec("electrum.afach.de").unwrap(),
        ("electrum.afach.de".to_owned(), None)
    );
    assert_eq!(
        parse_server_spec("electrum.afach.de:50001").unwrap(),
        ("electrum.afach.de".to_owned(), Some(50001))
    );
    assert_eq!(default_port(true), 50002);
    assert_eq!(default_port(false), 50001);
}

/// The bracketed IPv6 forms parse; the bracketless forms refuse.
#[test]
fn server_spec_ipv6_is_bracket_only() {
    assert_eq!(
        parse_server_spec("[::1]:50002").unwrap(),
        ("::1".to_owned(), Some(50002))
    );
    assert_eq!(
        parse_server_spec("[2001:db8::1]").unwrap(),
        ("2001:db8::1".to_owned(), None)
    );
    for bad in ["::1:50002", "[::1:50002", "[]:50002", "[::1]:", "[::1]:x"] {
        assert!(parse_server_spec(bad).is_err(), "{bad} must refuse");
    }
}

/// Malformed specs refuse with a sentence naming the field.
#[test]
fn server_spec_refusals_are_data_errors() {
    for bad in ["", " ", "host:notaport", "host:", ":50002", "host:0"] {
        let error = parse_server_spec(bad).expect_err(&format!("{bad} must refuse"));
        assert!(
            error.to_string().contains("malformed --server"),
            "{bad}: {error}"
        );
    }
}

/// The flag sums collapse to one connect mode each; conflicting sums are
/// a loud refusal (clap refuses them at the boundary in real runs).
#[test]
fn connect_mode_sums() {
    assert!(is_tofu(&connect_mode(&args("h.example.org", &["00"])).unwrap()));
    let mut explicit = args("h.example.org", &["00"]);
    explicit.tls = true;
    assert!(is_tofu(&connect_mode(&explicit).unwrap()));
    let mut plain = args("h.example.org", &["00"]);
    plain.no_tls = true;
    assert!(matches!(connect_mode(&plain).unwrap(), ConnectMode::Plain));
    let mut unverified = args("h.example.org", &["00"]);
    unverified.no_verify = true;
    assert!(is_unverified(&connect_mode(&unverified).unwrap()));
    let mut conflicting = args("h.example.org", &["00"]);
    conflicting.cert = Some("/tmp/x.pem".to_owned());
    conflicting.no_verify = true;
    assert!(connect_mode(&conflicting).is_err());
}

/// Whether the mode is TLS with the TOFU policy (exhaustive match).
fn is_tofu(mode: &ConnectMode) -> bool {
    match mode {
        ConnectMode::Tls(CertCheck::Tofu { .. }) => true,
        ConnectMode::Tls(CertCheck::Pinned { .. }) => false,
        ConnectMode::Tls(CertCheck::Unverified) => false,
        ConnectMode::Plain => false,
    }
}

/// Whether the mode is TLS unverified (exhaustive match).
fn is_unverified(mode: &ConnectMode) -> bool {
    match mode {
        ConnectMode::Tls(CertCheck::Unverified) => true,
        ConnectMode::Tls(CertCheck::Tofu { .. }) => false,
        ConnectMode::Tls(CertCheck::Pinned { .. }) => false,
        ConnectMode::Plain => false,
    }
}

/// A DER-shaped certificate file pins its bytes' fingerprint; a file
/// without a PEM block or DER shape refuses with the named reason.
#[test]
fn cert_file_fingerprint_reads_der_and_refuses_garbage() {
    let fixed_der: Vec<u8> = vec![0x30, 0x82, 0x01, 0x00, 0xAA, 0xBB];
    let path = temp_file("cli-cert.der");
    std::fs::write(&path, &fixed_der).unwrap();
    let fingerprint = cert_file_fingerprint(&path.display().to_string()).unwrap();
    assert_eq!(fingerprint, Fingerprint::of(&fixed_der));
    let garbage = temp_file("cli-cert-garbage");
    std::fs::write(&garbage, b"not a certificate at all").unwrap();
    let error = cert_file_fingerprint(&garbage.display().to_string()).unwrap_err();
    assert!(error.to_string().contains("carries no PEM CERTIFICATE block"));
}

/// A missing --cert file is an I/O-class failure (exit 4), not data.
#[test]
fn missing_cert_file_is_io_class() {
    let error =
        cert_file_fingerprint("/tmp/anvil-no-such-cert-file.pem").unwrap_err();
    assert!(matches!(error, CliError::Io(_)));
}

/// Malformed replies are data-class (exit 3); everything else
/// connection-shaped is transport-class (exit 4).
#[test]
fn failure_classification_splits_data_from_transport() {
    let malformed = ElectrumError::MalformedReply {
        server: "s:50002".to_owned(),
        reason: "x".to_owned(),
    };
    assert!(matches!(electrum_failure(malformed), CliError::Data(_)));
    let refused = ElectrumError::ConnectRefused {
        server: "s:50002".to_owned(),
    };
    match electrum_failure(refused) {
        CliError::ElectrumTransport(_) => {}
        other => panic!("expected the transport class, got {other:?}"),
    }
    let mismatch = ElectrumError::CertMismatch {
        server: "s:50002".to_owned(),
        expected: Fingerprint::of(b"a"),
        actual: Fingerprint::of(b"b"),
        pin: PinSource::KnownHosts("/tmp/x".into()),
    };
    match electrum_failure(mismatch) {
        CliError::ElectrumTransport(_) => {}
        other => panic!("expected the transport class, got {other:?}"),
    }
}

/// The human report renders the raw hex per transaction AND the
/// paste-ready block (one hex per line), skipping refused rows.
#[test]
fn human_report_renders_the_paste_block() {
    let report = ElectrumFetchReport {
        server: "electrum.example.org:50002".to_owned(),
        transport: ElectrumTransportMode::Tls {
            verification: ElectrumVerificationReport::Tofu,
        },
        new_pin: Some(ElectrumPinReport {
            fingerprint: "ab".repeat(32),
            publicly_verified: false,
        }),
        rows: vec![
            ElectrumFetchRow {
                txid: "aa".repeat(32),
                state: ElectrumFetchState::Fetched {
                    raw_hex: "0100".to_owned(),
                },
            },
            ElectrumFetchRow {
                txid: "bb".repeat(32),
                state: ElectrumFetchState::Failed {
                    cause: ElectrumFetchCauseRow::Rpc {
                        code: 1,
                        message: "No transaction".to_owned(),
                    },
                },
            },
        ],
    };
    let text = crate::human::electrum_fetch(&report);
    assert!(
        text.contains(&format!("transaction {}:", "aa".repeat(32))),
        "{text}"
    );
    assert!(text.contains("0100"), "{text}");
    assert!(text.contains("refused"), "{text}");
    assert!(text.contains("Paste-offline"), "{text}");
    // The paste block: after its header, exactly the fetched hex lines.
    let paste = text
        .split("Paste-offline method, one transaction per line):\n")
        .nth(1)
        .expect("the paste block is present");
    assert_eq!(paste, "0100\n");
}

/// End to end over a plaintext mock: the command fetches two parents,
/// renders both hexes plus the paste block, and exits 0.
#[test]
fn command_fetches_over_the_mock_and_exits_zero() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Serve two request lines: a canned hex per id, id echoed.
    let (sender, receiver): (Sender<String>, Receiver<String>) = channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        use std::io::{BufRead as _, BufReader, Write as _};
        let mut reader = BufReader::new(stream);
        for _ in 0..2 {
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).unwrap();
            let request = String::from_utf8(line).unwrap();
            let _ = sender.send(request.clone());
            let id: u64 = request
                .split("\"id\":")
                .nth(1)
                .and_then(|rest| rest.split(',').next())
                .and_then(|digits| digits.parse().ok())
                .unwrap_or(0);
            let hex = if id == 0 { "0100" } else { "0201" };
            let reply = format!("{{\"jsonrpc\": \"2.0\", \"result\": \"{hex}\", \"id\": {id}}}\n");
            reader.get_mut().write_all(reply.as_bytes()).unwrap();
            reader.get_mut().flush().unwrap();
        }
    });
    let txid_a = "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec";
    let txid_b = "04bbae5806d2b8fb17ed9339f42c6f6d731191a974b975d2e1df8e7601e90f6f";
    let mut command = args(&format!("127.0.0.1:{}", addr.port()), &[txid_a, txid_b]);
    command.no_tls = true;
    let output = electrum_fetch(command).unwrap();
    assert_eq!(output.exit_code, 0);
    assert!(output.stdout.contains("0100"));
    assert!(output.stdout.contains("0201"));
    assert!(output.stdout.contains("Paste-offline"));
    let _ = receiver.recv().unwrap();
}

/// An unknown txid is a data error (exit 3) before any connection.
#[test]
fn malformed_txid_is_a_data_error() {
    let error = electrum_fetch(args("127.0.0.1:50001", &["nothex"])).unwrap_err();
    assert!(matches!(error, CliError::Data(_)));
}

/// A temp file path inside the OS temp dir, per tag.
fn temp_file(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("anvil-cli-net-{tag}-{}", std::process::id()))
}
