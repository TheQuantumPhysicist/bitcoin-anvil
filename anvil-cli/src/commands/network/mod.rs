//! `anvil network ...`: the optional Electrum-server fetch. The transport
//! is anvil-network's typed surface; this module adapts the parsed
//! arguments (the `HOST[:PORT]` spec, the flag sums), classifies failure
//! exit codes, and renders the report with its paste-ready block.
//!
//! - The division of labor the two halves of the product compose along:
//!   this command does the NETWORK leg (native TCP, no helper process);
//!   the web page's Paste-offline method does the offline compute. The
//!   command's output block is shaped for the page's parent-transaction
//!   field, one raw transaction hex per line.

use crate::cli::{NetworkCommand, NetworkSubcommand};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{
    ElectrumFetchCauseRow, ElectrumFetchReport, ElectrumFetchRow, ElectrumFetchState,
    ElectrumPinReport, ElectrumTransportMode, ElectrumVerificationReport,
};
use anvil_network::{
    CertCheck, ConnectMode, ElectrumConnection, ElectrumError, PinSource, default_known_hosts_path,
    server_key,
};
use bitcoin::Txid;
use bitcoin::base64::Engine as _;
use std::time::Duration;

/// Runs one `anvil network ...` invocation.
pub fn run(command: NetworkCommand) -> Result<Output, CliError> {
    match command.subcommand {
        NetworkSubcommand::ElectrumFetch(args) => electrum_fetch(args),
    }
}

/// `anvil network electrum-fetch`: one connection to the named Electrum
/// server, one `blockchain.transaction.get` per txid, the raw hex of
/// every fetched parent plus the paste-ready block for the web page.
/// A per-transaction refusal (the server's own error) is report content
/// with a failed verdict (exit 3); a connection failure is a transport
/// error (exit 4).
pub fn electrum_fetch(args: crate::cli::NetworkElectrumFetchArgs) -> Result<Output, CliError> {
    let (host, port_specified) = parse_server_spec(&args.server)?;
    let txids = args
        .txids
        .iter()
        .map(|txid| super::parse_txid(txid))
        .collect::<Result<Vec<Txid>, _>>()?;
    let mode = connect_mode(&args)?;
    // The Electrum port convention is per transport: 50002 TLS, 50001
    // plaintext; a user-specified port wins.
    let tls = match &mode {
        ConnectMode::Plain => false,
        ConnectMode::Tls(_) => true,
    };
    let port = port_specified.unwrap_or_else(|| default_port(tls));
    let timeout = Duration::from_secs(args.timeout);
    let mut connection =
        ElectrumConnection::connect(&host, port, &mode, timeout, &anvil_network::RealClock)
            .map_err(electrum_failure)?;
    let items = connection
        .fetch_transactions(&txids, &anvil_network::RealClock)
        .map_err(electrum_failure)?;

    let server = server_key(&host, port);
    let new_pin = connection.first_use_pin().map(|pin| ElectrumPinReport {
        fingerprint: pin.fingerprint.to_string(),
        publicly_verified: pin.publicly_verified,
    });
    let rows: Vec<ElectrumFetchRow> = items
        .iter()
        .map(|item| match item {
            anvil_network::FetchItem::Fetched { txid, raw_hex } => ElectrumFetchRow {
                txid: txid.clone(),
                state: crate::reports::ElectrumFetchState::Fetched {
                    raw_hex: raw_hex.clone(),
                },
            },
            anvil_network::FetchItem::Failed { txid, cause } => ElectrumFetchRow {
                txid: txid.clone(),
                state: crate::reports::ElectrumFetchState::Failed {
                    cause: match cause {
                        anvil_network::FetchCause::Rpc { code, message } => {
                            ElectrumFetchCauseRow::Rpc {
                                code: *code,
                                message: message.clone(),
                            }
                        }
                        anvil_network::FetchCause::NotTransactionHex => {
                            ElectrumFetchCauseRow::NotTransactionHex
                        }
                        anvil_network::FetchCause::WrongTransaction { actual_txid } => {
                            ElectrumFetchCauseRow::WrongTransaction {
                                actual_txid: actual_txid.clone(),
                            }
                        }
                    },
                },
            },
        })
        .collect();
    let report = ElectrumFetchReport {
        server,
        transport: transport_mode(&mode),
        new_pin,
        rows,
    };
    let all_fetched = report
        .rows
        .iter()
        .filter(|row| match row.state {
            ElectrumFetchState::Fetched { raw_hex: _ } => true,
            ElectrumFetchState::Failed { cause: _ } => false,
        })
        .count()
        == report.rows.len();
    let exit_code = if all_fetched {
        output::EXIT_OK
    } else {
        output::EXIT_VALIDATION_FAILED
    };
    Ok(Output::with_verdict(
        crate::human::electrum_fetch(&report),
        output::json(&report)?,
        exit_code,
    ))
}

/// The transport-and-verification mode of the report, from the connect
/// mode the flags built.
fn transport_mode(mode: &ConnectMode) -> ElectrumTransportMode {
    match mode {
        ConnectMode::Plain => ElectrumTransportMode::Plain,
        ConnectMode::Tls(check) => ElectrumTransportMode::Tls {
            verification: match check {
                CertCheck::Tofu { known_hosts: _ } => ElectrumVerificationReport::Tofu,
                CertCheck::Pinned {
                    fingerprint: _,
                    source: _,
                } => ElectrumVerificationReport::PinnedCert,
                CertCheck::Unverified => ElectrumVerificationReport::Unverified,
            },
        },
    }
}

/// The connect mode from the flag pairs (clap refuses the conflicting
/// combinations at the boundary, exit 2).
fn connect_mode(args: &crate::cli::NetworkElectrumFetchArgs) -> Result<ConnectMode, CliError> {
    match (args.no_tls, &args.cert, args.no_verify) {
        (false, None, false) => Ok(ConnectMode::Tls(CertCheck::Tofu {
            known_hosts: default_known_hosts_path().map_err(CliError::ElectrumTransport)?,
        })),
        (false, Some(cert_file), false) => {
            let fingerprint = cert_file_fingerprint(cert_file)?;
            Ok(ConnectMode::Tls(CertCheck::Pinned {
                fingerprint,
                source: PinSource::CertFile(cert_file.into()),
            }))
        }
        (false, None, true) => Ok(ConnectMode::Tls(CertCheck::Unverified)),
        (true, None, false) => Ok(ConnectMode::Plain),
        // clap's conflicts_with rules refuse every other combination
        // (exit 2 at the boundary); this arm absorbs only hand-built
        // structs and fails loudly instead of guessing.
        _ => Err(CliError::msg(
            "conflicting transport flags: at most one of --no-tls, --cert FILE, --no-verify",
        )),
    }
}

/// The fingerprint of the certificate in `--cert FILE`: the file's first
/// PEM CERTIFICATE block (or the raw file as DER), SHA-256 of the DER.
pub fn cert_file_fingerprint(path: &str) -> Result<anvil_network::Fingerprint, CliError> {
    let bytes = std::fs::read(path)?;
    let der = pem_first_certificate(&bytes)
        .or_else(|| der_shape(&bytes).then(|| bytes.clone()))
        .ok_or_else(|| {
            CliError::msg(format!(
                "certificate file {path} carries no PEM CERTIFICATE block and is not a DER certificate"
            ))
        })?;
    Ok(anvil_network::Fingerprint::of(&der))
}

/// The first PEM CERTIFICATE block's DER bytes, decoded by shape: the
/// base64 body between the BEGIN/END markers, whitespace stripped. No
/// regex, no PEM crate.
fn pem_first_certificate(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = core::str::from_utf8(bytes).ok()?;
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let start = text.find(begin)? + begin.len();
    let stop = text[start..].find(end)? + start;
    let body: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    bitcoin::base64::engine::general_purpose::STANDARD
        .decode(&body)
        .ok()
}

/// Whether the bytes have a DER certificate's leading shape (SEQUENCE of
/// a plausible length: 0x30 0x82 length-high).
fn der_shape(bytes: &[u8]) -> bool {
    bytes.len() > 4 && bytes[0] == 0x30 && bytes[1] == 0x82
}

/// Parses the `HOST[:PORT]` server spec: shape-only splitting, validated
/// as a data error (exit 3) here in the command module. An IPv6 host
/// must be bracketed; the port, when present, is decimal u16. An absent
/// port is None: the default depends on the TLS choice, applied later.
fn parse_server_spec(spec: &str) -> Result<(String, Option<u16>), CliError> {
    let spec = spec.trim();
    let malformed = |reason: String| {
        CliError::msg(format!(
            "malformed --server {spec:?}: {reason}; expected HOST or HOST:PORT (IPv6 hosts bracketed, as [::1]:50002)"
        ))
    };
    if spec.is_empty() {
        return Err(malformed("the server is empty".to_owned()));
    }
    // Bracketed IPv6: [host] with an optional :port after the bracket.
    if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once(']') else {
            return Err(malformed(
                "an opening bracket without a closing one".to_owned(),
            ));
        };
        if host.is_empty() {
            return Err(malformed("the bracketed host is empty".to_owned()));
        }
        let port = match port_part.strip_prefix(':') {
            Some(digits) => Some(parse_port(digits).map_err(malformed)?),
            None if port_part.is_empty() => None,
            None => {
                return Err(malformed(format!(
                    "unexpected text {port_part:?} after the bracket"
                )));
            }
        };
        return Ok((host.to_owned(), port));
    }
    // Bare host or host:port: the port is the last colon's suffix when
    // that suffix is decimal digits; a second colon is a bracketless
    // IPv6 literal, refused with the fix named.
    match spec.rsplit_once(':') {
        None => Ok((spec.to_owned(), None)),
        Some((host, digits))
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) =>
        {
            if host.contains(':') {
                return Err(malformed(
                    "an IPv6 host must be bracketed, as [::1]:50002".to_owned(),
                ));
            }
            if host.is_empty() {
                return Err(malformed("the host before the port is empty".to_owned()));
            }
            let port = parse_port(digits).map_err(malformed)?;
            Ok((host.to_owned(), Some(port)))
        }
        Some((host, _)) if host.contains(':') => Err(malformed(
            "an IPv6 host must be bracketed, as [::1]:50002".to_owned(),
        )),
        Some((_, suffix)) => Err(malformed(format!("the port {suffix:?} is not decimal"))),
    }
}

/// The default port per transport: the Electrum convention 50002 with
/// TLS, 50001 plaintext.
pub fn default_port(tls: bool) -> u16 {
    if tls { 50002 } else { 50001 }
}

/// Parses a decimal u16 port, for the spec parser.
fn parse_port(digits: &str) -> Result<u16, String> {
    digits
        .parse::<u16>()
        .map_err(|_| format!("the port {digits:?} is not a number up to 65535"))
        .and_then(|port| {
            if port == 0 {
                Err("the port 0 is not a server port".to_owned())
            } else {
                Ok(port)
            }
        })
}

/// The exit-code class of one Electrum failure: a malformed REPLY is
/// data-class (hostile peer bytes are data, never logic) and exits 3;
/// everything connection- or pin-shaped is transport-class and exits 4
/// (the anvil-rpc classification, decided on the error type itself).
pub fn electrum_failure(error: ElectrumError) -> CliError {
    match error.is_data_class() {
        true => CliError::data(error),
        false => CliError::ElectrumTransport(error),
    }
}
