//! Client tests over the scripted mock: classification, auth paths, and
//! the strict-parse refusals at the client boundary.

use super::{Client, expected_chain_name};
use crate::auth::{Auth, UsernamePassword};
use crate::error::{CookieError, ParseError, RpcError, TransportError};
use crate::test_util::{MockNode, ScriptedReply, random_seed, rng_from, rpc_error, rpc_success};
use anvil_chain::ChainProfile;
use bitcoin::base64::Engine as _;
use randomness::distributions::{Alphanumeric, Distribution as _};
use rstest::rstest;
use std::path::PathBuf;
use std::time::Duration;

/// A client aimed at the given address with a generous test budget.
fn client_at(addr: std::net::SocketAddr, auth: Auth) -> Client {
    Client::new(
        addr.ip().to_string(),
        addr.port(),
        auth,
        Duration::from_secs(10),
    )
}

/// A credential pair with fixed test values.
fn credentials() -> Auth {
    Auth::Credentials(UsernamePassword::new(
        String::from("user"),
        String::from("pass"),
    ))
}

/// Asserts the error is the typed Parse failure and returns its inner.
fn expect_parse(error: RpcError) -> ParseError {
    match error {
        RpcError::Parse(parse) => parse,
        other => panic!("expected a strict-parse failure, got {other:?}"),
    }
}

/// A cookie file in the OS temp dir with the given line.
fn cookie_file(line: &str, tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("anvil-rpc-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, line).unwrap();
    path
}

#[test]
fn successful_call_returns_the_typed_result() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(r#""payload""#)));
    let client = client_at(mock.addr, credentials());
    let result: Option<String> = client.call("getblockchaininfo", [(); 0]).unwrap();
    assert_eq!(result, Some(String::from("payload")));
}

#[test]
fn rpc_error_object_becomes_the_typed_refusal() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_error(-8, "Target not connected")));
    let client = client_at(mock.addr, credentials());
    let error: Result<Option<String>, RpcError> = client.call("estimatesmartfee", [(); 0]);
    match error {
        Err(RpcError::Rpc { code, message }) => {
            assert_eq!(code, -8);
            assert_eq!(message, "Target not connected");
        }
        other => panic!("expected an Rpc refusal, got {other:?}"),
    }
}

#[test]
fn http_401_becomes_the_auth_error() {
    let mock = MockNode::canned(ScriptedReply::with_headers(
        401,
        "",
        r#"{"result":null,"error":{"code":-342,"message":"unauthorized"},"id":"anvil-rpc"}"#,
    ));
    let client = client_at(
        mock.addr,
        Auth::Credentials(UsernamePassword::new(
            String::from("user"),
            String::from("right-password-not"),
        )),
    );
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    match error {
        Err(RpcError::Auth { status }) => assert_eq!(status, 401),
        other => panic!("expected Auth, got {other:?}"),
    }
    // No credential byte in the error text.
    let rendered = error.unwrap_err().to_string();
    assert!(!rendered.contains("right-password-not"), "{rendered}");
}

#[test]
fn http_500_with_error_body_honors_the_rpc_code() {
    // Core maps JSON-RPC errors onto 400/404/500 bodies; the error object
    // is the fact that matters.
    let mock = MockNode::canned(ScriptedReply::with_headers(
        500,
        "",
        &rpc_error(-1, "internal error"),
    ));
    let client = client_at(mock.addr, credentials());
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    match error {
        Err(RpcError::Rpc { code, message }) => {
            assert_eq!(code, -1);
            assert_eq!(message, "internal error");
        }
        other => panic!("expected an Rpc refusal, got {other:?}"),
    }
}

#[test]
fn http_500_without_json_is_a_transport_status() {
    let mock = MockNode::canned(ScriptedReply::with_headers(500, "", "not json at all"));
    let client = client_at(mock.addr, credentials());
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    match error {
        Err(RpcError::Transport(TransportError::HttpStatus { status })) => {
            assert_eq!(status, 500)
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }
}

#[test]
fn malformed_success_body_is_a_parse_error() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("12")));
    let client = client_at(mock.addr, credentials());
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    expect_parse(error.unwrap_err());
}

#[test]
fn cookie_file_credentials_reach_the_header() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("null")));
    let path = cookie_file("cookieuser:cookiepass", "happy");
    let client = client_at(mock.addr, Auth::CookieFile(path));
    let result: Option<String> = client.call("getblockchaininfo", [(); 0]).unwrap();
    assert_eq!(result, None);
    let received = mock.received();
    assert_eq!(received.len(), 1);
    let expected = format!(
        "Basic {}",
        bitcoin::base64::engine::general_purpose::STANDARD.encode("cookieuser:cookiepass")
    );
    assert_eq!(received[0].authorization, expected);
}

#[test]
fn missing_cookie_file_is_a_typed_cookie_error() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("null")));
    let client = client_at(
        mock.addr,
        Auth::CookieFile(PathBuf::from("/nonexistent/anvil-rpc-cookie")),
    );
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    match error {
        Err(RpcError::Cookie(CookieError::Io { path: _, source: _ })) => {}
        other => panic!("expected Cookie Io, got {other:?}"),
    }
}

#[test]
fn malformed_cookie_file_is_refused_without_echo() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("null")));
    let path = cookie_file("this-line-has-no-colon-secret", "malformed");
    let client = client_at(mock.addr, Auth::CookieFile(path));
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    let rendered = error.unwrap_err().to_string();
    assert!(
        !rendered.contains("this-line-has-no-colon-secret"),
        "auth material leaked: {rendered}"
    );
}

#[test]
fn refused_connection_is_a_transport_error() {
    // A closed port: connect fails with a typed transport error.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let client = client_at(addr, credentials());
    let error: Result<Option<String>, RpcError> = client.call("getblockchaininfo", [(); 0]);
    match error {
        Err(RpcError::Transport(_)) => {}
        other => panic!("expected Transport, got {other:?}"),
    }
}

#[rstest]
#[trace]
fn randomized_credentials_round_trip_through_the_cookie_file(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let user: String = (0..12)
        .map(|_| char::from(Alphanumeric.sample(&mut rng)))
        .collect();
    let pass: String = (0..12)
        .map(|_| char::from(Alphanumeric.sample(&mut rng)))
        .collect();
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("null")));
    let path = cookie_file(&format!("{user}:{pass}"), "randomized");
    let client = client_at(mock.addr, Auth::CookieFile(path));
    let _: Option<String> = client.call("getblockchaininfo", [(); 0]).unwrap();
    let received = mock.received();
    let expected = format!(
        "Basic {}",
        bitcoin::base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    );
    assert_eq!(received[0].authorization, expected);
}

#[test]
fn chain_name_table_is_pinned() {
    assert_eq!(expected_chain_name(ChainProfile::Mainnet), "main");
    assert_eq!(expected_chain_name(ChainProfile::Testnet3), "test");
    assert_eq!(expected_chain_name(ChainProfile::Testnet4), "testnet4");
    assert_eq!(expected_chain_name(ChainProfile::Signet), "signet");
    assert_eq!(expected_chain_name(ChainProfile::Regtest), "regtest");
    // XBT rides a Bitcoin-chainparams reference node, so it reports
    // Bitcoin's chain name like Mainnet does.
    assert_eq!(expected_chain_name(ChainProfile::Xbt), "main");
}
