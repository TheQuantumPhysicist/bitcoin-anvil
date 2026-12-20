//! HTTP framing tests against the scripted mock node: happy exchanges,
//! every framing refusal, deadline behavior, and randomized round trips.

use crate::clock::{Clock as _, RealClock};
use crate::error::{Phase, TransportError};
use crate::http::{self, HttpRequest, HttpResponse};
use crate::test_util::{MockNode, ScriptedReply, random_below, random_seed, rng_from};
use randomness::distributions::{Distribution as _, StandardUniform};
use rstest::rstest;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Dials the mock and runs one exchange with the given request and budget.
fn exchange_with(
    addr: SocketAddr,
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, TransportError> {
    let mut stream = TcpStream::connect(addr).unwrap();
    let deadline = RealClock.monotonic_now() + timeout;
    http::exchange(
        &mut stream,
        HttpRequest {
            host_header: "127.0.0.1",
            authorization: "Basic dXNlcjpwYXNz",
            body,
        },
        deadline,
        &RealClock,
    )
}

/// Asserts the error is the typed Timeout and returns its phase.
fn expect_timeout(error: TransportError) -> Phase {
    match error {
        TransportError::Timeout { phase } => phase,
        other => panic!("expected a typed timeout, got {other:?}"),
    }
}

#[test]
fn happy_exchange_round_trips_body_and_status() {
    let mock = MockNode::canned(ScriptedReply::ok(
        r#"{"result":1,"error":null,"id":"anvil-rpc"}"#,
    ));
    let response = exchange_with(mock.addr, b"{}", Duration::from_secs(5)).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        String::from_utf8(response.body).unwrap(),
        r#"{"result":1,"error":null,"id":"anvil-rpc"}"#
    );
    let received = mock.received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].authorization, "Basic dXNlcjpwYXNz");
    assert_eq!(received[0].body_text(), "{}");
}

#[test]
fn chunked_transfer_is_refused() {
    let mock = MockNode::canned(ScriptedReply::with_headers(
        200,
        "Transfer-Encoding: chunked\r\n",
        "5\r\nhello\r\n0\r\n\r\n",
    ));
    let error = exchange_with(mock.addr, b"{}", Duration::from_secs(5)).unwrap_err();
    assert_eq!(error, TransportError::ChunkedUnsupported);
}

#[test]
fn missing_content_length_is_refused() {
    let addr = crate::test_util::raw_peer(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
    let error = exchange_with(addr, b"{}", Duration::from_secs(5)).unwrap_err();
    assert_eq!(error, TransportError::ContentLengthMissing);
}

#[test]
fn oversized_declared_body_is_refused_before_allocation() {
    // A hostile Content-Length one byte above the cap: the client refuses
    // BEFORE allocating any body bytes (the cap is checked on the declared
    // number, not on what arrived).
    let hostile = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        64 * 1024 * 1024_u64 + 1
    );
    let addr = crate::test_util::raw_peer(hostile.into_bytes());
    let error = exchange_with(addr, b"{}", Duration::from_secs(5)).unwrap_err();
    match error {
        TransportError::BodyTooLarge { declared, cap } => {
            assert_eq!(declared, 64 * 1024 * 1024_u64 + 1);
            assert_eq!(cap, 64 * 1024 * 1024_u64);
        }
        other => panic!("expected BodyTooLarge, got {other:?}"),
    }
}

#[test]
fn non_numeric_status_line_is_refused() {
    let addr = crate::test_util::raw_peer(b"HTTP/1.1 bogus\r\n\r\n".to_vec());
    let error = exchange_with(addr, b"{}", Duration::from_secs(5)).unwrap_err();
    assert_eq!(
        error,
        TransportError::MalformedHeaders {
            reason: "status code is not a number"
        }
    );
}

#[test]
fn peer_close_mid_head_is_typed() {
    // A raw peer that reads the request and closes without replying: the
    // clean close is the typed PeerClosed (a reset would be an Io).
    let addr = crate::test_util::raw_peer(Vec::new());
    let error = exchange_with(addr, b"{}", Duration::from_secs(5)).unwrap_err();
    assert_eq!(
        error,
        TransportError::PeerClosed {
            phase: Phase::ReadResponseHead
        }
    );
}

#[test]
fn expired_deadline_is_a_typed_timeout() {
    let mock = MockNode::spawn(|_| {
        std::thread::sleep(Duration::from_millis(200));
        ScriptedReply::ok("{}")
    });
    let phase =
        expect_timeout(exchange_with(mock.addr, b"{}", Duration::from_millis(20)).unwrap_err());
    assert_eq!(phase, Phase::ReadResponseHead);
}

#[rstest]
#[trace]
fn randomized_body_sizes_round_trip_exactly(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for size in [
        0,
        1,
        4095,
        4096,
        4097,
        65_536,
        random_below(&mut rng, 200_000),
    ] {
        let body: Vec<u8> = (0..size)
            .map(|_| StandardUniform.sample(&mut rng))
            .collect();
        // The expected bytes: one clone moves into the mock's script, the
        // original stays for the comparison.
        let expected = body.clone();
        let mock = MockNode::spawn(move |_| ScriptedReply::with_bytes(200, body.clone()));
        // The request body itself is random too: framing must carry both
        // directions byte-faithfully.
        let request_body: Vec<u8> = (0..random_below(&mut rng, 4096))
            .map(|_| StandardUniform.sample(&mut rng))
            .collect();
        let response = exchange_with(mock.addr, &request_body, Duration::from_secs(10)).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, expected, "framing lost bytes at size {size}");
    }
}
