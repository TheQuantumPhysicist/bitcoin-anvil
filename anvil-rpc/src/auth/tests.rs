//! Credential tests: cookie parsing, the Basic header, and the redaction
//! guarantees (no Display, redacted Debug, nothing in error strings).

use super::{Auth, UsernamePassword};
use crate::error::CookieError;
use crate::test_util::{random_ascii_string, random_below, random_seed, rng_from};
use bitcoin::base64::Engine as _;
use rstest::rstest;

#[test]
fn cookie_line_parses_at_the_first_colon() {
    let credentials = UsernamePassword::from_cookie_line("__cookie__:0fa5b9").unwrap();
    // base64("__cookie__:0fa5b9"), hand-pinned so the header contract
    // cannot drift silently.
    assert_eq!(
        credentials.basic_header_value(),
        "Basic X19jb29raWVfXzowZmE1Yjk="
    );
}

#[test]
fn cookie_password_may_contain_colons() {
    let credentials = UsernamePassword::from_cookie_line("user:pa:ss:word").unwrap();
    // The split is at the FIRST colon: the header base64s the rest verbatim.
    let header = credentials.basic_header_value();
    let decoded = bitcoin::base64::engine::general_purpose::STANDARD
        .decode(
            header
                .strip_prefix("Basic ")
                .expect("the header is always Basic <token>"),
        )
        .expect("the header token is valid base64");
    assert_eq!(decoded, b"user:pa:ss:word".as_slice());
}

#[test]
fn malformed_cookie_line_is_refused_without_echoing() {
    let error = UsernamePassword::from_cookie_line("no-colon-here").unwrap_err();
    let rendered = error.to_string();
    match error {
        CookieError::Malformed => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
    assert!(
        !rendered.contains("no-colon-here"),
        "auth material leaked: {rendered}"
    );
}

#[test]
fn debug_of_credentials_is_redacted() {
    let credentials = UsernamePassword::new(String::from("user"), String::from("hunter2"));
    let rendered = format!("{credentials:?}");
    assert_eq!(rendered, "UsernamePassword(<redacted>)");
    assert!(!rendered.contains("hunter2"));
}

#[test]
fn debug_of_auth_is_redacted() {
    let auth = Auth::Credentials(UsernamePassword::new(
        String::from("user"),
        String::from("hunter2"),
    ));
    let rendered = format!("{auth:?}");
    assert!(
        !rendered.contains("hunter2"),
        "auth material leaked: {rendered}"
    );
}

#[rstest]
#[trace]
fn randomized_cookie_pairs_produce_the_exact_header(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let user_len = 1 + random_below(&mut rng, 24);
        let pass_len = 1 + random_below(&mut rng, 32);
        let user = random_ascii_string(&mut rng, user_len);
        let pass = random_ascii_string(&mut rng, pass_len);
        let line = format!("{user}:{pass}");
        let credentials = UsernamePassword::from_cookie_line(&line).unwrap();
        // Decode the header back and compare parts: the base64 round trip
        // must be lossless for arbitrary printable ASCII pairs.
        let header = credentials.basic_header_value();
        let encoded = header
            .strip_prefix("Basic ")
            .expect("the header is always Basic <token>");
        let decoded = bitcoin::base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("the header token is valid base64");
        assert_eq!(decoded, format!("{user}:{pass}").into_bytes());
    }
}
