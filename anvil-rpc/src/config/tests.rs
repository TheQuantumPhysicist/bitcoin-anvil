//! Config tests: the schema parses, defaults resolve per profile, and
//! malformed configs are refused with typed errors.

use super::{Config, DEFAULT_TIMEOUT_SECONDS};
use crate::error::ConfigError;
use anvil_chain::ChainProfile;
use rstest::rstest;
use std::time::Duration;

#[test]
fn full_config_parses_with_cookie_auth() {
    let config = Config::from_json_str(
        r#"{"host": "127.0.0.1", "port": 12345, "timeout_seconds": 3,
            "auth": {"mode": "cookie-file", "path": "/tmp/node/.cookie"}}"#,
    )
    .unwrap();
    assert_eq!(config.host, "127.0.0.1");
    assert_eq!(config.port, Some(12345));
    assert_eq!(config.timeout(), Duration::from_secs(3));
    // Port and timeout are honored verbatim; the profile default is unused.
    assert_eq!(config.effective_port(ChainProfile::Mainnet), 12345);
}

#[test]
fn unknown_config_keys_are_denied() {
    let error = Config::from_json_str(
        r#"{"host": "127.0.0.1", "auth": {"mode": "user-pass-stdin"}, "extra": 1}"#,
    )
    .unwrap_err();
    assert!(error.to_string().contains("unknown field"), "{error}");
}

#[test]
fn empty_host_is_refused() {
    let error =
        Config::from_json_str(r#"{"host": "", "auth": {"mode": "user-pass-stdin"}}"#).unwrap_err();
    match error {
        ConfigError::HostEmpty => {}
        other => panic!("expected HostEmpty, got {other:?}"),
    }
}

#[test]
fn zero_timeout_is_refused() {
    let error = Config::from_json_str(
        r#"{"host": "h", "timeout_seconds": 0, "auth": {"mode": "user-pass-stdin"}}"#,
    )
    .unwrap_err();
    match error {
        ConfigError::ZeroTimeout => {}
        other => panic!("expected ZeroTimeout, got {other:?}"),
    }
}

#[rstest]
#[case(ChainProfile::Mainnet, 8332)]
#[case(ChainProfile::Testnet3, 18332)]
#[case(ChainProfile::Testnet4, 48332)]
#[case(ChainProfile::Signet, 38332)]
#[case(ChainProfile::Regtest, 18443)]
fn missing_port_resolves_to_the_profile_default(
    #[case] profile: ChainProfile,
    #[case] expected_port: u16,
) {
    let config =
        Config::from_json_str(r#"{"host": "127.0.0.1", "auth": {"mode": "user-pass-stdin"}}"#)
            .unwrap();
    assert_eq!(config.effective_port(profile), expected_port);
    assert_eq!(config.timeout().as_secs(), DEFAULT_TIMEOUT_SECONDS);
}
