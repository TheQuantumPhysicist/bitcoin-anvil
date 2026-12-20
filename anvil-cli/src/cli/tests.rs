//! Tests for the argument helpers of the clap tree (profile name parsing).

use super::*;
use rstest::rstest;

#[rstest]
#[case("mainnet")]
#[case("Mainnet")]
#[case("MAINNET")]
fn profile_names_parse_case_insensitively(#[case] name: &str) {
    assert_eq!(parse_profile(name), Ok(ChainProfile::Mainnet));
}

#[test]
fn unknown_profile_error_names_the_valid_set() {
    let error = parse_profile("fakenet").expect_err("unknown profile is rejected");
    assert!(error.contains("fakenet"));
    assert!(error.contains("mainnet"));
    assert!(error.contains("testnet3"));
}
