//! Tests for the argument helpers of the clap tree (profile and sighash type
//! name parsing).

use super::*;
use anvil_core::SighashMode;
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

#[rstest]
#[case("ALL", SighashMode::All)]
#[case("all", SighashMode::All)]
#[case("default", SighashMode::Default)]
#[case("DEFAULT", SighashMode::Default)]
#[case("none", SighashMode::None)]
#[case("single", SighashMode::Single)]
#[case("ALL|ANYONECANPAY", SighashMode::AllAnyoneCanPay)]
#[case("all|anyonecanpay", SighashMode::AllAnyoneCanPay)]
#[case("single_anyone_can_pay", SighashMode::SingleAnyoneCanPay)]
#[case("NONE-ANYONECANPAY", SighashMode::NoneAnyoneCanPay)]
fn sighash_type_names_parse_case_and_separator_insensitively(
    #[case] name: &str,
    #[case] expected: SighashMode,
) {
    assert_eq!(parse_sighash_type(name), Ok(expected));
}

#[test]
fn unknown_sighash_type_error_names_the_valid_set() {
    let error = parse_sighash_type("SOMETIMES").expect_err("unknown type is rejected");
    assert!(error.contains("SOMETIMES"));
    assert!(error.contains("ALL|ANYONECANPAY"));
}
