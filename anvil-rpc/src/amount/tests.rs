//! Exact amount-token tests: fixed shapes and boundaries, plus the
//! randomized sats -> token -> sats round trip over integer arithmetic.

use super::sat_token_to_sats;
use crate::error::AmountError;
use crate::test_util::{random_below, random_seed, rng_from};
use randomness::distributions::uniform::SampleRange as _;
use rstest::rstest;

/// Renders satoshis into the exact token shape Core prints: integer
/// formatting only, so the round trip proves the parser never distorts a
/// value.
fn sats_to_token(sats: u64) -> String {
    let whole = sats / super::SATS_PER_BTC;
    let fraction = sats % super::SATS_PER_BTC;
    format!("{whole}.{fraction:08}")
}

#[rstest]
#[case("0", 0)]
#[case("1.00000000", 100_000_000)]
#[case("0.00000001", 1)]
#[case("0.1", 10_000_000)]
#[case("21.5", 2_150_000_000)]
#[case("123456.78901234", 12_345_678_901_234)]
#[case("184467440737.09551615", u64::MAX)]
#[case("20999999.9769", 2_099_999_997_690_000)]
fn fixed_tokens_parse_exactly(#[case] token: &str, #[case] expected: u64) {
    assert_eq!(sat_token_to_sats(token), Ok(expected));
}

#[rstest]
#[case("", AmountError::Malformed { token: String::new() })]
#[case(".", AmountError::Malformed { token: ".".to_owned() })]
#[case("1.", AmountError::Malformed { token: "1.".to_owned() })]
#[case(".5", AmountError::Malformed { token: ".5".to_owned() })]
#[case("01.0", AmountError::Malformed { token: "01.0".to_owned() })]
#[case("+1.0", AmountError::Malformed { token: "+1.0".to_owned() })]
#[case("-1.0", AmountError::Malformed { token: "-1.0".to_owned() })]
#[case("1e5", AmountError::Malformed { token: "1e5".to_owned() })]
#[case("1 0", AmountError::Malformed { token: "1 0".to_owned() })]
#[case("0x10", AmountError::Malformed { token: "0x10".to_owned() })]
#[case(
    "1.000000001",
    AmountError::TooManyFractionDigits { token: "1.000000001".to_owned(), max: 8 }
)]
#[case(
    "18446744073709551616",
    AmountError::Overflow { token: "18446744073709551616".to_owned() }
)]
#[case(
    "184467440737.09551616",
    AmountError::Overflow { token: "184467440737.09551616".to_owned() }
)]
fn malformed_tokens_are_refused(#[case] token: &str, #[case] expected: AmountError) {
    assert_eq!(sat_token_to_sats(token), Err(expected));
}

#[rstest]
#[trace]
fn randomized_sats_round_trip_through_the_exact_token(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        // Whole satoshis in the realistic BTC range plus deep-boundary
        // values; the token is built by INTEGER formatting, so the round
        // trip proves the parser never distorts a value.
        let sats: u64 = match random_below(&mut rng, 4) {
            0 => 0,
            1 => u64::MAX,
            2 => (0..2_100_000_000_000_000_u64)
                .sample_single(&mut rng)
                .unwrap(),
            _ => u64::try_from(random_below(&mut rng, 100_000_000)).expect("the bound fits u64"),
        };
        let token = sats_to_token(sats);
        assert_eq!(sat_token_to_sats(&token), Ok(sats), "token {token:?}");
    }
}
