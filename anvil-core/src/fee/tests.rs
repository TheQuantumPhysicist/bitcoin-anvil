//! Tests for fee arithmetic: exact/unknown estimates, fee rates, and dust.

use super::{DustCheck, FeeError, FeeEstimate, FeeRate, fee, fee_rate, standardness_dust};
use crate::fixtures::{
    BIP143_P2WPKH_UNSIGNED_HEX, COINBIN_MAINNET_SIGNED_HEX, COINBIN_TESTNET_SIGNED_HEX,
};
use crate::test_util::{random_range, random_seed, rng_from};
use bitcoin::consensus::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, ScriptBuf, TxOut};
use rstest::rstest;

fn parsed(hex_str: &str) -> bitcoin::Transaction {
    deserialize::<bitcoin::Transaction>(&Vec::from_hex(hex_str).unwrap()).unwrap()
}

/// Exact fee when every prevout value is supplied: inputs minus outputs in
/// satoshis, never fabricated.
#[rstest]
#[case(COINBIN_MAINNET_SIGNED_HEX, 199_900_000, 99_900_000, 100_000_000)]
#[case(COINBIN_TESTNET_SIGNED_HEX, 1_998_000, 998_000, 1_000_000)]
fn exact_fee(
    #[case] hex_str: &str,
    #[case] prevout_sats: u64,
    #[case] output_sum_sats: u64,
    #[case] expected_fee_sats: u64,
) {
    let tx = parsed(hex_str);
    let prevouts = vec![Some(Amount::from_sat(prevout_sats))];
    let estimate = fee(&tx, &prevouts).unwrap();
    assert_eq!(
        estimate,
        FeeEstimate::Exact(Amount::from_sat(expected_fee_sats))
    );
    // The fee equals the supplied prevouts minus the transaction's own
    // outputs, exactly.
    assert_eq!(
        estimate,
        FeeEstimate::Exact(Amount::from_sat(prevout_sats - output_sum_sats))
    );
}

/// Unknown fee when a prevout value is missing, with the missing count; no
/// number is fabricated and no rate is derived.
#[rstest]
#[case(COINBIN_MAINNET_SIGNED_HEX, &[], 1)]
#[case(BIP143_P2WPKH_UNSIGNED_HEX, &[], 2)]
#[case(BIP143_P2WPKH_UNSIGNED_HEX, &[1], 1)]
fn unknown_fee(#[case] hex_str: &str, #[case] known: &[usize], #[case] missing: usize) {
    let tx = parsed(hex_str);
    let mut prevouts = vec![None; tx.input.len()];
    for &index in known {
        prevouts[index] = Some(Amount::from_sat(1));
    }
    let estimate = fee(&tx, &prevouts).unwrap();
    assert_eq!(
        estimate,
        FeeEstimate::Unknown {
            missing_count: missing
        }
    );
    assert!(
        fee_rate(&estimate, 223).is_none(),
        "unknown fee must never produce a rate"
    );
}

/// Prevout slice length must match the input count.
#[test]
fn prevout_count_mismatch_is_typed_error() {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    assert_eq!(
        fee(&tx, &[]),
        Err(FeeError::PrevoutCountMismatch {
            supplied: 0,
            inputs: 1
        })
    );
}

/// Outputs exceeding inputs is a typed negative-fee error, never a wrap.
#[test]
fn negative_fee_is_typed_error() {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    let prevouts = vec![Some(Amount::from_sat(99_000_000))];
    assert_eq!(
        fee(&tx, &prevouts),
        Err(FeeError::NegativeFee { deficit: 900_000 })
    );
}

/// Overflowing sums are typed errors.
#[test]
fn overflow_is_typed_error() {
    let tx = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
    let prevouts = vec![Some(Amount::from_sat(u64::MAX)), Some(Amount::from_sat(1))];
    assert_eq!(fee(&tx, &prevouts), Err(FeeError::Overflow));
}

/// Fee rate floor and ceil round in their named directions; zero vsize is
/// unrepresentable at the type level.
#[test]
fn fee_rate_rounding() {
    let rate = FeeRate::new(100, 3).unwrap();
    assert_eq!(rate.satoshis(), 100);
    assert_eq!(rate.virtual_bytes(), 3);
    assert_eq!(rate.sat_per_vbyte_floor(), 33);
    assert_eq!(rate.sat_per_vbyte_ceil(), 34);
    assert!(
        FeeRate::new(100, 0).is_none(),
        "zero vsize must be unrepresentable"
    );
    assert!(FeeRate::new(0, 3).is_some(), "a zero fee still has a rate");
    assert_eq!(FeeRate::new(0, 3).unwrap().sat_per_vbyte_floor(), 0);
    assert_eq!(FeeRate::new(0, 3).unwrap().sat_per_vbyte_ceil(), 0);
}

/// fee_rate over an estimate: exact gives the floor/ceil pair, unknown gives
/// None (never fabricated).
#[test]
fn fee_rate_over_estimates() {
    let exact = FeeEstimate::Exact(Amount::from_sat(100));
    let rate = fee_rate(&exact, 3).unwrap();
    assert_eq!(rate.sat_per_vbyte_floor(), 33);
    assert_eq!(rate.sat_per_vbyte_ceil(), 34);
    let unknown = FeeEstimate::Unknown { missing_count: 1 };
    assert!(fee_rate(&unknown, 3).is_none());
    assert!(
        fee_rate(&exact, 0).is_none(),
        "zero vsize guards a caller bug"
    );
}

/// Dust thresholds are STANDARDNESS (Core dust relay, 3 sat/vKB): the
/// engine's `minimal_non_dust` gives the Core GetDustThreshold value of 546
/// sats for a 25-byte P2PKH script. Below the threshold is dust, at or above
/// is not.
#[test]
fn dust_threshold_matches_engine() {
    let script_pubkey =
        ScriptBuf::from_hex("76a914010966776006953d5567439e5e39f86a0d273bee88ac").unwrap();
    assert_eq!(script_pubkey.minimal_non_dust(), Amount::from_sat(546));
    assert_eq!(
        standardness_dust(&TxOut {
            value: Amount::from_sat(546),
            script_pubkey: script_pubkey.clone()
        }),
        DustCheck::NotDust
    );
    assert_eq!(
        standardness_dust(&TxOut {
            value: Amount::from_sat(545),
            script_pubkey: script_pubkey.clone()
        }),
        DustCheck::Dust {
            minimal_non_dust: Amount::from_sat(546)
        }
    );
    assert_eq!(
        standardness_dust(&TxOut {
            value: Amount::from_sat(0),
            script_pubkey
        }),
        DustCheck::Dust {
            minimal_non_dust: Amount::from_sat(546)
        }
    );
}

/// An OP_RETURN output is never dust under the engine's rule (threshold 0).
#[test]
fn op_return_is_never_dust() {
    let script_pubkey = ScriptBuf::from_hex("6a03935587").unwrap();
    assert_eq!(script_pubkey.minimal_non_dust(), Amount::from_sat(0));
    assert_eq!(
        standardness_dust(&TxOut {
            value: Amount::from_sat(0),
            script_pubkey
        }),
        DustCheck::NotDust
    );
}

/// Dust amounts are randomized against the engine's threshold: any output
/// value at or above `minimal_non_dust` is not dust, below is.
#[rstest]
#[trace]
fn randomized_dust_matches_engine_threshold(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..128 {
        let script_pubkey = crate::test_util::random_push_script(&mut rng);
        let threshold = script_pubkey.minimal_non_dust();
        let value = Amount::from_sat(random_range(&mut rng, 0..=2_000u64));
        let output = TxOut {
            value,
            script_pubkey: script_pubkey.clone(),
        };
        assert_eq!(
            standardness_dust(&output),
            if value < threshold {
                DustCheck::Dust {
                    minimal_non_dust: threshold,
                }
            } else {
                DustCheck::NotDust
            }
        );
    }
}
