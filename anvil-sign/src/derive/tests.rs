//! Tests for BIP 32 derivation: the official test vector 1 chains, the
//! depth-limit refusal, and the randomized associativity property (derive
//! in one call equals derive in two). Plain BIP 32 only, no BIP 39/84
//! account logic; keys are the BIP's public-domain vector (spec section 2).

use super::derive_xprv;
use crate::SignError;
use crate::test_util::{random_range, random_seed, rng_from};
use bitcoin::bip32::{ChildNumber, DerivationPath};
use randomness::Rng;
use randomness::distributions::uniform::SampleRange;
use rstest::rstest;
use std::str::FromStr;

// BIP 32 official test vector 1, seed 000102030405060708090a0b0c0d0e0f
// (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki): the
// master xprv and the published chain of derived xprvs.
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const V1_M_0P: &str = "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7";
const V1_M_0P_1: &str = "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs";
const V1_M_0P_1_2P: &str = "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM";
const V1_M_0P_1_2P_2: &str = "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334";
const V1_M_0P_1_2P_2_1B: &str = "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76";

#[rstest]
#[case("m/0'", V1_M_0P)]
#[case("m/0'/1", V1_M_0P_1)]
#[case("m/0'/1/2'", V1_M_0P_1_2P)]
#[case("m/0'/1/2'/2", V1_M_0P_1_2P_2)]
#[case("m/0'/1/2'/2/1000000000", V1_M_0P_1_2P_2_1B)]
fn bip32_vector1_chains_derive_exactly(#[case] path: &str, #[case] expected: &str) {
    let derived = derive_xprv(
        V1_XPRV,
        &DerivationPath::from_str(path).expect("published BIP 32 path"),
    )
    .unwrap();
    assert_eq!(derived.to_string(), expected);
}

#[test]
fn empty_path_returns_the_same_key() {
    let derived = derive_xprv(V1_XPRV, &DerivationPath::from_str("m").unwrap()).unwrap();
    assert_eq!(derived.to_string(), V1_XPRV);
}

#[test]
fn paths_past_the_depth_limit_are_refused() {
    // 256 hardened steps from the master (depth 0) would overflow the
    // one-byte BIP 32 depth field.
    let path: Vec<ChildNumber> = (0..256).map(|_| ChildNumber::from(0u32)).collect();
    let error = derive_xprv(V1_XPRV, &DerivationPath::from(path)).unwrap_err();
    assert!(matches!(
        error,
        SignError::DepthBeyondLimit {
            depth: 0,
            requested: 256
        }
    ));
}

#[test]
fn exactly_255_steps_derive() {
    let path: Vec<ChildNumber> = (0..255).map(|_| ChildNumber::from(0u32)).collect();
    let derived = derive_xprv(V1_XPRV, &DerivationPath::from(path)).unwrap();
    assert_eq!(derived.depth, 255);
}

/// Randomized associativity: deriving a full path in one call equals
/// deriving a prefix, re-encoding, and deriving the remainder from the
/// re-parsed xprv string.
#[rstest]
#[trace]
fn randomized_split_derivation_equals_full_derivation(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let full = random_path(&mut rng, 2..=6);
    let split_at = random_range(&mut rng, 1..=full.as_ref().len());
    let head = DerivationPath::from(full.as_ref()[..split_at].to_vec());
    let tail = DerivationPath::from(full.as_ref()[split_at..].to_vec());
    let direct = derive_xprv(V1_XPRV, &full).unwrap();
    let mid = derive_xprv(V1_XPRV, &head).unwrap();
    let through_mid = derive_xprv(&mid.to_string(), &tail).unwrap();
    assert_eq!(direct, through_mid);
}

/// A random derivation path: 1..=6 steps, each hardened or not, arbitrary
/// indices.
fn random_path(rng: &mut impl Rng, length: impl SampleRange<usize>) -> DerivationPath {
    let steps: Vec<ChildNumber> = (0..random_range(rng, length))
        .map(|_| {
            let index = random_range(rng, 0..=0x7FFF_FFFFu32);
            if random_range(rng, 0..2u8) == 0 {
                ChildNumber::from_hardened_idx(index).expect("index is below 2^31")
            } else {
                ChildNumber::from(index)
            }
        })
        .collect();
    DerivationPath::from(steps)
}
