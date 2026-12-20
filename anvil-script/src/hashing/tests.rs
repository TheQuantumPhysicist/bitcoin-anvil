//! Tests for the script hashing wrappers.

use crate::test_util::{random_bytes, random_range, random_seed, rng_from};
use crate::{pubkey_hash, script_hash, witness_script_hash};
use bitcoin::ScriptBuf;
use bitcoin::hashes::Hash;
use bitcoin::hashes::hash160;
use rstest::rstest;

/// Fixed external vector: ripemd160(sha256("bitcoin-anvil")), computed
/// independently with OpenSSL and pinned here. Recompute command (the pin
/// above matches its output byte for byte):
/// `echo -n "bitcoin-anvil" | openssl dgst -sha256 -binary | openssl dgst -rmd160`
#[test]
fn pubkey_hash_matches_known_vector() {
    let input = b"bitcoin-anvil";
    let hash = pubkey_hash(input);
    assert_eq!(hash.to_string(), "24a8c5e14dc67ab771c0c25601823ccc710bb7ad");
}

/// P2SH and P2WSH hashes wire the right primitive per script type: the
/// redeem-script hash is hash160, the witness-script hash is sha256.
#[rstest]
#[case(false)]
#[case(true)]
fn script_hashes_use_the_right_primitive(#[case] witness: bool) {
    let script = ScriptBuf::from_hex("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac").unwrap();
    if witness {
        let got = witness_script_hash(script.as_script());
        // sha256 of the script bytes, computed independently of the wrapper
        // only in that it goes through the raw hash type.
        let expected = bitcoin::hashes::sha256::Hash::hash(script.as_bytes());
        assert_eq!(got.to_string(), expected.to_string());
        assert_ne!(got.to_string(), pubkey_hash(script.as_bytes()).to_string());
    } else {
        let got = script_hash(script.as_script());
        let expected = hash160::Hash::hash(script.as_bytes());
        assert_eq!(got.to_string(), expected.to_string());
        assert_ne!(
            got.to_string(),
            witness_script_hash(script.as_script()).to_string()
        );
    }
}

/// Random inputs hash deterministically and distinct inputs practically
/// never collide within a run.
#[rstest]
#[trace]
fn hashing_is_deterministic(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let len = usize::from(random_range(&mut rng, 0u8..=64));
        let bytes = random_bytes(&mut rng, len);
        let a = pubkey_hash(&bytes);
        let b = pubkey_hash(&bytes);
        assert_eq!(a, b);
        let flipped = bytes.iter().copied().chain([0xff]).collect::<Vec<u8>>();
        assert_ne!(pubkey_hash(&flipped), a);
        let script = ScriptBuf::from_bytes(bytes);
        assert_eq!(
            witness_script_hash(script.as_script()).to_string(),
            witness_script_hash(script.as_script()).to_string()
        );
    }
}
