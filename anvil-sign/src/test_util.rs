//! Test-only helpers: fresh-entropy seed fixture and random key generators.
//! Mirrors the anvil-keys/anvil-core test_util pattern.

use bitcoin::secp256k1::SecretKey;
use randomness::Rng;
use randomness::distributions::uniform::SampleRange;
use randomness::{make_true_rng, test_rng};
use rstest::fixture;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream. `#[trace]` on the rstest that takes it prints
/// the seed when the test fails.
#[fixture]
pub fn random_seed() -> u64 {
    make_true_rng().next_u64()
}

/// Deterministic ChaCha20 stream from a fixed seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from an inclusive or exclusive range.
pub fn random_range<T>(rng: &mut impl Rng, range: impl SampleRange<T>) -> T {
    range.sample_single(rng).unwrap()
}

/// Uniform random valid secret key.
///
/// Rejection sampling: the probability of drawing a value outside the curve
/// order is below 2^-100, so the loop terminates immediately in practice.
pub fn random_secret(rng: &mut impl Rng) -> SecretKey {
    loop {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return secret;
        }
    }
}

/// Uniform random 32-byte digest.
pub fn random_digest(rng: &mut impl Rng) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rng.fill_bytes(&mut bytes);
    bytes
}
