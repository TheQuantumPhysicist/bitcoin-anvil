//! Test-only helpers: fresh-entropy seed fixture and deterministic RNG.
//! Mirrors the anvil-core/anvil-script test_util pattern.

use bitcoin::secp256k1::SecretKey;
use randomness::distributions::{Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};
use rstest::fixture;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream. `#[trace]` on the rstest that takes it prints
/// the seed when the test fails.
#[fixture]
pub fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic ChaCha20 stream from a fixed seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from the inclusive-exclusive range `0..bound`.
/// Mirrors the anvil-core `random_range` helper.
pub fn random_below(rng: &mut impl Rng, bound: usize) -> usize {
    use randomness::distributions::uniform::SampleRange;
    (0..bound).sample_single(rng).unwrap()
}

/// Rejection-sampled valid secret key (rejection probability below 2^-100).
pub fn random_secret(rng: &mut impl Rng) -> SecretKey {
    loop {
        let mut bytes = [0u8; 32];
        for byte in &mut bytes {
            *byte = StandardUniform.sample(rng);
        }
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return secret;
        }
    }
}
