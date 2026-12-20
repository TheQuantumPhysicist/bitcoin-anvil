//! Shared test scaffolding: fresh-entropy seed fixture and random key
//! generators for the randomized test variants.

use bitcoin::secp256k1::SecretKey;
use randomness::Rng;
use randomness::{make_true_rng, test_rng};
use rstest::fixture;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream.
#[fixture]
pub fn random_seed() -> u64 {
    make_true_rng().next_u64()
}

/// Builds a deterministic RNG from the injected seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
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
