//! Test-only helpers: deterministic RNG seeding and temp paths.

use randomness::distributions::Distribution as _;
use randomness::distributions::StandardUniform;
use randomness::{Rng, make_true_rng, test_rng};
use rstest::fixture;
use std::path::PathBuf;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream. `#[trace]` on the rstest that takes it
/// prints the seed when the test fails.
#[fixture]
pub fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic ChaCha20 stream from a fixed seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// A fresh temp-file path per test tag: process-unique, inside the OS
/// temp directory, never colliding across parallel tests or runs.
pub fn temp_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("anvil-network-test-{}-{tag}", std::process::id()))
}

/// Uniform random 32 bytes: fingerprint-shaped test material.
pub fn random_bytes32(rng: &mut impl Rng) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for byte in &mut bytes {
        *byte = StandardUniform.sample(rng);
    }
    bytes
}
