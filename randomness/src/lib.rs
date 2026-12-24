//! Randomness seam for the workspace.
//!
//! - Single sanctioned site for RNG construction, so entropy use stays auditable.
//! - Consumers take `impl Rng` / `impl CryptoRng` and never name a concrete generator.
#![forbid(unsafe_code)]

pub use rand::prelude::SliceRandom;
pub use rand::{CryptoRng, Rng, SeedableRng, TryCryptoRng, TryRng, seq};

pub mod distributions {
    pub use rand::distr::{Alphanumeric, Distribution, StandardUniform, weighted::WeightedIndex};

    pub mod uniform {
        pub use rand::distr::uniform::SampleRange;
    }
}

pub mod rngs {
    pub use rand::rngs::SysRng;
}

/// OS-entropy-seeded ChaCha20 stream for cryptographic use (keys, nonces, blinding).
#[cfg_attr(
    samlinter,
    expect(
        direct_rng,
        reason = "the sanctioned RNG construction site: this crate is the seam"
    )
)]
#[must_use]
pub fn make_true_rng() -> impl CryptoRng {
    rand::make_rng::<rand::rngs::StdRng>()
}

/// Thread-local fast generator for non-cryptographic use (shuffling, sampling, jitter).
/// No direct_rng exemption: ThreadRng::default() is not classified as direct RNG
/// construction by the linter, and its seed still comes from OS entropy.
#[must_use]
pub fn make_pseudo_rng() -> impl Rng {
    rand::rngs::ThreadRng::default()
}

/// Deterministic ChaCha20 stream from a fixed seed; reproducible tests only.
#[cfg_attr(
    samlinter,
    expect(
        direct_rng,
        reason = "seeded construction is this crate's own business; consumers pass rng"
    )
)]
#[must_use]
pub fn test_rng(seed: u64) -> impl Rng {
    rand::rngs::StdRng::seed_from_u64(seed)
}

#[cfg(test)]
mod tests {
    use super::{Rng, make_pseudo_rng, make_true_rng, test_rng};

    fn draw4<R: Rng>(rng: &mut R) -> [u32; 4] {
        core::array::from_fn(|_| rng.next_u32())
    }

    #[test]
    fn make_true_rng_two_instances_differ() {
        let mut a = make_true_rng();
        let mut b = make_true_rng();
        assert_ne!(draw4(&mut a), draw4(&mut b));
    }

    #[test]
    fn test_rng_same_seed_same_sequence() {
        let mut a = test_rng(42);
        let mut b = test_rng(42);
        assert_eq!(draw4(&mut a), draw4(&mut b));
    }

    #[test]
    fn test_rng_different_seeds_differ() {
        let mut a = test_rng(42);
        let mut b = test_rng(43);
        assert_ne!(draw4(&mut a), draw4(&mut b));
    }

    #[test]
    fn make_pseudo_rng_draws() {
        let mut rng = make_pseudo_rng();
        let values: [u32; 64] = core::array::from_fn(|_| rng.next_u32());
        // A working generator cannot draw 64 identical u32s; only a degenerate one could.
        assert!(values.windows(2).any(|w| w[0] != w[1]));
    }
}
