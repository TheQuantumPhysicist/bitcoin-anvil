//! Chain profile registry for Bitcoin Anvil: named network profiles and their
//! network identity parameters. Pure and offline; no I/O, no key material.
#![forbid(unsafe_code)]

mod params;
mod policy;
mod profile;

pub use params::Params;
pub use policy::{ConsensusRules, PolicyLimits};
pub use profile::{ChainProfile, ProfileParseError};
