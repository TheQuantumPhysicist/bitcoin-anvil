//! Chain profile registry for Bitcoin Anvil: named network profiles and their
//! network identity parameters. Pure and offline; no I/O, no key material.
#![forbid(unsafe_code)]

mod params;
mod policy;
mod profile;
mod versions;

pub use params::Params;
pub use policy::{Blake2bHardfork, ConsensusRules, OutputSizeLimit, PolicyLimits};
pub use profile::{ChainProfile, ProfileParseError};
pub use versions::{VersionBytes, VersionClass, VersionValue};
