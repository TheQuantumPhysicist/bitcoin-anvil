use bitcoin::Network;
use strum::{Display, EnumIter, EnumString, IntoStaticStr};

/// A supported Bitcoin chain profile: one named network the tool reasons about.
///
/// Identity parameters live in [`Params`](crate::Params); the rule sets,
/// [`ConsensusRules`](crate::ConsensusRules) and
/// [`PolicyLimits`](crate::PolicyLimits), stay separate types so a rejection can
/// name its layer.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Display,
    EnumIter,
    EnumString,
    IntoStaticStr,
)]
#[strum(parse_err_ty = ProfileParseError, parse_err_fn = profile_parse_error)]
pub enum ChainProfile {
    /// Bitcoin mainnet.
    Mainnet,
    /// Bitcoin testnet3, the original testnet.
    Testnet3,
    /// Bitcoin testnet4, active and replacing testnet3 long-term.
    Testnet4,
    /// Bitcoin signet with the default challenge; custom signets come later.
    Signet,
    /// Bitcoin regtest, integration testing only.
    Regtest,
}

/// Error decoding a chain profile from text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileParseError {
    /// Input does not name a chain profile; parsing matches exact variant names.
    #[error("unknown chain profile: {input:?}")]
    UnknownProfile {
        /// The rejected input, echoed for diagnostics.
        input: String,
    },
}

fn profile_parse_error(input: &str) -> ProfileParseError {
    ProfileParseError::UnknownProfile {
        input: input.to_owned(),
    }
}

impl From<ChainProfile> for Network {
    /// Map to the engine's network type.
    ///
    /// bitcoin 0.32's `Network` carries all five variants and `Network::Testnet`
    /// is testnet3, so the map is 1:1. Upstream plans to fold the testnet
    /// variants into one versioned variant; that change stops this exhaustive
    /// match from compiling and forces a re-review instead of a silent wrong
    /// mapping.
    fn from(profile: ChainProfile) -> Self {
        match profile {
            ChainProfile::Mainnet => Network::Bitcoin,
            ChainProfile::Testnet3 => Network::Testnet,
            ChainProfile::Testnet4 => Network::Testnet4,
            ChainProfile::Signet => Network::Signet,
            ChainProfile::Regtest => Network::Regtest,
        }
    }
}

impl From<Network> for ChainProfile {
    /// Inverse of the profile-to-engine map; bitcoin 0.32's `Network` covers
    /// every profile, so the conversion is total and lossless.
    fn from(network: Network) -> Self {
        match network {
            Network::Bitcoin => ChainProfile::Mainnet,
            Network::Testnet => ChainProfile::Testnet3,
            Network::Testnet4 => ChainProfile::Testnet4,
            Network::Signet => ChainProfile::Signet,
            Network::Regtest => ChainProfile::Regtest,
        }
    }
}

#[cfg(test)]
mod tests;
