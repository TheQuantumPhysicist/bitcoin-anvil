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
    /// The Bitcoin Knots BLAKE2b PoW hardfork chain ("XBT", the spec
    /// section 15 investigation profile). Wire and address identity are
    /// byte-identical to Bitcoin mainnet by design: the fork's chaincfg
    /// (paulscode/btcd-blake2b `chaincfg/params.go`) keeps Bitcoin's network
    /// magic, base58 version bytes, and bech32 HRP unchanged, so an XBT
    /// address is byte-format-identical to a BTC address. The
    /// chain-specific consensus data (the BLAKE2b hardfork, the output-size
    /// restriction) lives in `consensus_rules`.
    Xbt,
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
    /// bitcoin 0.32's `Network` carries the Bitcoin-family variants and
    /// `Network::Testnet` is testnet3, so the Bitcoin-family map is 1:1.
    /// Upstream plans to fold the testnet variants into one versioned
    /// variant; that change stops this exhaustive match from compiling and
    /// forces a re-review instead of a silent wrong mapping.
    ///
    /// The map is deliberately NOT injective: XBT keeps Bitcoin mainnet's
    /// identity bytes (paulscode/btcd-blake2b `chaincfg/params.go`), so it
    /// maps onto `Network::Bitcoin` too. The engine `Network` drives byte
    /// formats only; chain identity is the profile, never recovered from a
    /// `Network`.
    fn from(profile: ChainProfile) -> Self {
        match profile {
            ChainProfile::Mainnet | ChainProfile::Xbt => Network::Bitcoin,
            ChainProfile::Testnet3 => Network::Testnet,
            ChainProfile::Testnet4 => Network::Testnet4,
            ChainProfile::Signet => Network::Signet,
            ChainProfile::Regtest => Network::Regtest,
        }
    }
}

impl From<Network> for ChainProfile {
    /// Map from the engine's network type to the Bitcoin-family profile
    /// with those identity bytes. Total over bitcoin 0.32's `Network`, and
    /// the inverse of the profile-to-engine map except for XBT: XBT shares
    /// Bitcoin mainnet's identity bytes by design, so `Network::Bitcoin`
    /// names [`ChainProfile::Mainnet`] and XBT is reachable only as itself.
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
