//! Consensus and policy rule sets of a chain profile: the verified
//! chain-specific consensus data plus the still-pending policy skeleton.
//!
//! - Consensus and policy stay separate types so a rejection can name its
//!   layer (spec section 7).
//! - Every value here is verified against a pinned reference node
//!   implementation before it lands; guessed numbers are forbidden. The
//!   XBT consensus data is pinned to Bitcoin Knots tag
//!   `v29.4.1.knots20260508` and the fork's chaincfg
//!   (paulscode/btcd-blake2b `chaincfg/params.go`).

use crate::profile::ChainProfile;

/// Chain-specific consensus rule data a profile adds to the base Bitcoin
/// rule set, verified against pinned reference node implementations.
///
/// The five Bitcoin-family profiles carry the empty rule set: output size
/// is never a consensus rule on Bitcoin (sizes are relay policy there),
/// and no BLAKE2b hardfork exists on any of them. The XBT profile carries
/// its verified data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusRules {
    /// The BLAKE2b PoW hardfork (BKIP-0001): from its activation height the
    /// block header grows from 80 to 164 bytes, hashed with BLAKE2b (v2
    /// header). `Some` exactly where the hardfork exists. The activation
    /// height itself is deployment data of the concrete node
    /// (`-testactivationheight=blake2b@N`, BKIP-0001 section 8), not a
    /// chain constant, so it is carried by the node configuration, never
    /// guessed into this profile; no verified deployment value exists yet.
    pub blake2b_hardfork: Option<Blake2bHardfork>,
    /// The output-size restriction, where output size is a consensus rule.
    pub output_size_limit: Option<OutputSizeLimit>,
}

impl ConsensusRules {
    /// The base Bitcoin rule set: no chain-specific restriction. The
    /// single home of that fact; per-profile pinning tests build from it.
    pub const BASE_BITCOIN: ConsensusRules = ConsensusRules {
        blake2b_hardfork: None,
        output_size_limit: None,
    };
}

/// Presence marker of the BLAKE2b PoW hardfork (BKIP-0001 sections 4 and
/// 8): 164-byte v2 headers, BLAKE2b-hashed, mandatory from the deployment's
/// activation height. Deliberately carries no height field: the height is
/// node-configuration data (`-testactivationheight=blake2b@N`), not a
/// chain constant to pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blake2bHardfork;

/// Consensus output-size restriction of the Knots BLAKE2b reference
/// (bitcoinknots/bitcoin PR #359): consensus.h adds
/// `MAX_OUTPUT_SCRIPT_SIZE` (34) and `MAX_OUTPUT_DATA_SIZE` (83), and
/// tx_verify.cpp's `CheckOutputSizes` enforces, inside CheckTxInputs under
/// the `CheckTxInputsRules::OutputSizeLimit` flag, that every output's
/// scriptPubKey stays within the limit: at most 34 bytes, except OP_RETURN
/// outputs which may reach 83 bytes. A violation is
/// `bad-txns-vout-script-toolarge` (TX_PREMATURE_SPEND). On Bitcoin the
/// same sizes are at most a standardness question, never consensus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputSizeLimit {
    /// Maximum scriptPubKey size of every output except OP_RETURN, in
    /// bytes (`MAX_OUTPUT_SCRIPT_SIZE`).
    pub max_output_script_size: usize,
    /// Maximum scriptPubKey size of an OP_RETURN output, in bytes
    /// (`MAX_OUTPUT_DATA_SIZE`).
    pub max_output_data_size: usize,
}

impl ChainProfile {
    /// This profile's verified chain-specific consensus rule data.
    ///
    /// Exhaustive over the profiles, so adding one fails the build until
    /// its verified rule data (or its deliberate absence) answers here.
    pub const fn consensus_rules(self) -> ConsensusRules {
        match self {
            // The Bitcoin-family profiles: no chain-specific restriction.
            ChainProfile::Mainnet
            | ChainProfile::Testnet3
            | ChainProfile::Testnet4
            | ChainProfile::Signet
            | ChainProfile::Regtest => ConsensusRules {
                blake2b_hardfork: None,
                output_size_limit: None,
            },
            ChainProfile::Xbt => ConsensusRules {
                blake2b_hardfork: Some(Blake2bHardfork),
                output_size_limit: Some(OutputSizeLimit {
                    max_output_script_size: 34,
                    max_output_data_size: 83,
                }),
            },
        }
    }
}

/// Standardness (relay/mempool) policy set of a chain profile.
///
/// Separate from [`ConsensusRules`] at the type level so a rejection can name its
/// layer (spec section 7); historical standardness limits are never consensus rules.
/// TODO(phase-4):
/// - Reason: relay limits (OP_RETURN carried bytes, script size, data-carrying
///   output caps) must come from the profile's reference node policy; the
///   Bitcoin-family values (Bitcoin Core `src/policy.cpp`) are not yet typed
///   here, and the XBT policy set needs the fork's own reference node policy.
/// - Plan: fill per-profile relay limits from verified Bitcoin Core
///   `src/policy.cpp` values and the pinned XBT reference node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyLimits;

#[cfg(test)]
mod tests;
