/// Consensus rule set of a chain profile.
///
/// Deliberately fieldless until verified data exists.
/// TODO(phase-4):
/// - Reason: spec section 15 and docs/CHAIN_PROFILES.md section 1 require every
///   activation height, sighash availability, and chain-specific restriction to be
///   verified against pinned reference node implementations before any value is
///   claimed; guessed numbers would fake replay-protection evidence.
/// - Plan: add typed fields (per-rule activation heights, sighash algorithm set,
///   chain-specific restrictions) populated only from verified references, then
///   wire the replay analysis of docs/CHAIN_PROFILES.md section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusRules;

/// Standardness (relay/mempool) policy set of a chain profile.
///
/// Separate from [`ConsensusRules`] at the type level so a rejection can name its
/// layer (spec section 7); historical standardness limits are never consensus rules.
/// TODO(phase-4):
/// - Reason: relay limits (OP_RETURN carried bytes, script size, data-carrying
///   output caps) must come from the profile's reference node policy, and the XBT
///   policy set is unverified entirely.
/// - Plan: fill per-profile relay limits from verified Bitcoin Core
///   `src/policy.cpp` values and the pinned XBT reference node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyLimits;
