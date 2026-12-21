use super::{Blake2bHardfork, ConsensusRules, OutputSizeLimit};
use crate::profile::ChainProfile;
use rstest::rstest;

/// Expected chain-specific consensus rule data, one case per profile.
/// Sources:
/// - The five Bitcoin-family profiles carry the empty rule set: output
///   size is never a consensus rule on Bitcoin (an oversized scriptPubKey
///   is at most a relay-policy question there), and no BLAKE2b hardfork
///   exists on any of them.
/// - XBT carries the Knots BLAKE2b reference's output-size restriction,
///   pinned to bitcoinknots/bitcoin PR #359 (consensus.h
///   `MAX_OUTPUT_SCRIPT_SIZE{34}`, `MAX_OUTPUT_DATA_SIZE{83}`), plus the
///   hardfork presence marker (BKIP-0001).
#[rstest]
#[trace]
#[case::mainnet(ChainProfile::Mainnet, ConsensusRules::BASE_BITCOIN)]
#[case::testnet3(ChainProfile::Testnet3, ConsensusRules::BASE_BITCOIN)]
#[case::testnet4(ChainProfile::Testnet4, ConsensusRules::BASE_BITCOIN)]
#[case::signet(ChainProfile::Signet, ConsensusRules::BASE_BITCOIN)]
#[case::regtest(ChainProfile::Regtest, ConsensusRules::BASE_BITCOIN)]
#[case::xbt(
    ChainProfile::Xbt,
    ConsensusRules {
        blake2b_hardfork: Some(Blake2bHardfork),
        output_size_limit: Some(OutputSizeLimit {
            max_output_script_size: 34,
            max_output_data_size: 83,
        }),
    },
)]
fn consensus_rules_match_the_pinned_data(
    #[case] profile: ChainProfile,
    #[case] expected: ConsensusRules,
) {
    assert_eq!(profile.consensus_rules(), expected);
}

#[test]
fn consensus_rules_are_const_constructible() {
    const XBT_RULES: ConsensusRules = ChainProfile::Xbt.consensus_rules();
    let limit = XBT_RULES
        .output_size_limit
        .expect("XBT carries the output-size restriction");
    assert_eq!(
        (limit.max_output_script_size, limit.max_output_data_size),
        (34, 83)
    );
}
