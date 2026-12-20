use super::{ChainProfile, ProfileParseError};
use bitcoin::Network;
use randomness::distributions::uniform::SampleRange;
use randomness::{Rng, make_true_rng, test_rng};
use rstest::rstest;
use std::str::FromStr;
use strum::IntoEnumIterator;

#[test]
fn every_variant_round_trips_through_display_and_parse() {
    for profile in ChainProfile::iter() {
        let name = profile.to_string();
        assert_eq!(ChainProfile::from_str(&name), Ok(profile));
    }
}

#[rstest]
#[trace]
#[case::mainnet(ChainProfile::Mainnet, "Mainnet")]
#[case::testnet3(ChainProfile::Testnet3, "Testnet3")]
#[case::testnet4(ChainProfile::Testnet4, "Testnet4")]
#[case::signet(ChainProfile::Signet, "Signet")]
#[case::regtest(ChainProfile::Regtest, "Regtest")]
fn display_name_is_the_variant_name(#[case] profile: ChainProfile, #[case] name: &str) {
    assert_eq!(profile.to_string(), name);
    assert_eq!(ChainProfile::from_str(name), Ok(profile));
}

#[rstest]
#[trace]
#[case(ChainProfile::Mainnet, Network::Bitcoin)]
#[case(ChainProfile::Testnet3, Network::Testnet)]
#[case(ChainProfile::Testnet4, Network::Testnet4)]
#[case(ChainProfile::Signet, Network::Signet)]
#[case(ChainProfile::Regtest, Network::Regtest)]
fn profile_and_engine_network_map_onto_each_other(
    #[case] profile: ChainProfile,
    #[case] network: Network,
) {
    assert_eq!(Network::from(profile), network);
    assert_eq!(ChainProfile::from(network), profile);
}

#[test]
fn unknown_name_reports_the_input_verbatim() {
    // Parsing is exact-name: "mainnet" (lowercase) is not a canonical name.
    assert_eq!(
        ChainProfile::from_str("mainnet"),
        Err(ProfileParseError::UnknownProfile {
            input: "mainnet".to_owned()
        })
    );
}

#[test]
fn random_strings_decode_only_when_they_equal_a_canonical_name() {
    let seed = make_true_rng().next_u64();
    // nextest captures stdout and shows it only for failing tests; the seed
    // makes any failure reproducible via test_rng.
    eprintln!("seed: {seed}");
    let mut rng = test_rng(seed);
    for _ in 0..256 {
        let len = (0u8..=24).sample_single(&mut rng).unwrap();
        let candidate: String = (0..len)
            .map(|_| char::from((b'!'..=b'~').sample_single(&mut rng).unwrap()))
            .collect();
        match ChainProfile::from_str(&candidate) {
            // Success implies the candidate is exactly a canonical name.
            Ok(profile) => assert_eq!(candidate, profile.to_string()),
            Err(ProfileParseError::UnknownProfile { input }) => assert_eq!(input, candidate),
        }
    }
}
