use super::*;
use rstest::rstest;
use strum::IntoEnumIterator as _;

// The coin type follows the profile: mainnet bitcoin (both the
// Mainnet profile and XBT) rides coin 0, the testnet family coin 1.
#[rstest]
#[trace]
fn coin_type_follows_the_profile(#[values(0, 1, 2, 3, 4, 5)] profile_index: usize) {
    let profile = ChainProfile::iter()
        .nth(profile_index)
        .expect("six profiles ship");
    let expected = match profile {
        ChainProfile::Mainnet | ChainProfile::Xbt => 0,
        ChainProfile::Testnet3
        | ChainProfile::Testnet4
        | ChainProfile::Signet
        | ChainProfile::Regtest => 1,
    };
    assert_eq!(coin_type_component(profile), expected);
    assert_eq!(is_mainnet_version_family(profile), expected == 0);
}

#[rstest]
#[trace]
fn standard_preset_paths_compose_bip43s_layout(
    #[values(44u32, 49, 84, 86)] purpose: u32,
    #[values(
        ChainProfile::Mainnet,
        ChainProfile::Xbt,
        ChainProfile::Testnet3,
        ChainProfile::Signet
    )]
    profile: ChainProfile,
    #[values(0u32, 7, 2_147_483_647)] account: u32,
    #[values(0u32, 1)] change: u32,
) {
    let paths = standard_preset_paths(purpose, profile, account, change);
    let coin = coin_type_component(profile);
    assert_eq!(
        paths.chain,
        format!("m/{purpose}'/{coin}'/{account}'/{change}")
    );
    assert_eq!(
        paths.account_node,
        format!("m/{purpose}'/{coin}'/{account}'")
    );
    // The composed paths are valid BIP 32 syntax and name exactly the
    // components asked for (the account node is the chain path's
    // prefix, one level up).
    let parsed: bitcoin::bip32::DerivationPath = paths
        .chain
        .parse()
        .expect("the composed path is valid BIP 32");
    let node: bitcoin::bip32::DerivationPath = paths
        .account_node
        .parse()
        .expect("the composed node path is valid BIP 32");
    let hardened = |index: u32| {
        bitcoin::bip32::ChildNumber::from_hardened_idx(index).expect("the components are hardened")
    };
    let normal = |index: u32| {
        bitcoin::bip32::ChildNumber::from_normal_idx(index)
            .expect("the change component is non-hardened")
    };
    let expected_chain: Vec<bitcoin::bip32::ChildNumber> = vec![
        hardened(purpose),
        hardened(coin),
        hardened(account),
        normal(change),
    ];
    assert_eq!(parsed.as_ref(), expected_chain.as_slice());
    assert_eq!(node.as_ref(), &expected_chain[..3]);
}

// The account versions follow the registered set: BIP 49 the y family,
// BIP 84 the z family, mainnet and testnet family; 44 and 86 register
// none. The names are exactly what the serialization door parses.
#[rstest]
#[trace]
fn account_versions_follow_the_registry(
    #[values(ChainProfile::Mainnet, ChainProfile::Testnet3)] profile: ChainProfile,
) {
    let mainnet = is_mainnet_version_family(profile);
    let (priv_version, pub_version) =
        standard_account_versions(49, profile).expect("49 registers an account encoding");
    assert_eq!(
        (priv_version, pub_version),
        if mainnet {
            ("yprv", "ypub")
        } else {
            ("uprv", "upub")
        }
    );
    let (priv_version, pub_version) =
        standard_account_versions(84, profile).expect("84 registers an account encoding");
    assert_eq!(
        (priv_version, pub_version),
        if mainnet {
            ("zprv", "zpub")
        } else {
            ("vprv", "vpub")
        }
    );
    assert!(standard_account_versions(44, profile).is_none());
    assert!(standard_account_versions(86, profile).is_none());
    assert!(standard_account_versions(48, profile).is_none());
    assert!(standard_account_versions(0, profile).is_none());
    assert!(standard_account_versions(1, profile).is_none());
}

// The standard pair follows the version family: x mainnet, t the test
// set.
#[rstest]
#[trace]
fn standard_names_follow_the_family(
    #[values(
        ChainProfile::Mainnet,
        ChainProfile::Xbt,
        ChainProfile::Testnet4,
        ChainProfile::Regtest
    )]
    profile: ChainProfile,
) {
    let (priv_version, pub_version) = standard_version_names(is_mainnet_version_family(profile));
    assert_eq!(
        (priv_version, pub_version),
        if is_mainnet_version_family(profile) {
            ("xprv", "xpub")
        } else {
            ("tprv", "tpub")
        }
    );
}

// The handoff path is the chain path plus the protocol index as the
// final non-hardened component.
#[rstest]
#[trace]
fn leaf_handoff_appends_the_index(
    #[values(("m/84'/0'/0'/0", 0u32), ("m/84'/0'/0'/0", 2_147_483_647), ("m", 5), ("m/44'/1'/2'/1", 9))]
    vector: (&str, u32),
) {
    let (chain_path, index) = vector;
    assert_eq!(
        leaf_handoff_path(chain_path, index),
        format!("{chain_path}/{index}")
    );
}
