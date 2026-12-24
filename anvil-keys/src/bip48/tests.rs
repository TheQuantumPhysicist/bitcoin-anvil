use super::{Bip48Path, Bip48PathError, Bip48ScriptVersion, parse, render};
use rstest::rstest;

// PROVENANCE: Sparrow's BIP 48 path spellings are the compatibility
// target; the resolved strings below are the three script levels the
// SLIP-0132 registry lists, with their script kinds and the account
// versions the level's keys serialize under (the mapping lives in
// account_versions::AccountVersion::bip48_script_versions).
#[rstest]
#[trace]
fn render_and_parse_round_trip(
    #[values(
        (0, 0, Bip48ScriptVersion::P2shP2wsh, "m/48'/0'/0'/0'", "P2SH-P2WSH"),
        (0, 0, Bip48ScriptVersion::P2wsh, "m/48'/0'/0'/1'", "P2WSH"),
        (0, 0, Bip48ScriptVersion::P2wshAlt, "m/48'/0'/0'/2'", "P2WSH"),
        (1, 0, Bip48ScriptVersion::P2wsh, "m/48'/1'/0'/1'", "P2WSH"),
        (0, 7, Bip48ScriptVersion::P2wshAlt, "m/48'/0'/7'/2'", "P2WSH")
    )]
    vector: (u32, u32, Bip48ScriptVersion, &str, &str),
) {
    let (coin, account, script, expected_path, expected_label) = vector;
    let path = Bip48Path {
        coin,
        account,
        script,
    };
    assert_eq!(render(path), expected_path);
    assert_eq!(script.script_label(), expected_label);
    let parsed = parse(expected_path).expect("the rendered path parses");
    assert_eq!(parsed, path);
}

// Every component value renders and parses back: the account number
// is free, the coin type free, the script level 0..=2.
#[rstest]
#[trace]
fn arbitrary_accounts_parse(#[values(0u32, 1, 42, 2147483647)] account: u32) {
    let rendered = render(Bip48Path {
        coin: 0,
        account,
        script: Bip48ScriptVersion::P2wsh,
    });
    let parsed = parse(&rendered).expect("any account below 2^31 parses");
    assert_eq!(parsed.account, account);
}

#[rstest]
#[case("m/48'/0'/0'")] // the script level missing
#[case("m/48'/0'/0'/0'/0'")] // five components
#[case("m/44'/0'/0'/0'")] // the wrong purpose
#[case("m/0'/0'/0'/0'")] // the wrong purpose
#[case("48'/0'/0'/0'")] // no master root
#[case("m/48/0/0/0")] // unhardened components
#[case("m/48'/x'/0'/0'")] // not a number
#[case("m/48'/0'/0'/0")] // the script level unhardened
#[case("")] // nothing
fn malformed_paths_refuse(#[case] path: &str) {
    let error = parse(path).expect_err("{path:?} must be refused");
    assert!(matches!(error, Bip48PathError::Shape { .. }), "{error}");
    // The refusal names the offending path (D-2-6).
    assert!(
        error.to_string().contains(&path.to_string()) || path.is_empty(),
        "the sentence names the path: {error}"
    );
}

#[rstest]
#[case(3)]
#[case(9)]
fn script_versions_outside_0_to_2_refuse(#[case] component: u32) {
    let path = format!("m/48'/0'/0'/{component}'");
    let error = parse(&path).expect_err("the level is outside 0'..=2'");
    assert!(
        matches!(
            error,
            Bip48PathError::ScriptVersion { provided, path: _ } if provided == component
        ),
        "{error}"
    );
    assert!(Bip48ScriptVersion::from_component(component).is_none());
}

#[test]
fn component_outside_hardened_space_refuses() {
    // A component at or above 2^31 refuses in the hardened-space
    // check, before any script-level mapping could see it.
    let error = parse("m/48'/2147483648'/0'/1'").expect_err("a component at 2^31 refuses");
    assert!(
        matches!(error, Bip48PathError::ComponentRange { .. }),
        "{error}"
    );
    let error =
        parse(&format!("m/48'/0'/0'/{}'", u32::MAX)).expect_err("a component above 2^31 refuses");
    assert!(
        matches!(error, Bip48PathError::ComponentRange { .. }),
        "{error}"
    );
}
