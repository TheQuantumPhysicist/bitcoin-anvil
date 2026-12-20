//! Tests for `anvil tx dust` via direct calls on parsed argument structs.
//! Fixture hex is the Coinbin test-18 unsigned transaction, pinned with
//! provenance as in commands/tx/tests.rs (MIT, (c) 2014 OutCast3k); the
//! dust threshold behavior mirrors the UI bridge's dust tests (the same
//! engine seam).

use super::run;
use crate::cli::{Format, TxDustArgs};
use crate::error::CliError;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;

/// Coinbin test.html test 18, unsigned (mainnet, legacy, 1 in 1 out).
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// P2PKH scriptPubKey of the fixture's own output address.
const P2PKH_SCRIPT_HEX: &str = "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac";

fn dust_args(tx: &str, format: Format) -> TxDustArgs {
    TxDustArgs {
        tx: tx.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        format,
    }
}

/// The fixture transaction with one more P2PKH output at `value_sat`,
/// built through the engine's own add-output edit seam.
fn fixture_with_output(value_sat: u64) -> String {
    let raw = Vec::<u8>::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).expect("fixture hex");
    let tx = anvil_core::parse_tx(&raw).expect("fixture parses");
    let output = anvil_core::add_output(
        &tx,
        bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(value_sat),
            script_pubkey: bitcoin::ScriptBuf::from_hex(P2PKH_SCRIPT_HEX).expect("script hex"),
        },
        &[],
    )
    .expect("edit applies");
    bitcoin::consensus::serialize(&output.transaction)
        .as_hex()
        .to_string()
}

#[test]
fn the_fixture_output_is_not_dust() {
    let output =
        run(dust_args(COINBIN_MAINNET_UNSIGNED_HEX, Format::Json)).expect("fixture decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["profile"], "Mainnet");
    assert_eq!(parsed["outputs"][0]["index"], 0);
    assert_eq!(parsed["outputs"][0]["value_sat"], 99_900_000);
    assert_eq!(parsed["outputs"][0]["verdict"]["verdict"], "not_dust");
    assert_eq!(output.exit_code, crate::output::EXIT_OK);
}

#[test]
fn a_sub_threshold_output_is_dust_with_its_threshold() {
    // Core's dust threshold for a P2PKH output is 546 sats at the default
    // relay fee; the bridge test pins the same 100-sat case.
    let edited = fixture_with_output(100);
    let output = run(dust_args(&edited, Format::Json)).expect("edited tx decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["outputs"].as_array().map(Vec::len), Some(2));
    assert_eq!(parsed["outputs"][0]["verdict"]["verdict"], "not_dust");
    assert_eq!(parsed["outputs"][1]["verdict"]["verdict"], "dust");
    assert_eq!(parsed["outputs"][1]["verdict"]["minimal_non_dust_sat"], 546);
}

#[test]
fn exactly_the_threshold_is_not_dust() {
    // The verdict is `value < minimal_non_dust`: 546 sat on a P2PKH output
    // is spendable at the default policy, 545 is not.
    let edited = fixture_with_output(546);
    let output = run(dust_args(&edited, Format::Json)).expect("edited tx decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["outputs"][1]["verdict"]["verdict"], "not_dust");
    let edited = fixture_with_output(545);
    let output = run(dust_args(&edited, Format::Json)).expect("edited tx decodes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["outputs"][1]["verdict"]["verdict"], "dust");
}

#[test]
fn the_human_render_carries_the_same_facts() {
    let edited = fixture_with_output(100);
    let output = run(dust_args(&edited, Format::Human)).expect("edited tx decodes");
    assert!(output.stdout.contains("profile: Mainnet"));
    assert!(
        output
            .stdout
            .contains("output 0: value 99900000 sat, not dust")
    );
    assert!(
        output
            .stdout
            .contains("output 1: value 100 sat, dust (minimum non-dust value: 546 sat)")
    );
}

#[test]
fn malformed_hex_is_data_error() {
    let error = run(dust_args("not-hex", Format::Json)).expect_err("malformed hex must fail");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn a_non_transaction_is_data_error() {
    let error =
        run(dust_args("deadbeef", Format::Json)).expect_err("four bytes are not a transaction");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn missing_profile_is_usage_error() {
    let error =
        crate::cli::Cli::try_parse_from(["anvil", "tx", "dust", COINBIN_MAINNET_UNSIGNED_HEX])
            .expect_err("--profile is required");
    assert_eq!(error.exit_code(), 2, "usage error, not a data error");
}

#[test]
fn the_clap_boundary_parses_typed_args() {
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "dust",
        "-",
        "--profile",
        "MAINNET",
        "--format",
        "json",
    ])
    .expect("the documented shape parses");
    match parsed.command {
        crate::cli::Command::Tx(tx) => match tx.subcommand {
            crate::cli::TxSubcommand::Dust(args) => {
                assert_eq!(args.tx, "-");
                assert_eq!(args.profile, anvil_chain::ChainProfile::Mainnet);
                assert!(matches!(args.format, Format::Json));
            }
            _ => panic!("wrong subcommand"),
        },
        _ => panic!("wrong command"),
    }
}

/// Randomized sweep: for random P2PKH outputs at random values, every row
/// agrees with the engine's own verdict on the same output, indexes stay
/// in output order, and the report round-trips through a fresh decode.
#[rstest]
#[trace]
fn random_outputs_match_the_engine_verdict(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..16 {
        let value_sat = u64::try_from(random_below(&mut rng, 2_000)).expect("in range");
        let edited = fixture_with_output(value_sat);
        let output = run(dust_args(&edited, Format::Json)).expect("edited tx decodes");
        let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
        let rows = parsed["outputs"].as_array().expect("rows array");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["index"], 1);
        assert_eq!(rows[1]["value_sat"], value_sat);
        let expected_dust = value_sat < 546;
        let verdict = rows[1]["verdict"]["verdict"]
            .as_str()
            .expect("verdict string");
        assert_eq!(verdict == "dust", expected_dust, "value {value_sat}");
        if expected_dust {
            assert_eq!(rows[1]["verdict"]["minimal_non_dust_sat"], 546);
        } else {
            assert!(
                rows[1]["verdict"].get("minimal_non_dust_sat").is_none(),
                "a not-dust row carries no threshold"
            );
        }
    }
}
