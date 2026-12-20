//! Tests for `anvil tx cpfp`: the package effective-rate view, the exact
//! lift requirement (both boundary directions), the unknown-fee state,
//! exit codes, and the clap boundary. Fixture hex is pinned with the
//! provenance noted in anvil-core's fixtures.rs (Coinbin test 18; BIP 143).

use super::run;
use crate::cli::{CpfpArgs, Format};
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::hex::FromHex;
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;

/// Coinbin test.html test 18, unsigned, legacy mainnet (MIT, (c) 2014
/// OutCast3k, pinned commit cda4559; same bytes as anvil-core's fixture).
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant (scriptSig carries the ECDSA signature).
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// BIP 143 native P2WPKH unsigned transaction: 2 inputs over outpoints the
/// Coinbin fixture does not touch.
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

fn parse_fixture(hex: &str) -> bitcoin::Transaction {
    let raw = Vec::<u8>::from_hex(hex).expect("fixture hex decodes");
    anvil_core::parse_tx(&raw).expect("fixture parses")
}

/// One `TXID:VOUT:SATS` spec from a fixture's own input outpoint, so no
/// hand-reversed txid can drift from the bytes.
fn prevout_spec(tx_hex: &str, input_index: usize, sats: u64) -> String {
    let tx = parse_fixture(tx_hex);
    let outpoint = tx.input[input_index].previous_output;
    format!("{}:{}:{}", outpoint.txid, outpoint.vout, sats)
}

fn args(child: &str, parents: &[String], target: u64, prevout: Vec<String>) -> CpfpArgs {
    CpfpArgs {
        child_tx: child.to_owned(),
        parents: parents.to_vec(),
        target,
        profile: anvil_chain::ChainProfile::Mainnet,
        prevout,
        format: Format::Json,
    }
}

fn human_args(child: &str, parents: &[String], target: u64, prevout: Vec<String>) -> CpfpArgs {
    CpfpArgs {
        format: Format::Human,
        ..args(child, parents, target, prevout)
    }
}

/// The package both fixtures share: one Coinbin prevout row covers child
/// AND parent (they spend the same outpoint), 100,000,000 sat each; the
/// pooled fee is 200,000,000 sat over the pooled engine vsize.
fn covered_package_args(target: u64) -> CpfpArgs {
    args(
        COINBIN_MAINNET_SIGNED_HEX,
        &[COINBIN_MAINNET_UNSIGNED_HEX.to_owned()],
        target,
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    )
}

/// The pooled package facts, from the engine itself (the provenance the
/// report's numbers are checked against): two Coinbin members, each funded
/// by the 199,900,000 sat prevout and paying 100,000,000 sat fee.
fn package_facts() -> (u64, u64) {
    let child = parse_fixture(COINBIN_MAINNET_SIGNED_HEX);
    let parent = parse_fixture(COINBIN_MAINNET_UNSIGNED_HEX);
    let fee_sats = 2 * 100_000_000u64;
    let vsize = u64::try_from(child.vsize()).expect("vsize fits u64")
        + u64::try_from(parent.vsize()).expect("vsize fits u64");
    (fee_sats, vsize)
}

#[test]
fn analyzed_package_reports_exact_rate_and_lift_boundary() {
    // Target at the floor rate: required = floor * vsize <= pooled fee, so
    // the package is already at target.
    let (fee_sats, vsize) = package_facts();
    let floor = fee_sats / vsize;
    let output = run(covered_package_args(floor)).expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    assert!(output.stderr.is_empty());
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "analyzed");
    assert_eq!(
        parsed["verdict"]["effective_fee_rate"]["fee_sats"],
        fee_sats
    );
    assert_eq!(parsed["verdict"]["effective_fee_rate"]["vsize"], vsize);
    assert_eq!(
        parsed["verdict"]["effective_fee_rate"]["sat_per_vbyte_floor"],
        floor
    );
    assert_eq!(parsed["verdict"]["lift"]["lift"], "already_at_target");
    // The member rows carry the engine's vsize and the exact fees.
    assert_eq!(parsed["child"]["fee"]["exact"]["fee_sats"], 100_000_000u64);
    assert_eq!(
        parsed["parents"][0]["fee"]["exact"]["fee_sats"],
        100_000_000u64
    );

    // One sat/vbyte above the floor crosses the boundary: the lift is the
    // exact missing amount (target * vsize - fee), never a rounding.
    let above = floor + 1;
    let required = above * vsize - fee_sats;
    let output = run(covered_package_args(above)).expect("analysis completes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["lift"]["lift"], "requires");
    assert_eq!(parsed["verdict"]["lift"]["additional_fee_sat"], required);

    let human = run(human_args(
        COINBIN_MAINNET_SIGNED_HEX,
        &[COINBIN_MAINNET_UNSIGNED_HEX.to_owned()],
        above,
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert!(
        human
            .stdout
            .contains(&format!("lift: requires {required} more sat"))
    );
    assert!(human.stdout.contains(&format!(
        "effective fee rate: {fee_sats} sat over {vsize} vbytes ({floor} sat/vbyte floor)"
    )));
}

#[test]
fn fee_unknown_names_the_missing_outpoints() {
    // The child's prevout is covered, the BIP 143 parent's two are not:
    // the package rate and lift are undecided, the missing outpoints are
    // named, nothing is fabricated. Exit 0: an analysis state.
    let parent = parse_fixture(BIP143_P2WPKH_UNSIGNED_HEX);
    let mut missing: Vec<String> = parent
        .input
        .iter()
        .map(|input| input.previous_output.to_string())
        .collect();
    // The report names the missing outpoints sorted (the same outpoint set
    // the library sees).
    missing.sort();
    let prevouts = vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)];
    let output = run(args(
        COINBIN_MAINNET_SIGNED_HEX,
        &[BIP143_P2WPKH_UNSIGNED_HEX.to_owned()],
        1,
        prevouts.clone(),
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "fee_unknown");
    assert_eq!(
        parsed["verdict"]["missing_prevouts"],
        serde_json::json!(missing)
    );
    let human = run(human_args(
        COINBIN_MAINNET_SIGNED_HEX,
        &[BIP143_P2WPKH_UNSIGNED_HEX.to_owned()],
        1,
        prevouts,
    ))
    .expect("analysis completes");
    assert!(human.stdout.contains("verdict: fee unknown"));
    for outpoint in &missing {
        assert!(
            human
                .stdout
                .contains(&format!("missing prevout: {outpoint}"))
        );
    }
}

/// Malformed operands through the real clap boundary: a bad child, a bad
/// parent, and a bad prevout spec are all data errors (3), never verdicts
/// or panics.
#[rstest::rstest]
#[case::child_not_hex(&["zz", "--parent", "abcd", "--target", "1", "--profile", "mainnet"])]
#[case::child_truncated(&[
    "01000000",
    "--parent",
    "abcd",
    "--target",
    "1",
    "--profile",
    "mainnet"
])]
#[case::parent_not_hex(&[
    COINBIN_MAINNET_SIGNED_HEX,
    "--parent",
    "zz",
    "--target",
    "1",
    "--profile",
    "mainnet"
])]
#[case::prevout_bad_spec(&[
    COINBIN_MAINNET_SIGNED_HEX,
    "--parent",
    COINBIN_MAINNET_UNSIGNED_HEX,
    "--target",
    "1",
    "--profile",
    "mainnet",
    "--prevout",
    "beef"
])]
fn malformed_input_is_data_error(#[case] argv: &[&str]) {
    let parsed = crate::cli::Cli::try_parse_from(
        std::iter::once("anvil")
            .chain(std::iter::once("tx"))
            .chain(std::iter::once("cpfp").chain(argv.iter().copied())),
    )
    .expect("shape parses; the contents are the failure");
    let crate::cli::Command::Tx(tx) = parsed.command else {
        panic!("wrong command");
    };
    let crate::cli::TxSubcommand::Cpfp(run_args) = tx.subcommand else {
        panic!("wrong subcommand");
    };
    let error = run(run_args).expect_err("malformed input must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[rstest::rstest]
#[case::missing_child(&["anvil", "tx", "cpfp", "--parent", "abcd", "--target", "1", "--profile", "mainnet"])]
#[case::missing_parent(&["anvil", "tx", "cpfp", "abcd", "--target", "1", "--profile", "mainnet"])]
#[case::missing_target(&["anvil", "tx", "cpfp", "abcd", "--parent", "abcd", "--profile", "mainnet"])]
#[case::missing_profile(&["anvil", "tx", "cpfp", "abcd", "--parent", "abcd", "--target", "1"])]
#[case::unknown_profile(&["anvil", "tx", "cpfp", "abcd", "--parent", "abcd", "--target", "1", "--profile", "fakenet"])]
fn usage_errors_exit_with_code_two(#[case] argv: &[&str]) {
    let error = crate::cli::Cli::try_parse_from(argv.iter().copied()).expect_err("usage error");
    assert_eq!(error.exit_code(), 2);
}

/// Randomized targets: the rendered lift is exactly the library's
/// `lift_requirement` over the same package, whatever the target.
#[rstest]
#[trace]
fn randomized_targets_match_the_library_lift(random_seed: u64) {
    use anvil_analysis::{Package, PackageTx};
    use core::num::NonZeroU64;

    let mut rng = rng_from(random_seed);
    let child = parse_fixture(COINBIN_MAINNET_SIGNED_HEX);
    let parent = parse_fixture(COINBIN_MAINNET_UNSIGNED_HEX);
    let child_vsize = u64::try_from(child.vsize()).expect("vsize fits u64");
    let parent_vsize = u64::try_from(parent.vsize()).expect("vsize fits u64");
    let package = Package::ChildPaysParents {
        child: PackageTx {
            fee: bitcoin::Amount::from_sat(100_000_000),
            vsize: NonZeroU64::new(child_vsize).expect("positive vsize"),
        },
        parents: vec![PackageTx {
            fee: bitcoin::Amount::from_sat(100_000_000),
            vsize: NonZeroU64::new(parent_vsize).expect("positive vsize"),
        }],
    };
    for _ in 0..8 {
        let target = 1 + u64::try_from(random_below(&mut rng, 1_000_000)).expect("in range");
        let output = run(covered_package_args(target)).expect("analysis completes");
        let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
        match anvil_analysis::lift_requirement(&package, target).expect("valid package") {
            anvil_analysis::LiftRequirement::AlreadyAtTarget => {
                assert_eq!(parsed["verdict"]["lift"]["lift"], "already_at_target");
            }
            anvil_analysis::LiftRequirement::Requires { additional_fee_sat } => {
                assert_eq!(parsed["verdict"]["lift"]["lift"], "requires");
                assert_eq!(
                    parsed["verdict"]["lift"]["additional_fee_sat"],
                    u64::try_from(additional_fee_sat).expect("exact money fits u64")
                );
            }
        }
    }
}
