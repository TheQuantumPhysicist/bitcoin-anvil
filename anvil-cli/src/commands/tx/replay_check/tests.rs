//! Tests for `anvil tx replay-check`: the replay-mark recipe's
//! verification step (marked vs original -> Marked; unmarked pair ->
//! ReplayablePair), the full verdict table, the profile-pair default and
//! echo, exit codes, and the clap boundary. Fixture hex is pinned with the
//! provenance noted in anvil-core's fixtures.rs (Coinbin tests 18/19).

use super::run;
use crate::cli::{Format, ReplayCheckArgs};
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_below, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::hex::{DisplayHex as _, FromHex};
use clap::Parser as _;
use randomness::distributions::{Distribution, StandardUniform};
use rstest::rstest;
use serde_json::Value;

/// Coinbin test.html test 18, unsigned, legacy mainnet (MIT, (c) 2014
/// OutCast3k, pinned commit cda4559; same bytes as anvil-core's fixture).
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant (same outpoint; the pair is replayable:
/// whoever holds one form can rebroadcast the other).
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 19, unsigned, testnet3: a different outpoint, no shared
/// input with test 18.
const COINBIN_TESTNET_UNSIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

fn parse_fixture(hex: &str) -> bitcoin::Transaction {
    let raw = Vec::<u8>::from_hex(hex).expect("fixture hex decodes");
    anvil_core::parse_tx(&raw).expect("fixture parses")
}

/// The recipe's marked candidate: the original unsigned spend with the
/// canonical zero-value 81-byte OP_RETURN mark appended through the
/// anvil-core replay-mark seam.
fn marked_hex() -> String {
    let original = parse_fixture(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = anvil_core::replay_mark(&original, &anvil_core::REPLAY_MARK_DEFAULT_PAYLOAD, &[])
        .expect("the mark appends one output")
        .transaction;
    bitcoin::consensus::serialize(&marked).as_hex().to_string()
}

fn args(tx_a: &str, tx_b: &str, profile: ChainProfile) -> ReplayCheckArgs {
    ReplayCheckArgs {
        tx_a: tx_a.to_owned(),
        tx_b: tx_b.to_owned(),
        profile,
        against_profile: None,
        format: Format::Json,
    }
}

fn human_args(tx_a: &str, tx_b: &str, profile: ChainProfile) -> ReplayCheckArgs {
    ReplayCheckArgs {
        format: Format::Human,
        ..args(tx_a, tx_b, profile)
    }
}

#[test]
fn recipe_round_trip_marked_candidate_against_original() {
    // The recipe's verification step: the original spend against the
    // marked candidate -> Marked with the canonical mark, the shared
    // outpoint listed, the relation "original outputs plus the mark".
    let original = COINBIN_MAINNET_UNSIGNED_HEX;
    let shared = parse_fixture(original).input[0].previous_output.to_string();
    let output =
        run(args(original, &marked_hex(), ChainProfile::Mainnet)).expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    assert!(output.stderr.is_empty());
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "marked");
    assert_eq!(parsed["verdict"]["coverage"]["canonical_marks"], 1);
    assert_eq!(parsed["verdict"]["coverage"]["other_marks"], 0);
    assert_eq!(parsed["outputs_relation"]["relation"], "appended");
    assert_eq!(
        parsed["outputs_relation"]["appended"],
        serde_json::json!(["canonical_mark"])
    );
    assert_eq!(parsed["shared_outpoints"], serde_json::json!([shared]));
    assert_eq!(parsed["first_profile"], "Mainnet");
    assert_eq!(parsed["second_profile"], "Mainnet");

    let human = run(human_args(original, &marked_hex(), ChainProfile::Mainnet))
        .expect("analysis completes");
    assert!(human.stdout.contains("profiles: Mainnet vs Mainnet"));
    assert!(
        human
            .stdout
            .contains("verdict: marked (canonical marks 1, other marks 0)")
    );
    assert!(human.stdout.contains("appended 0: canonical-mark"));
    // The structural-fact honesty note: no replay-protection claim.
    assert!(
        human
            .stdout
            .contains("structural fact only; the chain-restriction effect is unverified")
    );
}

#[test]
fn custom_payload_is_an_other_mark() {
    let original = parse_fixture(COINBIN_MAINNET_UNSIGNED_HEX);
    let marked = anvil_core::replay_mark(&original, b"custom mark", &[])
        .expect("the mark appends one output")
        .transaction;
    let marked_hex = bitcoin::consensus::serialize(&marked).as_hex().to_string();
    let output = run(args(
        COINBIN_MAINNET_UNSIGNED_HEX,
        &marked_hex,
        ChainProfile::Mainnet,
    ))
    .expect("analysis completes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "marked");
    assert_eq!(parsed["verdict"]["coverage"]["canonical_marks"], 0);
    assert_eq!(parsed["verdict"]["coverage"]["other_marks"], 1);
    assert_eq!(
        parsed["outputs_relation"]["appended"],
        serde_json::json!(["other_op_return"])
    );
}

#[test]
fn unmarked_pair_is_replayable() {
    // The signed and unsigned Coinbin variants share the outpoint and
    // outputs and carry no mark: a replayable pair.
    let output = run(args(
        COINBIN_MAINNET_SIGNED_HEX,
        COINBIN_MAINNET_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "replayable_pair");
    assert_eq!(parsed["outputs_relation"]["relation"], "identical");
    assert_eq!(
        parsed["shared_outpoints"].as_array().expect("array").len(),
        1
    );
    let human = run(human_args(
        COINBIN_MAINNET_SIGNED_HEX,
        COINBIN_MAINNET_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("analysis completes");
    assert!(
        human
            .stdout
            .contains("verdict: replayable-pair (shared outpoints, no mark)")
    );
}

#[test]
fn identical_transaction_is_same_tx() {
    let output = run(args(
        COINBIN_MAINNET_UNSIGNED_HEX,
        COINBIN_MAINNET_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "same_tx");
    assert_eq!(parsed["outputs_relation"]["relation"], "identical");
    assert_eq!(
        parsed["shared_outpoints"].as_array().expect("array").len(),
        1
    );
}

#[test]
fn disjoint_inputs_are_distinct() {
    // Coinbin test 18 (mainnet outpoint) against test 19 (testnet3
    // outpoint): no shared outpoint, no replay relationship.
    let output = run(args(
        COINBIN_MAINNET_UNSIGNED_HEX,
        COINBIN_TESTNET_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "distinct");
    assert_eq!(parsed["shared_outpoints"], serde_json::json!([]));
    let human = run(human_args(
        COINBIN_MAINNET_UNSIGNED_HEX,
        COINBIN_TESTNET_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("analysis completes");
    assert!(
        human
            .stdout
            .contains("verdict: distinct (no shared outpoint)")
    );
}

#[test]
fn against_profile_defaults_to_the_bitcoin_counterpart_and_echoes_the_pair() {
    // No --against-profile: the default is Mainnet (the Bitcoin
    // counterpart of every current profile), and the chosen pair is
    // echoed -- never guessed silently.
    let output = run(args(
        COINBIN_MAINNET_UNSIGNED_HEX,
        &marked_hex(),
        ChainProfile::Regtest,
    ))
    .expect("analysis completes");
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["first_profile"], "Regtest");
    assert_eq!(parsed["second_profile"], "Mainnet");

    // An explicit --against-profile overrides the default and is echoed.
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "replay-check",
        "abcd",
        "ef01",
        "--profile",
        "regtest",
        "--against-profile",
        "testnet3",
    ])
    .expect("parses");
    let crate::cli::Command::Tx(tx) = parsed.command else {
        panic!("wrong command");
    };
    let crate::cli::TxSubcommand::ReplayCheck(run_args) = tx.subcommand else {
        panic!("wrong subcommand");
    };
    assert_eq!(run_args.profile, ChainProfile::Regtest);
    assert_eq!(run_args.against_profile, Some(ChainProfile::Testnet3));
}

#[test]
fn both_stdin_operands_are_refused() {
    let error = run(args("-", "-", ChainProfile::Mainnet)).expect_err("two `-` operands must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[rstest::rstest]
#[case::tx_a_not_hex(&["zz", "abcd", "--profile", "mainnet"])]
#[case::tx_b_truncated(&["abcd", "01000000", "--profile", "mainnet"])]
fn malformed_input_is_data_error(#[case] argv: &[&str]) {
    let parsed = crate::cli::Cli::try_parse_from(
        std::iter::once("anvil")
            .chain(std::iter::once("tx"))
            .chain(std::iter::once("replay-check").chain(argv.iter().copied())),
    )
    .expect("shape parses; the contents are the failure");
    let crate::cli::Command::Tx(tx) = parsed.command else {
        panic!("wrong command");
    };
    let crate::cli::TxSubcommand::ReplayCheck(run_args) = tx.subcommand else {
        panic!("wrong subcommand");
    };
    let error = run(run_args).expect_err("malformed input must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[rstest::rstest]
#[case::missing_profiles(&["anvil", "tx", "replay-check", "abcd", "ef01"])]
#[case::missing_operand(&["anvil", "tx", "replay-check", "abcd", "--profile", "mainnet"])]
#[case::unknown_profile(&["anvil", "tx", "replay-check", "abcd", "ef01", "--profile", "fakenet"])]
#[case::unknown_against(&[
    "anvil",
    "tx",
    "replay-check",
    "abcd",
    "ef01",
    "--profile",
    "mainnet",
    "--against-profile",
    "fakenet"
])]
fn usage_errors_exit_with_code_two(#[case] argv: &[&str]) {
    let error = crate::cli::Cli::try_parse_from(argv.iter().copied()).expect_err("usage error");
    assert_eq!(error.exit_code(), 2);
}

/// Randomized malformed input: arbitrary byte strings never reach an
/// analysis; they are data errors (3), never a verdict or a panic.
#[rstest]
#[trace]
fn randomized_garbage_is_data_error(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..8 {
        let len = 4 + random_below(&mut rng, 40);
        let bytes: Vec<u8> = (0..len).map(|_| StandardUniform.sample(&mut rng)).collect();
        let error = run(args(
            &bytes.as_hex().to_string(),
            COINBIN_MAINNET_UNSIGNED_HEX,
            ChainProfile::Mainnet,
        ))
        .expect_err("random bytes must fail to parse");
        assert!(matches!(error, CliError::Data(_)));
    }
}
