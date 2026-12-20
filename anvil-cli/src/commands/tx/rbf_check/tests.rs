//! Tests for `anvil tx rbf-check`: the BIP 125 verdict rendering (every
//! rule failure's evidence reaches both channels), the fee-coverage
//! boundary (undecidable, never guessed), exit codes, and the clap
//! boundary. Fixture hex is pinned with the provenance noted in
//! anvil-core's fixtures.rs (Coinbin test 18, MIT (c) 2014 OutCast3k).

use super::run;
use crate::cli::{Format, RbfCheckArgs};
use crate::error::CliError;
use crate::output::EXIT_OK;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::hex::{DisplayHex as _, FromHex};
use bitcoin::{Amount, OutPoint, Sequence, TxIn, Witness};
use clap::Parser as _;
use randomness::distributions::{Distribution, StandardUniform};
use rstest::rstest;
use serde_json::Value;

/// Coinbin test.html test 18, unsigned, legacy mainnet (MIT, (c) 2014
/// OutCast3k, pinned commit cda4559; same bytes as anvil-core's fixture).
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant (scriptSig carries the ECDSA signature).
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// The Coinbin signed fixture's single input is funded by a 199,900,000 sat
/// output (anvil-core fee tests): fee = 100,000,000 sat over 223 vbytes.
const REPLACED_FEE_SATS: u64 = 100_000_000;
const CANDIDATE_VSIZE: u64 = 223;

fn parse_fixture(hex: &str) -> bitcoin::Transaction {
    let raw = Vec::<u8>::from_hex(hex).expect("fixture hex decodes");
    anvil_core::parse_tx(&raw).expect("fixture parses")
}

/// Serializes a transaction back to the hex an argument carries.
fn to_hex(tx: &bitcoin::Transaction) -> String {
    bitcoin::consensus::serialize(tx).as_hex().to_string()
}

/// One `TXID:VOUT:SATS` spec from a fixture's own input outpoint, so no
/// hand-reversed txid can drift from the bytes.
fn prevout_spec(tx_hex: &str, input_index: usize, sats: u64) -> String {
    let tx = parse_fixture(tx_hex);
    let outpoint = tx.input[input_index].previous_output;
    format!("{}:{}:{}", outpoint.txid, outpoint.vout, sats)
}

/// The Coinbin fixture with input 0 set to the reserved explicit RBF signal
/// (0xfffffffd), built through the anvil-core edit seam.
fn signaled_fixture_hex() -> String {
    let tx = parse_fixture(COINBIN_MAINNET_SIGNED_HEX);
    let edited = anvil_core::set_sequence(&tx, 0, Sequence::from_consensus(0xFFFF_FFFD), &[])
        .expect("valid edit");
    to_hex(&edited.transaction)
}

/// The signaled fixture with output 0 lowered by `reduction` satoshis: the
/// same inputs, a strictly higher fee.
fn bumped_fixture_hex(reduction: u64) -> String {
    let tx = parse_fixture(&signaled_fixture_hex());
    let output = &tx.output[0];
    let bumped = anvil_core::replace_output(
        &tx,
        0,
        bitcoin::TxOut {
            value: Amount::from_sat(output.value.to_sat() - reduction),
            script_pubkey: output.script_pubkey.clone(),
        },
        &[],
    )
    .expect("valid edit");
    to_hex(&bumped.transaction)
}

fn args(candidate: &str, replaced: &[String], prevout: Vec<String>) -> RbfCheckArgs {
    RbfCheckArgs {
        candidate_tx: candidate.to_owned(),
        replaced: replaced.to_vec(),
        profile: anvil_chain::ChainProfile::Mainnet,
        incremental_relay: 1,
        prevout,
        confirmed: Vec::new(),
        format: Format::Json,
    }
}

fn human_args(candidate: &str, replaced: &[String], prevout: Vec<String>) -> RbfCheckArgs {
    RbfCheckArgs {
        format: Format::Human,
        ..args(candidate, replaced, prevout)
    }
}

#[test]
fn allowed_replacement_renders_allowed_verdict_with_exit_zero() {
    // Signaled replaced tx, candidate pays 1000 sat more: above the
    // replaced fee AND the 1 sat/vbyte bandwidth rule (223 vbytes).
    let candidate = bumped_fixture_hex(1000);
    let output = run(args(
        &candidate,
        &[signaled_fixture_hex()],
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    assert!(output.stderr.is_empty());
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "allowed");
    assert_eq!(parsed["profile"], "Mainnet");
    assert_eq!(parsed["incremental_relay_sat_per_vbyte"], 1);
    // The event rows carry the engine's facts and the exact fees.
    assert_eq!(
        parsed["candidate"]["fee"]["exact"]["fee_sats"],
        100_001_000u64
    );
    assert_eq!(parsed["candidate"]["vsize"], CANDIDATE_VSIZE);
    assert_eq!(
        parsed["replaced"][0]["fee"]["exact"]["fee_sats"],
        REPLACED_FEE_SATS
    );
    let human = run(human_args(
        &candidate,
        &[signaled_fixture_hex()],
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert!(human.stdout.contains("verdict: allowed"));
}

#[test]
fn equal_fee_fails_absolute_fee_and_fee_rate_with_exact_evidence() {
    // Candidate identical to the replaced tx: fee not strictly higher
    // (minimum +1 sat) and bandwidth uncovered (minimum + relay * vsize).
    let replaced = signaled_fixture_hex();
    let output = run(args(
        &replaced,
        std::slice::from_ref(&replaced),
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "rejected");
    let failures = parsed["verdict"]["failures"].as_array().expect("array");
    assert_eq!(failures.len(), 2, "rule order: absolute fee, then fee rate");
    assert_eq!(failures[0]["rule"], "absolute_fee");
    assert_eq!(failures[0]["candidate_fee_sat"], REPLACED_FEE_SATS);
    assert_eq!(failures[0]["minimum_fee_sat"], REPLACED_FEE_SATS + 1);
    assert_eq!(failures[1]["rule"], "fee_rate");
    assert_eq!(
        failures[1]["minimum_fee_sat"],
        REPLACED_FEE_SATS + CANDIDATE_VSIZE
    );
    let human = run(human_args(
        &replaced,
        std::slice::from_ref(&replaced),
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert!(human.stdout.contains("verdict: rejected"));
    assert!(human.stdout.contains(&format!(
        "failure: absolute_fee (candidate {REPLACED_FEE_SATS} sat, minimum {} sat)",
        REPLACED_FEE_SATS + 1
    )));
    assert!(human.stdout.contains(&format!(
        "failure: fee_rate (candidate {REPLACED_FEE_SATS} sat, minimum {} sat)",
        REPLACED_FEE_SATS + CANDIDATE_VSIZE
    )));
}

#[test]
fn unsignaled_replaced_transaction_names_its_txid() {
    // The plain Coinbin fixture ends in sequence 0xffffffff (final): the
    // replacement is refused because the replaced transaction never
    // signaled replaceability.
    let candidate = bumped_fixture_hex(1000);
    let replaced_hex = COINBIN_MAINNET_SIGNED_HEX.to_owned();
    let replaced_txid = parse_fixture(&replaced_hex).compute_txid().to_string();
    let output = run(args(
        &candidate,
        std::slice::from_ref(&replaced_hex),
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(
        parsed["verdict"]["failures"][0]["rule"],
        "replaced_tx_not_signaled"
    );
    assert_eq!(
        parsed["verdict"]["failures"][0]["txids"],
        serde_json::json!([replaced_txid])
    );
}

#[test]
fn no_replaced_renders_the_no_conflicts_failure() {
    // No --replaced flag: the candidate replaces nothing, which the report
    // states as the BIP 125 conflicts failure (exit 0, an analysis
    // verdict).
    let candidate = COINBIN_MAINNET_UNSIGNED_HEX.to_owned();
    let output = run(args(
        &candidate,
        &[],
        vec![prevout_spec(COINBIN_MAINNET_UNSIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "rejected");
    assert_eq!(parsed["verdict"]["failures"][0]["rule"], "no_conflicts");
}

#[test]
fn one_hundred_one_replaced_transactions_exceed_the_bound() {
    // 101 copies of one signaling tx: the anti-DoS bound fires with its
    // evidence; the fee rules also fail (one shared prevout row covers the
    // whole event).
    let replaced = signaled_fixture_hex();
    let replaced_set: Vec<String> = std::iter::repeat_n(replaced.clone(), 101).collect();
    let output = run(args(
        &bumped_fixture_hex(1000),
        &replaced_set,
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    let rules: Vec<&str> = parsed["verdict"]["failures"]
        .as_array()
        .expect("array")
        .iter()
        .map(|failure| failure["rule"].as_str().expect("rule tag"))
        .collect();
    assert!(rules.contains(&"conflict_count"));
    let conflict = parsed["verdict"]["failures"]
        .as_array()
        .expect("array")
        .iter()
        .find(|failure| failure["rule"] == "conflict_count")
        .expect("conflict count failure present");
    assert_eq!(conflict["count"], 101);
    assert_eq!(conflict["max"], 100);
}

#[test]
fn unconfirmed_new_input_is_reported_with_its_outpoint() {
    // The candidate adds a second input that no replaced tx spends and
    // --confirmed does not name: the rule lists the outpoint.
    let base = parse_fixture(&signaled_fixture_hex());
    let new_outpoint = OutPoint::new(base.compute_txid(), 9);
    let candidate = anvil_core::add_input(
        &base,
        TxIn {
            previous_output: new_outpoint,
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        },
        &[],
    )
    .expect("valid edit")
    .transaction;
    let candidate_hex = to_hex(&candidate);
    // Prevout rows cover BOTH inputs, so the fee is decidable and the
    // rejection is the input rule alone.
    let prevouts = vec![
        prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000),
        format!("{}:{}:{}", new_outpoint.txid, new_outpoint.vout, 50_000),
    ];
    let output = run(args(
        &candidate_hex,
        &[signaled_fixture_hex()],
        prevouts.clone(),
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(
        parsed["verdict"]["failures"][0]["rule"],
        "new_unconfirmed_inputs"
    );
    assert_eq!(
        parsed["verdict"]["failures"][0]["outpoints"],
        serde_json::json!([new_outpoint.to_string()])
    );
    // Naming the outpoint as confirmed turns the verdict around: the fee
    // (raised by the extra input's value) dominates the replaced fee.
    let mut allowed_args = args(&candidate_hex, &[signaled_fixture_hex()], prevouts);
    allowed_args.confirmed = vec![new_outpoint.to_string()];
    let allowed = run(allowed_args).expect("analysis completes");
    let parsed: Value = serde_json::from_str(&allowed.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "allowed");
}

#[test]
fn unknown_fee_renders_undecidable_with_the_missing_outpoints() {
    // No prevout rows: every fee in the event is unknown, so the verdict
    // is the undecidable state naming the shared outpoint once (deduped),
    // and no failure is invented. Exit 0: an analysis state, not an error.
    let replaced = signaled_fixture_hex();
    let outpoint = parse_fixture(COINBIN_MAINNET_SIGNED_HEX).input[0].previous_output;
    let output = run(args(&replaced, std::slice::from_ref(&replaced), Vec::new()))
        .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "fee_undecidable");
    assert_eq!(
        parsed["verdict"]["missing_prevouts"],
        serde_json::json!([outpoint.to_string()])
    );
    let human = run(human_args(
        &replaced,
        std::slice::from_ref(&replaced),
        Vec::new(),
    ))
    .expect("analysis completes");
    assert!(human.stdout.contains("verdict: fee undecidable"));
    assert!(
        human
            .stdout
            .contains(&format!("missing prevout: {outpoint}"))
    );
}

#[test]
fn partially_covered_event_names_the_uncovered_outpoint() {
    // The candidate adds a second input whose prevout value is not
    // supplied: its fee is unknown, so the whole event is undecidable even
    // though the replaced tx is fully covered.
    let base = parse_fixture(&signaled_fixture_hex());
    let new_outpoint = OutPoint::new(base.compute_txid(), 9);
    let candidate = anvil_core::add_input(
        &base,
        TxIn {
            previous_output: new_outpoint,
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        },
        &[],
    )
    .expect("valid edit")
    .transaction;
    let candidate_hex = to_hex(&candidate);
    let replaced = signaled_fixture_hex();
    let output = run(args(
        &candidate_hex,
        &[replaced],
        vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
    ))
    .expect("analysis completes");
    assert_eq!(output.exit_code, EXIT_OK);
    let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
    assert_eq!(parsed["verdict"]["verdict"], "fee_undecidable");
    assert_eq!(
        parsed["verdict"]["missing_prevouts"],
        serde_json::json!([new_outpoint.to_string()])
    );
    // The covered shared input keeps its exact fee row; the uncovered one
    // reports its missing count.
    assert_eq!(parsed["candidate"]["fee"]["unknown"]["missing_count"], 1);
    assert_eq!(
        parsed["replaced"][0]["fee"]["exact"]["fee_sats"],
        REPLACED_FEE_SATS
    );
}

/// Malformed operands through the real clap boundary: a bad candidate, a
/// bad replaced tx, a bad prevout spec, and a bad confirmed spec are all
/// data errors (3), never verdicts or panics.
#[rstest::rstest]
#[case::candidate_not_hex(&["zz", "--profile", "mainnet"])]
#[case::candidate_truncated(&["01000000", "--profile", "mainnet"])]
#[case::replaced_not_hex(&[
    COINBIN_MAINNET_SIGNED_HEX,
    "--replaced",
    "zz",
    "--profile",
    "mainnet"
])]
#[case::prevout_bad_spec(&[
    COINBIN_MAINNET_SIGNED_HEX,
    "--profile",
    "mainnet",
    "--prevout",
    "beef"
])]
#[case::confirmed_bad_spec(&[
    COINBIN_MAINNET_SIGNED_HEX,
    "--profile",
    "mainnet",
    "--confirmed",
    "nocolon"
])]
fn malformed_input_is_data_error(#[case] argv: &[&str]) {
    let parsed = crate::cli::Cli::try_parse_from(
        std::iter::once("anvil")
            .chain(std::iter::once("tx"))
            .chain(std::iter::once("rbf-check").chain(argv.iter().copied())),
    )
    .expect("shape parses; the contents are the failure");
    let crate::cli::Command::Tx(tx) = parsed.command else {
        panic!("wrong command");
    };
    let crate::cli::TxSubcommand::RbfCheck(run_args) = tx.subcommand else {
        panic!("wrong subcommand");
    };
    let error = run(run_args).expect_err("malformed input must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[rstest::rstest]
#[case::missing_profile(&["anvil", "tx", "rbf-check", "abcd"])]
#[case::unknown_profile(&["anvil", "tx", "rbf-check", "abcd", "--profile", "fakenet"])]
#[case::missing_candidate(&["anvil", "tx", "rbf-check", "--profile", "mainnet"])]
fn usage_errors_exit_with_code_two(#[case] argv: &[&str]) {
    let error = crate::cli::Cli::try_parse_from(argv.iter().copied()).expect_err("usage error");
    assert_eq!(error.exit_code(), 2);
}

#[test]
fn incremental_relay_defaults_to_core_value_and_parses() {
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "rbf-check",
        "abcd",
        "--profile",
        "mainnet",
    ])
    .expect("parses without the flag");
    let crate::cli::Command::Tx(tx) = parsed.command else {
        panic!("wrong command");
    };
    let crate::cli::TxSubcommand::RbfCheck(args) = tx.subcommand else {
        panic!("wrong subcommand");
    };
    assert_eq!(
        args.incremental_relay,
        anvil_analysis::DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE
    );
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "rbf-check",
        "abcd",
        "--profile",
        "mainnet",
        "--incremental-relay",
        "5",
    ])
    .expect("parses with the flag");
    let crate::cli::Command::Tx(tx) = parsed.command else {
        panic!("wrong command");
    };
    let crate::cli::TxSubcommand::RbfCheck(args) = tx.subcommand else {
        panic!("wrong subcommand");
    };
    assert_eq!(args.incremental_relay, 5);
}

/// Randomized fee bumps: every strictly-higher fee above the bandwidth
/// minimum stays allowed, whatever the reduction within the bounded range.
#[rstest]
#[trace]
fn randomized_fee_bumps_stay_allowed(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..8 {
        // The bumped tx needs +1 sat over the replaced fee plus the
        // 1 sat/vbyte bandwidth (223 vbytes): reductions 224..=10_000 all
        // qualify.
        let reduction = u64::try_from(224 + random_below(&mut rng, 9_777)).expect("in range");
        let candidate = bumped_fixture_hex(reduction);
        let output = run(args(
            &candidate,
            &[signaled_fixture_hex()],
            vec![prevout_spec(COINBIN_MAINNET_SIGNED_HEX, 0, 199_900_000)],
        ))
        .expect("analysis completes");
        let parsed: Value = serde_json::from_str(&output.stdout).expect("valid JSON");
        assert_eq!(
            parsed["verdict"]["verdict"], "allowed",
            "reduction {reduction}"
        );
        assert_eq!(
            parsed["candidate"]["fee"]["exact"]["fee_sats"],
            REPLACED_FEE_SATS + reduction
        );
    }
}

/// Randomized malformed input: arbitrary byte strings never parse into an
/// analysis; they are data errors (3), never a verdict or a panic.
#[rstest]
#[trace]
fn randomized_garbage_is_data_error(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..8 {
        let len = 4 + random_below(&mut rng, 40);
        let bytes: Vec<u8> = (0..len).map(|_| StandardUniform.sample(&mut rng)).collect();
        let error = run(args(&bytes.as_hex().to_string(), &[], Vec::new()))
            .expect_err("random bytes must fail to parse");
        assert!(matches!(error, CliError::Data(_)));
    }
}
