//! The regtest integration harness as a test (docs/TEST_PLAN.md section 9).
//!
//! - Gated: runs only when `ANVIL_REGTEST_HARNESS=1` is set (the
//!   backend-contract pattern: real backend, env-var guarded, runs in CI
//!   or on request). Without the variable the test returns silently. The
//!   harness script never sets this variable for anything it runs.
//! - The test executes `demo/regtest/run-regtest.sh` (the single scenario
//!   source of truth) with an artifacts parent of its own, then asserts
//!   the scenario's core results against the captured artifacts:
//!   broadcast accepted, fee/UTXO reports sane, and the replay-analysis
//!   verdicts matching the node's mempool truth. The script performs the
//!   same assertions live; this test re-derives them from the artifacts so
//!   the proof is executable from the Rust side too, with no scenario
//!   logic duplicated.
//! - Why the scenario lives in the script: it needs node-admin RPCs the
//!   typed client deliberately does not carry (generatetoaddress,
//!   signrawtransactionwithkey) and Core's wallet-less signer for the
//!   TEST-ONLY key. The typed client's own surface is exercised in
//!   live_bitcoind.rs.
//! - Requires a compiling tree: the script builds the real binary first
//!   (`cargo build --locked -p anvil-cli`).

#![forbid(unsafe_code)]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

const GATE_ENV: &str = "ANVIL_REGTEST_HARNESS";
const SCRIPT_RELATIVE: &str = "demo/regtest/run-regtest.sh";
/// The pinned TEST-ONLY regtest key's P2WPKH address: P2WPKH of
/// hash160(0313bde2425734a78ce42b4cf256321938c915845d2ddde01b3c767450fb47a74d)
/// under the regtest HRP, via the WIF law pinned by the Coinbin port
/// (docs/TEST_PLAN.md section 1). The key derives deterministically from
/// sha256("bitcoin-anvil regtest harness TEST-ONLY key v1") and never
/// holds real funds.
const TEST_ADDRESS: &str = "bcrt1qhfngaazkaghe67yh99uezer002uydwdjzelp5v";
/// The 50 BTC regtest coinbase subsidy (Core chainparams; halving
/// interval 150, so 101 blocks see no halving).
const SUBSIDY_SATS: f64 = 5_000_000_000.0;
/// TX_A's fee: 5000000000 - 4999900000 sat, confirmed by the node's own
/// mempool entry (0.00100000 BTC).
const TX_A_FEE_BTC: f64 = 0.001;
/// TX_B's fee: 5000000000 - 4999700000 sat, confirmed by the node's own
/// mempool entry (0.00300000 BTC).
const TX_B_FEE_BTC: f64 = 0.003;

#[test]
fn regtest_harness_scenario() {
    if std::env::var_os(GATE_ENV).is_none() {
        // Gated harness test: env var not set, nothing to do.
        return;
    }
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = repo_root.join(SCRIPT_RELATIVE);
    let artifacts_parent =
        std::env::temp_dir().join(format!("anvil-regtest-harness-{}", std::process::id()));

    let output = Command::new(&script)
        .arg(&artifacts_parent)
        .output()
        .expect("the harness script must execute");
    assert!(
        output.status.success(),
        "harness script failed (exit {:?}); stderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let artifacts = artifacts_dir(&artifacts_parent);

    // Node sanity: the profile-vs-chain anchor held against the real node.
    let check = artifact_err(&artifacts, "rpc-check");
    assert_eq!(
        check["chains_match"],
        Value::Bool(true),
        "chain/profile mismatch"
    );
    assert_eq!(check["chain_reported"], "regtest");

    // Determinism: the pinned TEST-ONLY key derived its pinned address.
    let key = artifact_err(&artifacts, "key-inspect");
    assert_eq!(key["addresses"]["p2wpkh"], TEST_ADDRESS);

    // The UTXO report is sane: the exact 50 BTC subsidy, mature, P2WPKH.
    let utxos = artifact_err(&artifacts, "utxos-initial");
    let state = &utxos["utxos"][0]["state"];
    assert_eq!(state["status"], "unspent");
    assert_eq!(state["amount_sats"], SUBSIDY_SATS);
    assert_eq!(state["script_type"], "P2wpkh");
    assert!(
        state["confirmations"]
            .as_u64()
            .expect("confirmations is numeric")
            >= 101,
        "the coinbase is mature"
    );

    // The dry run sent nothing and knew the exact fee.
    let dry = artifact_err(&artifacts, "broadcast-dry");
    assert_eq!(dry["outcome"]["outcome"], "dry_run");
    assert_eq!(dry["fee"]["exact"]["fee_sats"], 100_000.0);
    assert_eq!(dry["inputs"][0]["rbf"], Value::Bool(true));

    // Broadcast accepted: the node's mempool holds TX_A at the exact fee.
    // (The `--yes` CLI step exits 3 on success: the typed client parses
    // Core's txid reply as null, a shipped defect reported upstream. The
    // mempool truth is the oracle here and in the script.)
    let txa = artifact(&artifacts, "mempool-txa");
    assert!(
        txa["error"].is_null(),
        "TX_A was not accepted: {}",
        txa["error"]
    );
    assert_eq!(txa["result"]["fees"]["base"], TX_A_FEE_BTC);
    assert_eq!(txa["result"]["vsize"], 110.0);

    // The replay-analysis verdicts matched the mempool truth: the higher
    // fee replaced (allowed, and the node really evicted TX_A), the lower
    // fee was refused (rejected, both fee rules).
    let rbf_allowed = artifact_out(&artifacts, "rbf-check-b-replaces-a");
    assert_eq!(rbf_allowed["verdict"]["verdict"], "allowed");
    let rbf_rejected = artifact_out(&artifacts, "rbf-check-a-replaces-b");
    assert_eq!(rbf_rejected["verdict"]["verdict"], "rejected");
    let rules: Vec<&str> = rbf_rejected["verdict"]["failures"]
        .as_array()
        .expect("failures list")
        .iter()
        .map(|failure| failure["rule"].as_str().expect("rule name"))
        .collect();
    assert!(
        rules.contains(&"absolute_fee") && rules.contains(&"fee_rate"),
        "both fee rules must fire"
    );
    let evicted = artifact(&artifacts, "mempool-after-replace-txa");
    assert_eq!(
        evicted["error"]["code"], -5.0,
        "TX_A must be evicted by the replacement"
    );
    let txb = artifact(&artifacts, "mempool-after-replace-txb");
    assert!(txb["error"].is_null(), "TX_B must hold the mempool");
    assert_eq!(txb["result"]["fees"]["base"], TX_B_FEE_BTC);

    // The conflicting pair is structurally a replayable pair, on the
    // shared mined outpoint.
    let replay = artifact_out(&artifacts, "replay-check-a-b");
    assert_eq!(replay["verdict"]["verdict"], "replayable_pair");
    assert!(
        !replay["shared_outpoints"][0]
            .as_str()
            .expect("shared outpoint")
            .is_empty()
    );

    // The confirmation count moved: 1 after the confirming block, 2 after
    // the next; the spent outpoint reports absent.
    let conf1 = artifact_err(&artifacts, "utxos-txb-conf-1");
    assert_eq!(conf1["utxos"][0]["state"]["confirmations"], 1.0);
    let spent = artifact_err(&artifacts, "utxos-spent-outpoint");
    assert_eq!(spent["utxos"][0]["state"]["status"], "absent");
    let conf2 = artifact_err(&artifacts, "utxos-txb-conf-2");
    assert_eq!(conf2["utxos"][0]["state"]["confirmations"], 2.0);

    // The mark round: the marked and unmarked spends both confirmed on the
    // SAME chain (the one-chain propagation proof), and the replay-check
    // verdicts saw the marks.
    let marked_verdict = artifact_out(&artifacts, "round2-replay-check");
    assert_eq!(marked_verdict["verdict"]["verdict"], "marked");
    assert_eq!(marked_verdict["verdict"]["coverage"]["other_marks"], 1.0);
    let mempool_both = artifact(&artifacts, "round2-mempool");
    assert_eq!(
        mempool_both["result"]
            .as_array()
            .expect("mempool list")
            .len(),
        2,
        "both spends ride one mempool"
    );
    let unmarked_conf = artifact_err(&artifacts, "round2-utxos-unmarked");
    let marked_conf = artifact_err(&artifacts, "round2-utxos-marked");
    assert_eq!(unmarked_conf["utxos"][0]["state"]["confirmations"], 1.0);
    assert_eq!(marked_conf["utxos"][0]["state"]["confirmations"], 1.0);

    // The canonical 81-byte mark: structurally seen, and confirmed by the
    // pinned node under Core 29+'s relaxed OP_RETURN policy (subversion in
    // manifest.json).
    let canonical_verdict = artifact_out(&artifacts, "round3-replay-check");
    assert_eq!(canonical_verdict["verdict"]["verdict"], "marked");
    assert_eq!(
        canonical_verdict["verdict"]["coverage"]["canonical_marks"],
        1.0
    );
    let canonical_conf = artifact_err(&artifacts, "round3-utxos");
    assert_eq!(canonical_conf["utxos"][0]["state"]["confirmations"], 1.0);

    // The fee report is sane: the typed Insufficient refusal on a
    // statistic-free node (either it or a real rate is acceptable; the
    // artifact pins which one occurred).
    let fee_text =
        std::fs::read_to_string(artifacts.join("rpc-fee.err")).expect("rpc-fee.err exists");
    assert!(
        fee_text.contains("insufficient fee data") || fee_text.contains("sat_per_kvbyte"),
        "neither a typed Insufficient refusal nor a fee rate: {fee_text}"
    );

    let manifest = artifact(&artifacts, "manifest");
    assert!(
        manifest["node_subversion"]
            .as_str()
            .expect("node subversion")
            .starts_with("/Satoshi:")
    );
}

/// The artifacts dir of the run: the single artifacts-* entry under the
/// parent the script was given.
fn artifacts_dir(parent: &std::path::Path) -> PathBuf {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(parent)
        .expect("the artifacts parent exists")
        .map(|entry| entry.expect("readable entry").path())
        .filter(|path| path.is_dir())
        .collect();
    assert_eq!(entries.len(), 1, "exactly one run's artifacts expected");
    entries.pop().expect("one entry")
}

/// The node's raw JSON reply captured as <step>.json.
fn artifact(artifacts: &std::path::Path, step: &str) -> Value {
    let text = std::fs::read_to_string(artifacts.join(format!("{step}.json")))
        .expect("the step artifact exists");
    serde_json::from_str(&text).expect("the artifact is valid JSON")
}

/// The CLI's JSON report captured on stderr as <step>.err.
fn artifact_err(artifacts: &std::path::Path, step: &str) -> Value {
    let text = std::fs::read_to_string(artifacts.join(format!("{step}.err")))
        .expect("the step artifact exists");
    serde_json::from_str(&text).expect("the artifact is valid JSON")
}

/// The CLI's JSON report captured on stdout as <step>.out (the
/// stdout-only commands: rbf-check, replay-check).
fn artifact_out(artifacts: &std::path::Path, step: &str) -> Value {
    let text = std::fs::read_to_string(artifacts.join(format!("{step}.out")))
        .expect("the step artifact exists");
    serde_json::from_str(&text).expect("the artifact is valid JSON")
}
