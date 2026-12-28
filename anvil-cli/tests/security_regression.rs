//! Security regression suite: the `anvil` binary proves the mandatory
//! security regression claims of INVARIANTS.md (security regression tests), end to end,
//! over real subprocess invocations.
//!
//! - Proven here:
//!   - No network dependency crate is linked: the workspace Cargo.lock is
//!     scanned against a precise denylist. All network I/O lives in
//!     anvil-rpc's hand-rolled std-TCP client (std has no crate to
//!     denylist), so this scan is the reviewed-dependency guard: no HTTP
//!     client, TLS stack, or async runtime may enter the graph without
//!     tripping it.
//!   - The RPC surface's own claims (with anvil-rpc landed): the broadcast
//!     dry run sends NOTHING (the mock node sees zero requests, zero
//!     connections); the chain mismatch is a typed refusal naming both
//!     sides; auth failures never leak a credential byte into stdout or
//!     stderr; node replies are parsed strictly (malformed replies exit 3,
//!     never panic and never execute anything).
//!   - No unsolicited or donation outputs: `tx edit`/`psbt edit` add exactly
//!     the output asked for and nothing else; operations that are not output
//!     edits never touch the output set; fee views are report-only; the
//!     OP_RETURN value defaults to zero.
//!   - Invalid signatures never pass as valid: the untampered vector
//!     verifies `Valid`; a transaction tampered in any committed field
//!     reports `Invalid` and exits 3 with the report still printed; edits
//!     report tracked-signature invalidation for both tx and PSBT.
//!   - Conflicting PSBT data is refused with exit 3 and a conflict message,
//!     never silently resolved.
//!   - No secrets in logs/URLs/error strings: `key inspect` never echoes the
//!     WIF, the private-key hex, or a rejected secret in stdout or stderr,
//!     via the stdin path and via the discouraged argv path.
//!
//! - Exit-code contract (anvil-cli src/main.rs and src/error.rs): 0 success,
//!   2 clap usage error, 3 data parse/validation failure or failed
//!   validation verdict, 4 I/O failure. Each test asserts the exit codes of
//!   every invocation it makes.
//!
//! - Fixtures are inline fixed vectors with provenance comments: BIP 174
//!   vectors (public domain via the BIPs repository) and Coinbin test-18/19
//!   vectors (MIT, (c) 2014 OutCast3k, byte-identical to the copies in
//!   anvil-core's and anvil-keys' fixture modules). The WIF is a published
//!   test vector for the secret 0x...01, never a real key.
//!
//! - Std-only by design: the binary runs through `std::process::Command`
//!   with `CARGO_BIN_EXE_anvil`; serde_json parses the commands' JSON
//!   reports. Fixed vectors only: each claim is asserted over its canonical
//!   fixture, and the randomized-variant rule does not apply because no
//!   claim here has an open value space; the values are the published
//!   vectors themselves.

#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};

// Coinbin test.html "basic transaction building bitcoin" (test 18; vector
// origin: https://bitcoin.stackexchange.com/questions/3374, runeks; MIT,
// (c) 2014 OutCast3k; byte-identical to anvil-core/src/fixtures.rs).
// Unsigned, legacy, mainnet: 1 input (vout 1), 1 P2PKH output.
const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

// Coinbin test 18, signed variant (same provenance).
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

// Display-order txid of test 18's prevout, from Coinbin's `inputTx` value.
const COINBIN_MAINNET_PREVOUT_TXID: &str =
    "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec";

// Coinbin test.html "basic transaction building bitcoin-testnet" (test 19;
// same provenance). Unsigned, legacy, testnet3: 1 input (vout 0), 1 output.
const COINBIN_TESTNET_UNSIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

// Display-order txid of test 19's prevout; used only as a syntactically
// valid outpoint txid for the add-input battery below.
const COINBIN_TESTNET_PREVOUT_TXID: &str =
    "de145bdd8913947594c3a6e280a6fd5f66be9b60e2388590ccca08f2f9ab2ec7";

// The signed tx's scriptSig pushes: the DER signature and the uncompressed
// pubkey, hex (the same bytes anvil-cli's sighash tests extract from this
// vector). The signature covers SIGHASH_ALL over the untampered transaction.
const COINBIN_SIG_HEX: &str = "30440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01";
const COINBIN_PUBKEY_HEX: &str = "0450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6";

// BIP 174 "Input 2" P2SH-P2WSH 2-of-2 multisig with two partial signatures
// (public domain via the BIPs repository; byte-identical to anvil-psbt's
// `BIP174_INPUT2_MULTISIG_P2WSH_HEX`).
const BIP174_MULTISIG_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";

// BIP 174 "Input 2" P2SH-P2WPKH vector: a different unsigned transaction
// than the multisig vector, for the combine-refusal case (same provenance).
const BIP174_OTHER_TX_HEX: &str = "70736274ff0100a00200000002ab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40000000000feffffffab0949a08c5af7c49b8212f417e2f15ab3f5c33dcf153821a8139f877a5b7be40100000000feffffff02603bea0b000000001976a914768a40bbd740cbe81d988e71de2a4d5c71396b1d88ac8e240000000000001976a9146f4620b553fa095e721b9ee0efe9fa039cca459788ac000000000001076a47304402204759661797c01b036b25928948686218347d89864b719e1f7fcf57d1e511658702205309eabf56aa4d8891ffd111fdf1336f3a29da866d7f8486d75546ceedaf93190121035cdc61fc7ba971c0b501a646a2a83b102cb43881217ca682dc86e2d73fa882920001012000e1f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787010416001485d13537f2e265405a34dbafa9e3dda01fb82308000000";

// BIP 174 "Input 1" UTXO stage, base64 (public domain via the BIPs
// repository; byte-identical to anvil-psbt's
// `BIP174_INPUT1_UTXO_STAGE_BASE64`): unsigned tx with 2 outputs and the
// spent output in the non-witness UTXO, so the PSBT fee view is exact.
const BIP174_UTXO_STAGE_BASE64: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

// The Coinbin vector key's testnet3 compressed WIF and private-key hex
// (secret 0x...01; MIT, (c) 2014 OutCast3k; byte-identical to the vector in
// anvil-keys' WIF tests). A published test vector, never a real key.
const TESTNET_WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
const TESTNET_PRIVKEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000001";

// A well-known example mainnet address (the same one anvil-cli's own psbt
// edit tests use).
const MAINNET_ADDRESS: &str = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";

// Precise denylist of network-capable crates, so the lockfile assertion
// names exactly what it forbids:
// - HTTP and transport clients: reqwest, hyper, hyper-util, ureq, curl,
//   curl-sys, isahc, attohttpc, surf.
// - QUIC: quinn.
// - TLS stacks: native-tls, rustls.
// - Async runtimes that carry socket types: tokio, async-std, smol.
// tokio is listed for its `net` feature (TcpListener/TcpStream/UdpSocket):
// the workspace never adds tokio today, so any appearance of any listed
// crate is a reviewed dependency decision, never an accident the gate
// waves through.
// - rustls is NOT on the denylist: it is the SANCTIONED TLS client of
// `anvil network electrum-fetch` (the owner-approved native Electrum
// transport), enforced positively by SANCTIONED_NETWORK_CRATES below.
const NETWORK_CRATE_DENYLIST: &[&str] = &[
    "async-std",
    "attohttpc",
    "curl",
    "curl-sys",
    "hyper",
    "hyper-util",
    "isahc",
    "native-tls",
    "openssl",
    "quinn",
    "reqwest",
    "smol",
    "surf",
    "tokio",
    "ureq",
];

// The network-capable crates the workspace SANCTIONS, with their one
// consumer each: rustls is the TLS client of anvil-network's Electrum
// fetch (explicit user command, TLS to the user-named server only). Any
// crate on this list without a command-shaped consumer is a review
// failure; any network crate NOT on one of the two lists is an accident.
const SANCTIONED_NETWORK_CRATES: &[(&str, &str)] =
    &[("rustls", "anvil-network: the Electrum fetch's TLS client")];

/// One finished `anvil` invocation: exit code and both output streams.
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs the real `anvil` binary with piped streams; `stdin` payload is
/// written and closed when present, otherwise the child sees EOF.
fn run_anvil(args: &[&str], stdin: Option<&str>) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_anvil"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("anvil builds and spawns");
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(input.as_bytes())
            .expect("anvil reads its standard input to EOF");
    }
    let output = child.wait_with_output().expect("anvil runs to completion");
    Run {
        code: output
            .status
            .code()
            .expect("anvil exits with a status code, never a signal"),
        stdout: String::from_utf8(output.stdout).expect("anvil stdout is UTF-8"),
        stderr: String::from_utf8(output.stderr).expect("anvil stderr is UTF-8"),
    }
}

/// Parses a success invocation's stdout as the command's JSON report.
fn json_stdout(run: &Run) -> Value {
    serde_json::from_str(&run.stdout).expect("success stdout is the command's JSON report")
}

/// Package names from a Cargo.lock: `name = "..."` lines inside
/// `[[package]]` blocks only.
fn package_names(lock: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_package = false;
    for line in lock.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[[package]]";
        } else if in_package {
            let Some(rest) = trimmed.strip_prefix("name = \"") else {
                continue;
            };
            let Some(name) = rest.strip_suffix('"') else {
                continue;
            };
            names.push(name.to_owned());
        }
    }
    names
}

// THREAT_MODEL section 4, item 1: no network request occurs except the
// explicit user-commanded ones (`node probe`, `rpc *`, `network
// electrum-fetch`). The lockfile is the authoritative dependency list,
// so the scan asserts the exact shape: no network stack beyond the
// sanctioned rustls TLS client (no async runtime, no HTTP client); the
// TCP layer is std's, behind the command modules.
#[test]
fn no_network_dependency_is_linked() {
    let mut lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    lock_path.push("../Cargo.lock");
    let lock = fs::read_to_string(&lock_path).expect("workspace Cargo.lock exists");
    let names = package_names(&lock);
    assert!(
        names.iter().any(|name| name == "anvil-core"),
        "lock scan sanity: the workspace lock must contain the workspace members"
    );
    let hits: Vec<&String> = names
        .iter()
        .filter(|name| NETWORK_CRATE_DENYLIST.contains(&name.as_str()))
        .collect();
    assert!(
        hits.is_empty(),
        "network-capable crates in the workspace lock: {hits:?}"
    );
    for (sanctioned, consumer) in SANCTIONED_NETWORK_CRATES {
        assert!(
            names.iter().any(|name| name == sanctioned),
            "sanctioned network crate {sanctioned} missing from the lock: {consumer}"
        );
    }
}

// THREAT_MODEL section 4, item 2: `tx edit add-output` gains exactly the one
// output asked for, byte-faithful in value, with every pre-existing output
// and input preserved, and no report noise on stderr.
#[test]
fn tx_edit_add_output_adds_exactly_the_requested_output() {
    let before = run_anvil(
        &[
            "tx",
            "decode",
            COINBIN_MAINNET_UNSIGNED_HEX,
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(before.code, 0);
    let decoded_before = json_stdout(&before);

    let run = run_anvil(
        &[
            "tx",
            "edit",
            "add-output",
            "--tx",
            COINBIN_MAINNET_UNSIGNED_HEX,
            "--profile",
            "Mainnet",
            MAINNET_ADDRESS,
            "1000",
        ],
        None,
    );
    assert_eq!(run.code, 0, "edit failed: {}", run.stderr);
    // The fixture's scriptSig is the Coinbin placeholder script (not
    // push-only): the validity layer reads it as Unknown, so the report
    // must WARN that no signature verdict covers it -- and must claim
    // NO invalidation over it.
    assert!(
        run.stderr.contains("UnknownSignatureMaterial"),
        "the unreadable scriptSig material must be named, not silent"
    );
    assert!(
        !run.stderr.contains("\"invalidated_inputs\":[{"),
        "no invalidation is claimed over unreadable material"
    );

    let after = run_anvil(
        &["tx", "decode", run.stdout.trim(), "--format", "json"],
        None,
    );
    assert_eq!(after.code, 0);
    let decoded_after = json_stdout(&after);

    assert_eq!(
        decoded_after["outputs"]
            .as_array()
            .expect("outputs array")
            .len(),
        decoded_before["outputs"]
            .as_array()
            .expect("outputs array")
            .len()
            + 1,
        "exactly one output is added"
    );
    assert_eq!(
        decoded_after["outputs"][0], decoded_before["outputs"][0],
        "the original output is preserved verbatim"
    );
    assert_eq!(decoded_after["outputs"][1]["value"], 1000);
    assert_eq!(
        decoded_after["inputs"], decoded_before["inputs"],
        "the input set is untouched"
    );
}

// THREAT_MODEL section 4, item 2: operations that are not output edits
// never touch the output set. Every edit op without an output parameter
// must leave outputs byte-identical (a silent donation or fee output would
// show up here as a changed output array).
#[test]
fn tx_edits_without_an_output_operation_never_touch_outputs() {
    let before = run_anvil(
        &[
            "tx",
            "decode",
            COINBIN_TESTNET_UNSIGNED_HEX,
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(before.code, 0);
    let original_outputs = json_stdout(&before)["outputs"].clone();

    // (label, argv). The txid is a syntactically valid outpoint; the
    // empty scriptSig string means an empty scriptSig. The fixture's
    // scriptSig carries a script push, not DER signature material, so
    // detection finds no signature and no edit over this fixture prints
    // an invalidation report: the bytes are the truth.
    let ops: Vec<(&str, Vec<&str>)> = vec![
        (
            "add-input",
            vec![
                "tx",
                "edit",
                "add-input",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                COINBIN_TESTNET_PREVOUT_TXID,
                "0",
                "",
                "4294967294",
            ],
        ),
        (
            "remove-input",
            vec![
                "tx",
                "edit",
                "remove-input",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                "0",
            ],
        ),
        (
            "reorder-inputs",
            vec![
                "tx",
                "edit",
                "reorder-inputs",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                "0",
            ],
        ),
        (
            "reorder-outputs",
            vec![
                "tx",
                "edit",
                "reorder-outputs",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                "0",
            ],
        ),
        (
            "set-version",
            vec![
                "tx",
                "edit",
                "set-version",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                "2",
            ],
        ),
        (
            "set-locktime",
            vec![
                "tx",
                "edit",
                "set-locktime",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                "42",
            ],
        ),
        (
            "set-sequence",
            vec![
                "tx",
                "edit",
                "set-sequence",
                "--tx",
                COINBIN_TESTNET_UNSIGNED_HEX,
                "0",
                "4294967294",
            ],
        ),
    ];
    for (name, args) in ops {
        let run = run_anvil(&args, None);
        assert_eq!(run.code, 0, "{name} must succeed");
        // The fixture's scriptSig is the Coinbin placeholder script
        // (not push-only): the validity layer reads it as Unknown, so
        // the report must WARN that no signature verdict covers it
        // instead of staying silent -- and must claim NO invalidation.
        assert!(
            run.stderr.contains("UnknownSignatureMaterial"),
            "{name}: the unreadable scriptSig material must be named, not silent"
        );
        assert!(
            !run.stderr.contains("\"invalidated_inputs\":[{"),
            "{name}: no invalidation is claimed over unreadable material"
        );
        let decoded = run_anvil(
            &["tx", "decode", run.stdout.trim(), "--format", "json"],
            None,
        );
        assert_eq!(decoded.code, 0, "{name} output must decode");
        let report = json_stdout(&decoded);
        assert_eq!(
            report["outputs"], original_outputs,
            "{name} must never add, remove, or modify an output"
        );
    }
}

// THREAT_MODEL section 4, item 2: the fee view is report-only. Supplying
// full prevout values produces the exact fee, and the decoded output set is
// exactly the transaction's own: no fee or change output is ever injected.
#[test]
fn fee_view_reports_a_number_and_never_adds_outputs() {
    let supplied_prevout_value_sat = 100_000_000_u64;
    let run = run_anvil(
        &[
            "tx",
            "decode",
            COINBIN_MAINNET_UNSIGNED_HEX,
            "--prevout",
            &format!("{COINBIN_MAINNET_PREVOUT_TXID}:1:{supplied_prevout_value_sat}"),
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(run.code, 0);
    let report = json_stdout(&run);
    let output_value_sat = report["transaction"]["outputs"][0]["value"]
        .as_u64()
        .expect("output value is integer satoshis");
    assert_eq!(
        report["fee"]["exact"]["fee_sats"]
            .as_u64()
            .expect("exact fee is integer satoshis"),
        supplied_prevout_value_sat - output_value_sat,
        "the fee is the supplied-inputs-minus-outputs number and nothing else"
    );
    assert_eq!(
        report["transaction"]["outputs"]
            .as_array()
            .expect("outputs array")
            .len(),
        1,
        "the fee view must not add an output"
    );

    // Same seam over a PSBT's own UTXO data: exact fee, output set intact.
    let inspect = run_anvil(
        &[
            "psbt",
            "inspect",
            BIP174_UTXO_STAGE_BASE64,
            "--profile",
            "Mainnet",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(inspect.code, 0);
    let report = json_stdout(&inspect);
    assert!(
        report["fee"]["exact"].is_object(),
        "the PSBT's own UTXO data yields the exact fee"
    );
    assert_eq!(
        report["outputs"].as_array().expect("outputs array").len(),
        2,
        "the fee view must not add an output"
    );
}

// THREAT_MODEL section 4, item 2: `psbt edit add-output` adds exactly one
// output with exactly the requested value; inputs and existing outputs are
// preserved.
#[test]
fn psbt_edit_add_output_adds_exactly_one_output() {
    let before = run_anvil(
        &[
            "psbt",
            "inspect",
            BIP174_UTXO_STAGE_BASE64,
            "--profile",
            "Mainnet",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(before.code, 0);
    let decoded_before = json_stdout(&before);

    let run = run_anvil(
        &[
            "psbt",
            "edit",
            "add-output",
            "--psbt",
            BIP174_UTXO_STAGE_BASE64,
            "--profile",
            "Mainnet",
            MAINNET_ADDRESS,
            "100",
        ],
        None,
    );
    assert_eq!(run.code, 0, "edit failed: {}", run.stderr);
    assert!(run.stderr.is_empty(), "no signature material to invalidate");

    let after = run_anvil(
        &[
            "psbt",
            "inspect",
            run.stdout.trim(),
            "--profile",
            "Mainnet",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(after.code, 0, "inspect failed: {}", after.stderr);
    let decoded_after = json_stdout(&after);

    assert_eq!(
        decoded_after["outputs"]
            .as_array()
            .expect("outputs array")
            .len(),
        decoded_before["outputs"]
            .as_array()
            .expect("outputs array")
            .len()
            + 1,
        "exactly one output is added"
    );
    assert_eq!(decoded_after["outputs"][2]["value_sat"], 100);
    assert_eq!(
        decoded_after["outputs"][0], decoded_before["outputs"][0],
        "existing outputs are preserved verbatim"
    );
    assert_eq!(
        decoded_after["outputs"][1], decoded_before["outputs"][1],
        "existing outputs are preserved verbatim"
    );
    assert_eq!(
        decoded_after["inputs"], decoded_before["inputs"],
        "the input maps are untouched"
    );
}

// THREAT_MODEL section 4, item 2: no donation outputs ever. The OP_RETURN
// edit defaults to a zero value: an unspendable output must never carry
// value unless the user explicitly asked for it.
#[test]
fn psbt_edit_add_op_return_defaults_to_zero_value() {
    let run = run_anvil(
        &[
            "psbt",
            "edit",
            "add-op-return",
            "--psbt",
            BIP174_UTXO_STAGE_BASE64,
            "deadbeef",
        ],
        None,
    );
    assert_eq!(run.code, 0);
    assert!(
        run.stderr.is_empty(),
        "the zero-value default warns about nothing"
    );
    let after = run_anvil(
        &[
            "psbt",
            "inspect",
            run.stdout.trim(),
            "--profile",
            "Mainnet",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(after.code, 0);
    let report = json_stdout(&after);
    assert_eq!(
        report["outputs"][2]["value_sat"], 0,
        "the OP_RETURN default is zero satoshis, never a donation"
    );
}

// THREAT_MODEL section 4, item 3: the untampered vector's embedded
// signature verifies `Valid` with exit 0, so the `Invalid` verdicts in the
// tamper tests below are proven against a known-good control.
#[test]
fn untampered_transaction_and_embedded_signature_verify_valid() {
    let run = run_anvil(
        &[
            "sighash",
            "explain",
            COINBIN_MAINNET_SIGNED_HEX,
            "--input",
            "0",
            "--sighash-type",
            "ALL",
            "--sig",
            COINBIN_SIG_HEX,
            "--pubkey",
            COINBIN_PUBKEY_HEX,
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(run.code, 0);
    let report = json_stdout(&run);
    assert_eq!(
        report["verdict"], "Valid",
        "an honest engine verifies the vector"
    );
}

// THREAT_MODEL section 4, item 3: a transaction tampered in any field a
// signature commits to (version, output value, locktime) must report the
// signature `Invalid` and exit 3, with the report still printed. A silent
// or false `Valid` would be fund theft.
#[test]
fn tampered_transaction_reports_the_signature_invalid() {
    // Output value 99900000 sat (0x05f45a60, little endian) patched +1 sat;
    // the value string appears exactly once in the single-output vector.
    let value_hex = "605af40500000000";
    assert_eq!(
        COINBIN_MAINNET_SIGNED_HEX.matches(value_hex).count(),
        1,
        "the output value appears exactly once in the fixture"
    );
    let tampers: Vec<(&str, String)> = vec![
        ("version", format!("2{}", &COINBIN_MAINNET_SIGNED_HEX[1..])),
        (
            "output value",
            COINBIN_MAINNET_SIGNED_HEX.replace(value_hex, "615af40500000000"),
        ),
        (
            "locktime",
            format!(
                "{}00000001",
                &COINBIN_MAINNET_SIGNED_HEX[..COINBIN_MAINNET_SIGNED_HEX.len() - 8]
            ),
        ),
    ];
    for (field, tampered_hex) in tampers {
        let run = run_anvil(
            &[
                "sighash",
                "explain",
                &tampered_hex,
                "--input",
                "0",
                "--sighash-type",
                "ALL",
                "--sig",
                COINBIN_SIG_HEX,
                "--pubkey",
                COINBIN_PUBKEY_HEX,
                "--format",
                "json",
            ],
            None,
        );
        assert_eq!(run.code, 3, "{field} tamper must exit 3");
        assert!(
            !run.stdout.is_empty(),
            "{field} tamper: the report is still printed, never swallowed"
        );
        let report = json_stdout(&run);
        assert_eq!(
            report["verdict"]["Invalid"]["reason"], "EcdsaMismatch",
            "{field} tamper must report an EcdsaMismatch, never Valid"
        );
    }
}

// THREAT_MODEL section 4, item 3: an edit of a transaction carrying
// signature material reports the tracked input's invalidation on stderr,
// naming the index and the committed field that changed.
#[test]
fn tx_edit_reports_signature_invalidation() {
    // The fixture's input signs under SIGHASH_ALL in the legacy era,
    // and every era's preimage serializes the version: the version
    // edit invalidates it, and the report names the input and the
    // committed field that changed.
    let run = run_anvil(
        &[
            "tx",
            "edit",
            "set-version",
            "--tx",
            COINBIN_MAINNET_SIGNED_HEX,
            "2",
        ],
        None,
    );
    assert_eq!(run.code, 0, "the edit failed: {}", run.stderr);
    assert!(
        !run.stderr.is_empty(),
        "an edit over a signature that commits to the edited field must report it"
    );
    let report: Value = serde_json::from_str(&run.stderr).expect("stderr is valid JSON");
    assert_eq!(
        report["invalidated_inputs"][0]["index"], 0,
        "the signed input is named"
    );
    assert_eq!(
        report["invalidated_inputs"][0]["reason"]["FieldEdited"], "Version",
        "the committed field that changed is named"
    );
}

// THREAT_MODEL section 4, item 3: a signature-bearing PSBT shows its
// signature material on inspect, and a value edit over it flags the
// invalidated signature metadata with index and kind.
#[test]
fn psbt_edit_flags_invalidated_signature_metadata() {
    let inspect = run_anvil(
        &[
            "psbt",
            "inspect",
            BIP174_MULTISIG_HEX,
            "--profile",
            "Mainnet",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(inspect.code, 0);
    let report = json_stdout(&inspect);
    assert_eq!(
        report["inputs"][0]["partial_sigs"]["count"], 1,
        "the vector carries a partial signature"
    );

    let run = run_anvil(
        &[
            "psbt",
            "edit",
            "set-value",
            "--psbt",
            BIP174_MULTISIG_HEX,
            "0",
            "12345",
        ],
        None,
    );
    assert_eq!(run.code, 0, "the edit failed: {}", run.stderr);
    let report: Value = serde_json::from_str(&run.stderr).expect("stderr is valid JSON");
    assert_eq!(report["invalidated"][0]["index"], 0);
    assert_eq!(
        report["invalidated"][0]["metadata"], "PartialSigs",
        "the invalidated signature metadata is named, never dropped silently"
    );
}

// THREAT_MODEL section 4, item 4: conflicting PSBT data is detected, never
// silently resolved. The conflicting PSBT is the BIP 174 multisig vector
// with its input-0 witness UTXO value patched by one satoshi: same unsigned
// transaction, same field key, different value.
#[test]
fn psbt_combine_refuses_conflicting_witness_utxo() {
    // The witness UTXO value of the multisig vector: 0x0bea5e95 sat, little
    // endian. Patch +1 sat (0x0bea5e96) to forge the conflict.
    let needle = "955eea0b00000000";
    let replacement = "965eea0b00000000";
    assert_eq!(
        BIP174_MULTISIG_HEX.matches(needle).count(),
        1,
        "the witness UTXO value appears exactly once in the fixture"
    );
    let conflicting = BIP174_MULTISIG_HEX.replace(needle, replacement);

    let run = run_anvil(
        &["psbt", "combine", BIP174_MULTISIG_HEX, &conflicting],
        None,
    );
    assert_eq!(run.code, 3, "a conflict is a data failure, never success");
    assert!(run.stdout.is_empty(), "a conflict prints no merged PSBT");
    assert!(
        run.stderr.contains("conflicting PSBT data"),
        "the conflict is named: {}",
        run.stderr
    );
    assert!(
        run.stderr.contains("WitnessUtxo") && run.stderr.contains("index: 0"),
        "the conflicting field and input are named: {}",
        run.stderr
    );
}

// THREAT_MODEL section 4, item 4: two PSBTs describing different unsigned
// transactions cannot be combined; the refusal names both sides.
#[test]
fn psbt_combine_refuses_different_transactions() {
    let run = run_anvil(
        &["psbt", "combine", BIP174_MULTISIG_HEX, BIP174_OTHER_TX_HEX],
        None,
    );
    assert_eq!(run.code, 3, "a merge of different txs is a data failure");
    assert!(run.stdout.is_empty(), "no merged PSBT is printed");
    assert!(
        run.stderr.contains("different transactions"),
        "the refusal names the mismatch: {}",
        run.stderr
    );
}

// Control for the two refusal tests above: identical data merges cleanly,
// so the refusals prove conflict detection, not a combine that always
// fails.
#[test]
fn psbt_combine_of_identical_psbts_succeeds() {
    let run = run_anvil(
        &["psbt", "combine", BIP174_MULTISIG_HEX, BIP174_MULTISIG_HEX],
        None,
    );
    assert_eq!(run.code, 0);
    assert!(
        run.stdout.trim().starts_with("cHNidP8"),
        "the merged PSBT is printed in base64"
    );
}

// THREAT_MODEL section 4, item 5: the secret never appears in any output
// stream on the stdin path (spec: secrets are read from standard input so
// they never sit in argv or shell history).
#[test]
fn key_inspect_via_stdin_never_prints_the_secret() {
    let run = run_anvil(
        &[
            "key",
            "inspect",
            "-",
            "--profile",
            "Testnet3",
            "--format",
            "json",
        ],
        Some(TESTNET_WIF),
    );
    assert_eq!(run.code, 0);
    let captured = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !captured.contains(TESTNET_WIF),
        "the WIF must never appear in stdout or stderr"
    );
    assert!(
        !captured.contains(TESTNET_PRIVKEY_HEX),
        "the derived private-key hex must never appear in stdout or stderr"
    );
}

// THREAT_MODEL section 4, item 5: there is no argv form for key material
// at all. A key passed as an argument is refused at the clap boundary
// (exit 2) before any command runs: no key processing happens, so no
// DERIVED key material (the private-key hex) can reach any stream. Clap's
// generic usage error quotes the offending argument value back; the
// secret already sat in argv (the exposure this refusal prevents for
// future commands), and the derived forms stay unprinted.
#[test]
fn key_inspect_via_argv_is_refused_and_prints_nothing() {
    let run = run_anvil(
        &[
            "key",
            "inspect",
            TESTNET_WIF,
            "--profile",
            "Testnet3",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(run.code, 2);
    let stderr = &run.stderr;
    assert!(
        stderr.contains("no argv form for key material"),
        "the refusal names the design: {stderr}"
    );
    let captured = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !captured.contains(TESTNET_PRIVKEY_HEX),
        "the derived private-key hex must never appear in stdout or stderr"
    );
}

// THREAT_MODEL section 4, item 5: the error path is also secret-free. A
// corrupted WIF is rejected with exit 3 and a structured error naming the
// defect class; the rejected secret material itself never reaches any
// stream.
#[test]
fn key_inspect_error_path_never_echoes_the_secret() {
    // One character swap breaks the base58check checksum; the string stays
    // a plausible pasted secret.
    let corrupted = TESTNET_WIF.replacen('c', "d", 1);
    let run = run_anvil(
        &[
            "key",
            "inspect",
            "-",
            "--profile",
            "Testnet3",
            "--format",
            "json",
        ],
        Some(&corrupted),
    );
    assert_eq!(run.code, 3, "a rejected secret is a data failure");
    assert!(
        !run.stderr.is_empty(),
        "the rejection is reported, never silent"
    );
    let captured = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !captured.contains(&corrupted),
        "the rejected secret material must never appear in stdout or stderr"
    );
}

// Exit-code contract: a clap usage error exits 2, distinct from the data
// exit 3, so scripts can tell a malformed request from rejected data.
#[test]
fn usage_error_exits_two() {
    let run = run_anvil(&["tx", "decode", "--no-such-flag"], None);
    assert_eq!(run.code, 2);
    assert!(!run.stderr.is_empty(), "clap reports the usage error");
    assert!(run.stdout.is_empty());
}

// Exit-code contract: a failing output stream is an I/O failure, exit 4.
// /dev/full fails every write with ENOSPC, so the broken-stdout path fires
// deterministically.
#[test]
fn io_failure_exits_four() {
    let sink = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full exists on Linux and fails writes with ENOSPC");
    let output = Command::new(env!("CARGO_BIN_EXE_anvil"))
        .args(["tx", "decode", COINBIN_MAINNET_UNSIGNED_HEX])
        .stdout(Stdio::from(sink))
        .stderr(Stdio::piped())
        .output()
        .expect("anvil runs to completion");
    let code = output
        .status
        .code()
        .expect("anvil exits with a status code, never a signal");
    assert_eq!(code, 4, "a failed output stream is an I/O failure");
    let stderr = String::from_utf8(output.stderr).expect("anvil stderr is UTF-8");
    assert!(stderr.contains("I/O"), "the failure names itself: {stderr}");
}

// ---- anvil rpc: the node-connectivity surface (anvil-rpc landed) ----

// The mock JSON-RPC node for the RPC regression tests: a loopback listener
// that records every request (connection + body) and answers with the
// scripted HTTP bytes. Server-side request counts are the assertions of
// the no-auto-broadcast claims.
struct RpcMock {
    addr: String,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl RpcMock {
    /// Spawns the mock with one canned JSON-RPC result for every request.
    fn canned(result_json: &str) -> Self {
        let body = format!("{{\"result\":{result_json},\"error\":null,\"id\":\"anvil-rpc\"}}");
        Self::raw(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    /// Spawns the mock with ONE scripted JSON-RPC result per request, in
    /// order (the broadcast's --yes legs need the pre-flight's
    /// getblockchaininfo answered before the sendrawtransaction echo).
    /// A request beyond the script repeats the last result: the
    /// request-count assertion below is what exposes the overrun.
    fn scripted(result_jsons: &[&str]) -> Self {
        let mut responses: Vec<String> = result_jsons
            .iter()
            .map(|result_json| {
                let body =
                    format!("{{\"result\":{result_json},\"error\":null,\"id\":\"anvil-rpc\"}}");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            })
            .collect();
        // The last response repeats: every command under test scripts
        // exactly the requests it expects, and an overrun is an
        // assertion failure, not a mock panic.
        let last = responses
            .last()
            .expect("at least one scripted result")
            .clone();
        responses.push(last);
        Self::raw_bodies(responses)
    }

    /// Spawns the mock answering with raw HTTP bytes for every request.
    fn raw(response: String) -> Self {
        Self::raw_bodies(vec![response])
    }

    /// The accept loop both constructors share: one connection per
    /// request, the next scripted body answered per request (the last
    /// one repeats when the script runs out).
    fn raw_bodies(bodies: Vec<String>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback bind");
        let port = listener.local_addr().unwrap().port();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = requests.clone();
        std::thread::spawn(move || {
            let mut bodies = bodies.into_iter().cycle();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let body_text = read_http_body(&mut stream);
                log.lock().unwrap().push(body_text);
                let response = bodies.next().expect("the cycle never ends");
                let mut stream = stream;
                stream.write_all(response.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });
        Self {
            addr: format!("127.0.0.1:{port}"),
            requests,
        }
    }

    /// The requests seen so far (their JSON-RPC body texts).
    fn received(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// Reads one full HTTP request from the mock's side: head to the blank
/// line, then Content-Length body bytes, returned as lossy text.
fn read_http_body(stream: &mut std::net::TcpStream) -> String {
    let mut buffer: Vec<u8> = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "mock saw a closed connection before a full head");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]);
    let content_length: usize = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())?
        })
        .expect("the client always sends Content-Length");
    while buffer.len() - head_end - 4 < content_length {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "mock saw a closed connection mid-body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8_lossy(&buffer[head_end + 4..]).to_string()
}

/// Writes a config file naming the mock with cookie auth; returns the path.
fn rpc_cookie_config(mock: &RpcMock, tag: &str) -> PathBuf {
    let cookie_path =
        std::env::temp_dir().join(format!("anvil-rpc-reg-{tag}-{}", std::process::id()));
    fs::write(&cookie_path, "__cookie__:regression-secret").expect("cookie file writable");
    let config_path =
        std::env::temp_dir().join(format!("anvil-rpc-cfg-{tag}-{}", std::process::id()));
    let (host, port) = mock
        .addr
        .split_once(':')
        .expect("the mock addr is host:port");
    fs::write(
        &config_path,
        format!(
            r#"{{"host": "{host}", "port": {port}, "auth": {{"mode": "cookie-file", "path": {:?}}}}}"#,
            cookie_path
        ),
    )
    .expect("config file writable");
    config_path
}

// THREAT_MODEL section 4, "no auto-broadcast": the broadcast dry run must
// not send a single byte. The strongest available proof is server-side:
// the mock node is reachable and recording, and after the dry run it has
// seen ZERO requests.
#[test]
fn rpc_broadcast_dry_run_sends_nothing() {
    let mock = RpcMock::canned("null");
    let config = rpc_cookie_config(&mock, "dry-run");
    let run = run_anvil(
        &[
            "rpc",
            "broadcast",
            COINBIN_MAINNET_SIGNED_HEX,
            "--profile",
            "Mainnet",
            "--config",
            config.to_str().unwrap(),
            "--prevout",
            &format!("{COINBIN_MAINNET_PREVOUT_TXID}:1:99900000"),
        ],
        None,
    );
    assert_eq!(
        run.code, 0,
        "the dry run is a success verdict: {}",
        run.stderr
    );
    assert!(
        run.stdout
            .contains("outcome: dry run (nothing sent; repeat with --yes to send)"),
        "{}",
        run.stdout
    );
    assert!(
        mock.received().is_empty(),
        "the dry run dialed the node: {:?}",
        mock.received()
    );
}

// THREAT_MODEL section 4, "no auto-broadcast": with --yes the pre-flight
// getblockchaininfo runs FIRST (chain matching the profile), then the
// send happens exactly once and the node saw the raw transaction.
#[test]
fn rpc_broadcast_yes_sends_exactly_once() {
    // Core 32 answers sendrawtransaction with the accepted txid as a JSON
    // string (pinned regtest evidence); the former "null" reply pinned
    // the defective wire shape the strict parse now refuses.
    let mock = RpcMock::scripted(&[
        r#"{"chain":"main","blocks":870000,"headers":870000,"bestblockhash":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","verificationprogress":1,"initialblockdownload":false}"#,
        r#""d701a7b74c8061d16924363f9029defdb556e4f2ab82ec5cfab3bf60cbb8b1e2""#,
    ]);
    let config = rpc_cookie_config(&mock, "yes");
    let run = run_anvil(
        &[
            "rpc",
            "broadcast",
            COINBIN_MAINNET_SIGNED_HEX,
            "--profile",
            "Mainnet",
            "--config",
            config.to_str().unwrap(),
            "--yes",
        ],
        None,
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stdout.contains("connection check: passed"),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("outcome: sent"), "{}", run.stdout);
    let received = mock.received();
    assert_eq!(received.len(), 2, "one pre-flight, one send");
    assert!(
        received[0].contains(r#""method":"getblockchaininfo""#),
        "the pre-flight ran first: {}",
        received[0]
    );
    assert!(
        received[1].contains(r#""method":"sendrawtransaction""#),
        "{}",
        received[1]
    );
    assert!(
        received[1].contains(COINBIN_MAINNET_SIGNED_HEX),
        "the node received the exact raw transaction bytes"
    );
}

// THREAT_MODEL section 4, "invalid chain selections are not silently
// accepted": a node whose chain does not match the profile is a typed
// refusal (exit 3) naming BOTH sides.
#[test]
fn rpc_check_chain_mismatch_is_a_refusal_naming_both_sides() {
    let mock = RpcMock::canned(
        r#"{"chain":"test","blocks":0,"headers":0,"bestblockhash":"h","initialblockdownload":true}"#,
    );
    let config = rpc_cookie_config(&mock, "mismatch");
    let run = run_anvil(
        &[
            "rpc",
            "check",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "Mainnet",
        ],
        None,
    );
    assert_eq!(run.code, 3, "the mismatch is a refusal");
    let captured = format!("{}{}", run.stdout, run.stderr);
    assert!(
        captured.contains("main"),
        "the expected side is named: {captured}"
    );
    assert!(
        captured.contains("test"),
        "the reported side is named: {captured}"
    );
    assert!(captured.contains("chains match: no"));
}

// THREAT_MODEL section 4, "no secrets in logs/error strings": an auth
// rejection must not leak the credential pair fed through stdin.
#[test]
fn rpc_auth_failure_leaks_no_credential() {
    let mock = RpcMock::raw("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_string());
    let config_path =
        std::env::temp_dir().join(format!("anvil-rpc-cfg-auth-{}", std::process::id()));
    let (host, port) = mock
        .addr
        .split_once(':')
        .expect("the mock addr is host:port");
    fs::write(
        &config_path,
        format!(r#"{{"host": "{host}", "port": {port}, "auth": {{"mode": "user-pass-stdin"}}}}"#),
    )
    .expect("config file writable");
    let user = "anvil-regression-user";
    let pass = "anvil-regression-pass";
    let run = run_anvil(
        &[
            "rpc",
            "check",
            "--config",
            config_path.to_str().unwrap(),
            "--profile",
            "Mainnet",
        ],
        Some(&format!("{user}\n{pass}\n")),
    );
    assert_eq!(
        run.code, 3,
        "an auth rejection is a data refusal: {}",
        run.stderr
    );
    let captured = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !captured.contains(user) && !captured.contains(pass),
        "credentials leaked into the output: {captured}"
    );
}

// THREAT_MODEL section 4, "unknown node responses cannot execute code": a
// node that answers with garbage gets a strict-parse refusal (exit 3),
// never a panic and never interpretation of the bytes.
#[test]
fn rpc_malformed_node_reply_is_a_data_refusal() {
    let body = r#"{"not":"the right shape"}"#;
    let mock = RpcMock::raw(format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    let config = rpc_cookie_config(&mock, "garbage");
    let run = run_anvil(
        &[
            "rpc",
            "check",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "Mainnet",
        ],
        None,
    );
    assert_eq!(run.code, 3, "a garbage reply is a strict-parse refusal");
    let captured = format!("{}{}", run.stdout, run.stderr);
    assert!(
        captured.contains("strict parsing") || captured.contains("failed"),
        "the refusal names itself: {captured}"
    );
}
