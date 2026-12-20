//! Binary-level regression: every subcommand with required arguments RUNS --
//! the process exits with a status code (0 success, 3 data refusal), never
//! dying at argument-parse time.
//!
//! - Proven here:
//!   - Each `address encode <kind>` form runs end to end with its required
//!     `--profile` supplied where the README documents it (after the kind
//!     argument): exit 0, and the encoded address equals the fixture
//!     address. This is the failing-first regression for the clap
//!     required-global defect (`AddressEncodeArgs` marked the required
//!     `profile` arg `global = true`; clap's debug asserts abort the process
//!     before the command could ever run, and release builds refused with
//!     exit 2).
//!   - The data-refusal class stays reachable: malformed encode input is
//!     exit 3, not a parse-time abort.
//!
//! - Std-only by design: the binary runs through `std::process::Command`
//!   with `CARGO_BIN_EXE_anvil`; serde_json parses the commands' JSON
//!   reports. Fixture vectors only, each with provenance: no claim here has
//!   an open value space, so the randomized-variant rule does not apply.
//!   Expected addresses are Coinbin's captured outputs (demo/fixtures,
//!   MIT (c) 2014 OutCast3k, commit cda4559), never values produced by the
//!   binary under test.

#![forbid(unsafe_code)]

use rstest::rstest;
use serde_json::Value;
use std::io::Write as _;
use std::process::{Command, Stdio};

// The Coinbin fixture key pair (demo/fixtures/address-*/: MIT,
// (c) 2014 OutCast3k, commit cda4559; SHA-256-of-passphrase scratch keys).
const FIXTURE_PUBKEY_COMPRESSED: &str =
    "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820";
const FIXTURE_PUBKEY_UNCOMPRESSED: &str = "043a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820f2668c876be4a49aa4de5241a9f6edc967541042cf70e8eaa14aa488926c0806";

// hash160 of the compressed fixture pubkey; the witness program of the
// address-bech32/p2wpkh and address-segwit/p2sh-p2wpkh fixtures.
const FIXTURE_HASH160_COMPRESSED: &str = "aa46fd692ec0d39c49ddb4289a96ac3cd3a57075";

// hash160 of the uncompressed fixture pubkey, from the
// address-p2pkh/derive-uncompressed decode fixture's payload.
const FIXTURE_HASH160_UNCOMPRESSED: &str = "097ec070d2c2a9853c7c5a15dfcdc715f0bf5daf";

// hash160 of the 2-of-2 multisig redeem script of the
// address-multisig/multisig-2of2 fixture (both fixture pubkeys,
// OP_2 .. OP_2 OP_CHECKMULTISIG): the payload the p2sh encode form takes.
const FIXTURE_MULTISIG_2OF2_HASH160: &str = "6e7a49ffb481a93ed914bfef39fd687bc1dac7d2";

// The hodl redeem script of the address-hodl/cltv-height-500000 fixture:
// OP_3 <500000> OP_CHECKLOCKTIMEVERIFY OP_DROP <key> OP_CHECKSIG.
const FIXTURE_HODL_REDEEM: &str =
    "0320a107b17521023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820ac";

// The P2SH-P2WPKH redeem script of the address-segwit/p2sh-p2wpkh fixture,
// reused as the witness script of the p2wsh encode form (the P2WSH row is
// Anvil-only versus Coinbin; the runs-proof is the exit code and the
// bech32 network prefix, not a Coinbin byte match).
const FIXTURE_P2SH_P2WPKH_REDEEM: &str = "0014aa46fd692ec0d39c49ddb4289a96ac3cd3a57075";

// One `address encode` form: the kind word, the input value, and the
// expected address (fixture-captured) or the expected bech32 prefix when no
// Coinbin fixture pins the exact string.
#[derive(Clone, Copy)]
struct EncodeForm {
    kind: &'static str,
    input: &'static str,
    expected_address: &'static str,
    expected_prefix: &'static str,
}

const ENCODE_FORMS: &[EncodeForm] = &[
    EncodeForm {
        kind: "p2pkh",
        input: FIXTURE_HASH160_COMPRESSED,
        expected_address: "1GXLv5M688ZaVqzHUfLLSsU9YviWRmWKCS",
        expected_prefix: "1",
    },
    EncodeForm {
        kind: "p2pkh",
        input: FIXTURE_HASH160_UNCOMPRESSED,
        expected_address: "1sCvbFP2xACBowcy6bJS6zdCDYeWyptET",
        expected_prefix: "1",
    },
    EncodeForm {
        kind: "p2sh",
        input: FIXTURE_MULTISIG_2OF2_HASH160,
        expected_address: "3BmAkSM3NTNd7K6ABAoL9pM3TKidLknhRV",
        expected_prefix: "3",
    },
    EncodeForm {
        kind: "p2sh-script",
        input: FIXTURE_HODL_REDEEM,
        expected_address: "32i9ZoU4yWExjN7xE8zYSTAVBgdPwkW2mK",
        expected_prefix: "3",
    },
    EncodeForm {
        kind: "p2wpkh",
        input: FIXTURE_PUBKEY_COMPRESSED,
        expected_address: "bc1q4fr066fwcrfecjwaks5f494v8nf62ur4q4mv0h",
        expected_prefix: "bc1q",
    },
    EncodeForm {
        kind: "p2sh-p2wpkh",
        input: FIXTURE_PUBKEY_COMPRESSED,
        expected_address: "3Emti6A6Vm3S789eQFR8AyXBuQxkBURnNo",
        expected_prefix: "3",
    },
    EncodeForm {
        kind: "p2wsh",
        input: FIXTURE_P2SH_P2WPKH_REDEEM,
        expected_address: "",
        expected_prefix: "bc1q",
    },
    EncodeForm {
        kind: "p2tr",
        input: FIXTURE_PUBKEY_COMPRESSED,
        expected_address: "",
        expected_prefix: "bc1p",
    },
];

/// One finished `anvil` invocation: exit code and both output streams.
/// `code()` is `None` when the process died by signal (the SIGABRT shape of
/// the required-global defect), which the caller asserts against.
struct Run {
    code: Option<i32>,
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
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).expect("anvil stdout is UTF-8"),
        stderr: String::from_utf8(output.stderr).expect("anvil stderr is UTF-8"),
    }
}

/// Parses a success invocation's stdout as the command's JSON report.
fn json_stdout(run: &Run) -> Value {
    serde_json::from_str(&run.stdout).expect("success stdout is the command's JSON report")
}

/// Every `address encode` kind runs with its required `--profile` supplied
/// after the kind argument (the README-documented placement): exit 0 and the
/// expected address. Before the required-global fix, every one of these
/// died at parse time (debug: SIGABRT; release: exit 2).
#[rstest]
#[case::p2pkh(ENCODE_FORMS[0])]
#[case::p2pkh_uncompressed(ENCODE_FORMS[1])]
#[case::p2sh(ENCODE_FORMS[2])]
#[case::p2sh_script(ENCODE_FORMS[3])]
#[case::p2wpkh(ENCODE_FORMS[4])]
#[case::p2sh_p2wpkh(ENCODE_FORMS[5])]
#[case::p2wsh(ENCODE_FORMS[6])]
#[case::p2tr(ENCODE_FORMS[7])]
fn address_encode_runs_with_required_args(#[case] form: EncodeForm) {
    let run = run_anvil(
        &[
            "address",
            "encode",
            form.kind,
            form.input,
            "--profile",
            "mainnet",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(
        run.code,
        Some(0),
        "address encode {} must run to success; stderr: {}",
        form.kind,
        run.stderr
    );
    let report = json_stdout(&run);
    let address = report["address"].as_str().expect("address string");
    assert!(
        address.starts_with(form.expected_prefix),
        "address {address} must start with {}",
        form.expected_prefix
    );
    if !form.expected_address.is_empty() {
        assert_eq!(address, form.expected_address, "fixture address match");
    }
}

/// The data-refusal class stays reachable through the same surface:
/// malformed encode input is exit 3, never a parse-time abort.
#[test]
fn address_encode_malformed_input_is_data_error() {
    let run = run_anvil(
        &["address", "encode", "p2pkh", "abcd", "--profile", "mainnet"],
        None,
    );
    assert_eq!(run.code, Some(3), "malformed hash160 is a data error");
    assert!(run.stdout.is_empty());
    assert!(!run.stderr.is_empty());
}

/// A missing required `--profile` is still a usage error (exit 2): dropping
/// the global flag must not silently default the profile.
#[test]
fn address_encode_without_required_profile_is_usage_error() {
    let run = run_anvil(
        &["address", "encode", "p2pkh", FIXTURE_HASH160_COMPRESSED],
        None,
    );
    assert_eq!(
        run.code,
        Some(2),
        "missing required --profile is a usage error"
    );
    assert!(run.stdout.is_empty());
}

/// The public-key input material of the decompress forms (fixture
/// pubkey-decompress/compressed-to-uncompressed and its own uncompressed
/// form; Coinbin MIT (c) 2014 OutCast3k, commit cda4559). Expected values
/// are Coinbin's captured outputs, never the binary's own.
const DECOMPRESS_INPUTS: &[(&str, &str)] = &[
    (
        FIXTURE_PUBKEY_COMPRESSED,
        "043a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820f2668c876be4a49aa4de5241a9f6edc967541042cf70e8eaa14aa488926c0806",
    ),
    (FIXTURE_PUBKEY_UNCOMPRESSED, FIXTURE_PUBKEY_UNCOMPRESSED),
];

/// `anvil key decompress` runs on both key forms (the fixture case and the
/// idempotent uncompressed case): exit 0 and the 65-byte uncompressed hex.
#[rstest]
#[case::fixture_compressed(0)]
#[case::idempotent_uncompressed(1)]
fn key_decompress_runs_on_serialized_pubkeys(#[case] index: usize) {
    let (input, expected) = DECOMPRESS_INPUTS[index];
    let run = run_anvil(&["key", "decompress", input, "--format", "json"], None);
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let report = json_stdout(&run);
    let uncompressed = report["pubkey_uncompressed"].as_str().expect("hex string");
    assert_eq!(
        uncompressed.len(),
        130,
        "65-byte key renders as 130 hex chars"
    );
    if !expected.is_empty() {
        assert_eq!(uncompressed, expected);
    }
}

/// `anvil key decompress` reads `-` from standard input like every other
/// input slot.
#[test]
fn key_decompress_reads_stdin_dash() {
    let run = run_anvil(
        &["key", "decompress", "-", "--format", "json"],
        Some(FIXTURE_PUBKEY_COMPRESSED),
    );
    assert_eq!(run.code, Some(0), "stderr: {}", run.stderr);
    let report = json_stdout(&run);
    assert_eq!(report["pubkey_uncompressed"], FIXTURE_PUBKEY_UNCOMPRESSED);
}

/// Malformed key material is a typed data refusal (exit 3), matching
/// Coinbin's `pubkeydecompress` false return.
#[rstest]
#[case::bad_hex("zz")]
#[case::wrong_length("02ab")]
// An x-coordinate beyond the field prime: 33 bytes of shape, no curve point.
#[case::not_a_curve_point("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")]
fn key_decompress_malformed_keys_are_data_errors(#[case] input: &str) {
    let run = run_anvil(&["key", "decompress", input], None);
    assert_eq!(run.code, Some(3), "malformed key {input} is a data error");
    assert!(run.stdout.is_empty());
    assert!(!run.stderr.is_empty());
}
