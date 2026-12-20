//! Tests for `anvil tx replay-mark`: the canonical zero-value OP_RETURN
//! append, the payload source group (no silent default), the fee view
//! (exact when prevouts cover every input, unknown otherwise), and
//! invalidation tracking. Fixture hex is pinned with provenance as in
//! commands/tx/tests.rs.

use super::run;
use crate::cli::{ReplayMarkArgs, ReplayMarkPayload};
use crate::error::CliError;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::Transaction;
use bitcoin::consensus::Decodable as _;
use bitcoin::hex::{DisplayHex as _, FromHex};
use clap::Parser as _;
use rstest::rstest;
use serde_json::Value;
use std::io::Cursor;

/// BIP 143 native P2WPKH unsigned transaction: 2 inputs (empty scriptSigs),
/// 2 outputs, locktime 17 (same fixture as commands/tx/edit tests).
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

/// Coinbin test 18, signed, mainnet (MIT, (c) 2014 OutCast3k): one input
/// whose scriptSig carries signature material.
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

fn payload_hex(hex: &str) -> ReplayMarkPayload {
    ReplayMarkPayload {
        payload_hex: Some(hex.to_owned()),
        message: None,
        default_mark: false,
    }
}

fn mark_args(tx: &str, payload: ReplayMarkPayload) -> ReplayMarkArgs {
    ReplayMarkArgs {
        tx: tx.to_owned(),
        profile: anvil_chain::ChainProfile::Mainnet,
        payload,
        prevout: Vec::new(),
    }
}

fn parse_marked(output: &crate::output::Output) -> Transaction {
    Transaction::consensus_decode(&mut Cursor::new(
        Vec::<u8>::from_hex(output.stdout.trim()).expect("marked payload is hex"),
    ))
    .expect("marked payload decodes")
}

fn report_of(output: &crate::output::Output) -> Value {
    serde_json::from_str(&output.stderr).expect("stderr is valid JSON")
}

/// The default mark: 81-byte domain-separation payload, zero value, 84-byte
/// script, the standardness warning for the over-80 payload, and a fee
/// unknown-with-missing-count when no prevout values were supplied.
#[test]
fn default_mark_appends_the_documented_op_return() {
    let output = run(mark_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        ReplayMarkPayload {
            payload_hex: None,
            message: None,
            default_mark: true,
        },
    ))
    .expect("replay-mark succeeds");
    let marked = parse_marked(&output);
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    // Exactly one output appended, zero value, the 84-byte minimal push.
    assert_eq!(marked.output.len(), original.output.len() + 1);
    let appended = marked.output.last().unwrap();
    assert_eq!(appended.value, bitcoin::Amount::ZERO);
    assert_eq!(appended.script_pubkey.len(), 84);
    let script = appended.script_pubkey.as_bytes();
    assert_eq!(script[0], 0x6a, "OP_RETURN");
    assert_eq!(script[1], 0x4c, "OP_PUSHDATA1 for 81 bytes");
    assert_eq!(script[2], 81);
    // Nothing else changed: inputs, locktime, version, output order.
    assert_eq!(&marked.output[..2], &original.output[..]);
    assert_eq!(marked.input, original.input);
    assert_eq!(marked.lock_time, original.lock_time);
    assert_eq!(marked.version, original.version);

    let report = report_of(&output);
    assert_eq!(report["profile"], "Mainnet");
    assert_eq!(report["payload_bytes"], 81);
    assert_eq!(report["op_return_index"], 2);
    let vsize_before = report["vsize_before"].as_u64().expect("vsize before");
    let vsize_after = report["vsize_after"].as_u64().expect("vsize after");
    assert_eq!(vsize_after - vsize_before, 93);
    assert_eq!(report["fee"]["status"], "unknown");
    assert_eq!(report["fee"]["missing_count"], 2);
    assert_eq!(report["warnings"][0], "NonstandardOpReturnPayload");
    assert_eq!(report["warnings"].as_array().map(Vec::len), Some(1));
    assert!(report["invalidated_inputs"].as_array().unwrap().is_empty());
}

/// Explicit hex and message payloads: exactly the user's bytes, no warning
/// below the standardness limit, and the fee delta of a zero-value append
/// is zero satoshis.
#[test]
fn explicit_payloads_are_exactly_the_user_bytes() {
    let output = run(mark_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        payload_hex("deadbeef"),
    ))
    .expect("replay-mark succeeds");
    let marked = parse_marked(&output);
    assert_eq!(
        marked
            .output
            .last()
            .unwrap()
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a04deadbeef"
    );
    let report = report_of(&output);
    assert_eq!(report["payload_bytes"], 4);
    assert_eq!(report["warnings"].as_array().map(Vec::len), Some(0));
    assert_eq!(report["fee"]["status"], "unknown");

    let output = run(mark_args(BIP143_P2WPKH_UNSIGNED_HEX, payload_hex("4869")))
        .expect("replay-mark succeeds");
    assert_eq!(report_of(&output)["payload_bytes"], 2);

    let message_payload = ReplayMarkPayload {
        payload_hex: None,
        message: Some("split".to_owned()),
        default_mark: false,
    };
    let output =
        run(mark_args(BIP143_P2WPKH_UNSIGNED_HEX, message_payload)).expect("replay-mark succeeds");
    let marked = parse_marked(&output);
    assert_eq!(
        marked
            .output
            .last()
            .unwrap()
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a0573706c6974"
    );
    assert_eq!(report_of(&output)["payload_bytes"], 5);
}

/// With prevout values covering every input, the fee view is exact: the
/// fee in satoshis is unchanged (the mark adds zero), the rate drops
/// because the transaction grows by the marked output's 93 vbytes.
#[test]
fn fee_view_is_exact_when_prevouts_cover() {
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    let specs: Vec<String> = original
        .input
        .iter()
        .map(|input| {
            format!(
                "{}:{}:{}",
                input.previous_output.txid,
                input.previous_output.vout,
                if input.previous_output.vout == 0 {
                    6_000_000_000_u64
                } else {
                    3_000_000_000
                }
            )
        })
        .collect();
    let payload_args = ReplayMarkArgs {
        prevout: specs,
        ..mark_args(
            BIP143_P2WPKH_UNSIGNED_HEX,
            ReplayMarkPayload {
                payload_hex: None,
                message: None,
                default_mark: true,
            },
        )
    };
    let output = run(payload_args).expect("replay-mark succeeds");
    let report = report_of(&output);
    let input_sum = 9_000_000_000_u64;
    let output_sum: u64 = original.output.iter().map(|out| out.value.to_sat()).sum();
    assert_eq!(report["fee"]["status"], "exact");
    assert_eq!(report["fee"]["fee_sats"], input_sum - output_sum);
    assert_eq!(report["fee"]["fee_delta_sats"], 0);
    let before: u64 = report["fee"]["sat_per_vbyte_floor_before"]
        .as_u64()
        .expect("rate before");
    let after: u64 = report["fee"]["sat_per_vbyte_floor_after"]
        .as_u64()
        .expect("rate after");
    assert!(before >= after, "the rate drops as the transaction grows");
}

/// The Coinbin signed fixture's tracked signature is reported invalidated
/// by the append (the output set changed).
#[test]
fn tracked_signatures_are_reported_invalidated() {
    let output = run(mark_args(COINBIN_MAINNET_SIGNED_HEX, payload_hex("00")))
        .expect("replay-mark succeeds");
    let report = report_of(&output);
    assert_eq!(report["invalidated_inputs"][0]["index"], 0);
    assert_eq!(
        report["invalidated_inputs"][0]["reason"],
        "OutputSetChanged"
    );
}

/// Clap enforces the payload source group: no flag or two flags at once is
/// a usage error (2), never a silent default.
#[test]
fn payload_source_is_required_and_single() {
    let none = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "replay-mark",
        "00",
        "--profile",
        "mainnet",
    ])
    .expect_err("no payload source is a usage error");
    assert_eq!(none.exit_code(), 2);

    let two = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "replay-mark",
        "00",
        "--profile",
        "mainnet",
        "--payload-hex",
        "aa",
        "--default-mark",
    ])
    .expect_err("two payload sources are a usage error");
    assert_eq!(two.exit_code(), 2);
}

/// Malformed inputs are data errors: bad hex payload, bad tx hex.
#[test]
fn malformed_inputs_are_data_errors() {
    let error = run(mark_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        payload_hex("not-hex"),
    ))
    .expect_err("malformed payload hex must fail");
    assert!(matches!(error, CliError::Data(_)));
    let error = run(mark_args("zz", payload_hex("aa"))).expect_err("malformed tx hex must fail");
    assert!(matches!(error, CliError::Data(_)));
}

/// Randomized payload sizes: the appended script always follows the
/// minimal-push rule (direct push up to 75 bytes, OP_PUSHDATA1 above), and
/// the reported payload length matches the bytes.
#[rstest]
#[trace]
fn randomized_payloads_follow_the_push_rule(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..8 {
        let len = random_below(&mut rng, 256);
        let data: Vec<u8> = (0..len).map(|_| 0xbb).collect();
        let hex = data.to_lower_hex_string();
        let output = run(mark_args(BIP143_P2WPKH_UNSIGNED_HEX, payload_hex(&hex)))
            .expect("replay-mark succeeds");
        let marked = parse_marked(&output);
        let script = marked.output.last().unwrap().script_pubkey.len();
        let expected = if len <= 75 { len + 2 } else { len + 3 };
        assert_eq!(script, expected, "payload of {len} bytes");
        assert_eq!(report_of(&output)["payload_bytes"], len);
    }
}
