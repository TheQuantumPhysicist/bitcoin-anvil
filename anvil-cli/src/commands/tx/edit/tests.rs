//! Tests for `anvil tx edit`: order preservation (never-reorder), invalidation
//! reporting, permutation semantics, and malformed-argument handling. Fixture
//! hex is pinned with provenance as in commands/tx/tests.rs.

use super::*;
use crate::cli::{EditArgs, EditOp, TxSource};
use crate::error::CliError;
use crate::test_util::{random_below, random_seed, rng_from};
use bitcoin::consensus::Decodable as _;
use clap::Parser as _;
use rstest::rstest;
use std::io::Cursor;

/// Coinbin test 18, signed, mainnet (MIT, (c) 2014 OutCast3k): one input whose
/// scriptSig carries signature material, one P2PKH output.
const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// BIP 143 native P2WPKH unsigned transaction: 2 inputs (empty scriptSigs),
/// 2 outputs, locktime 17.
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

/// The BIP 173 example P2WPKH address for hash160 751e76...bd6.
const BIP173_P2WPKH_ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

fn edit_args(op: EditOp) -> EditArgs {
    EditArgs { op }
}

fn with_tx(make_op: impl FnOnce(TxSource) -> EditOp, tx: &str) -> EditArgs {
    edit_args(make_op(TxSource { tx: tx.to_owned() }))
}

/// Parses an edited-hex stdout payload into a Transaction.
fn parse_output(output: &crate::output::Output) -> bitcoin::Transaction {
    let hex = output.stdout.trim();
    bitcoin::Transaction::consensus_decode(&mut Cursor::new(
        Vec::<u8>::from_hex(hex).expect("edited payload is hex"),
    ))
    .expect("edited payload decodes")
}

#[test]
fn add_input_appends_and_preserves_existing_order() {
    let output = run(with_tx(
        |tx_source| EditOp::AddInput {
            tx_source,
            txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
            vout: 2,
            script_sig_hex: String::new(),
            sequence: 0xffff_ffff,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    assert!(output.stderr.is_empty(), "unsigned input: no invalidations");
    let edited = parse_output(&output);
    assert_eq!(edited.input.len(), 3);
    // The two original inputs survive byte-exactly and in order.
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    assert_eq!(&edited.input[..2], &original.input[..]);
    assert_eq!(edited.output, original.output);
    assert_eq!(edited.lock_time, original.lock_time);
}

#[test]
fn add_output_from_address_yields_exact_script_and_sats() {
    let output = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: BIP173_P2WPKH_ADDRESS.to_owned(),
            value_sats: 546,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let edited = parse_output(&output);
    assert_eq!(edited.output.len(), 3);
    assert_eq!(edited.output[2].value.to_sat(), 546);
    assert_eq!(
        edited.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );
}

#[test]
fn add_output_from_script_hex_yields_same_script() {
    let output = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
            value_sats: 546,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let edited = parse_output(&output);
    // Address and script-hex forms agree on the scriptPubKey.
    assert_eq!(
        edited.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );
}

#[test]
fn add_output_rejects_value_above_consensus_cap() {
    let too_much = bitcoin::Amount::MAX_MONEY.to_sat() + 1;
    let error = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
            value_sats: too_much,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("above-cap value must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn remove_output_reports_tracked_invalidation_on_stderr() {
    let output = run(with_tx(
        |tx_source| EditOp::RemoveOutput {
            tx_source,
            index: 0,
        },
        COINBIN_MAINNET_SIGNED_HEX,
    ))
    .expect("edit succeeds");
    // The signed input's tracked signature is invalidated by the output-set
    // change; the report is JSON on stderr, never on stdout.
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["invalidated_inputs"][0]["index"], 0);
    assert_eq!(
        report["invalidated_inputs"][0]["reason"],
        "OutputSetChanged"
    );
    let edited = parse_output(&output);
    assert_eq!(edited.output.len(), 0);
}

/// Reordering invalidates every tracked signature (signatures commit to
/// the outpoint order), so the composed reorder reports them on stderr
/// with final-arrangement indices: the user accepts them knowingly; the
/// tool never reorders on its own.
#[test]
fn reorder_reports_tracked_invalidation_on_stderr() {
    // The Coinbin fixture has one signed input; adding a second (unsigned)
    // input makes tracked = [0], then the swap moves the signed input to
    // position 1.
    let added = run(with_tx(
        |tx_source| EditOp::AddInput {
            tx_source,
            txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
            vout: 2,
            script_sig_hex: String::new(),
            sequence: 0xffff_ffff,
        },
        COINBIN_MAINNET_SIGNED_HEX,
    ))
    .expect("add-input succeeds");
    let output = run(with_tx(
        |tx_source| EditOp::ReorderInputs {
            tx_source,
            order: vec![1, 0],
        },
        added.stdout.trim(),
    ))
    .expect("swap succeeds");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["invalidated_inputs"][0]["index"], 1);
    assert_eq!(report["invalidated_inputs"][0]["reason"], "InputSetChanged");
    assert_eq!(
        report["invalidated_inputs"].as_array().map(Vec::len),
        Some(1)
    );
}

#[test]
fn remove_input_out_of_range_is_data_error() {
    let error = run(with_tx(
        |tx_source| EditOp::RemoveInput {
            tx_source,
            index: 5,
        },
        COINBIN_MAINNET_SIGNED_HEX,
    ))
    .expect_err("index 5 of 1 input must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn set_version_and_locktime_and_sequence_take_effect() {
    let versioned = run(with_tx(
        |tx_source| EditOp::SetVersion {
            tx_source,
            new_version: 2,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    assert_eq!(parse_output(&versioned).version.0, 2);

    let locked = run(with_tx(
        |tx_source| EditOp::SetLocktime {
            tx_source,
            locktime: 650_000,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    assert_eq!(parse_output(&locked).lock_time.to_consensus_u32(), 650_000);

    let sequenced = run(with_tx(
        |tx_source| EditOp::SetSequence {
            tx_source,
            index: 1,
            sequence: 0,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    assert_eq!(
        parse_output(&sequenced).input[1]
            .sequence
            .to_consensus_u32(),
        0
    );
}

#[test]
fn set_version_reports_the_field_edit_for_the_legacy_signature() {
    // The COINBIN fixture signs under SIGHASH_ALL in the legacy era,
    // and the legacy preimage is the modified full serialization: its
    // FIRST bytes are the version, so the version edit invalidates it
    // exactly as any era's would (Core interpreter.cpp).
    let output = run(with_tx(
        |tx_source| EditOp::SetVersion {
            tx_source,
            new_version: 2,
        },
        COINBIN_MAINNET_SIGNED_HEX,
    ))
    .expect("edit succeeds");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(
        report["invalidated_inputs"][0]["reason"],
        serde_json::json!({"FieldEdited": "Version"})
    );
}

#[test]
fn reorder_identity_is_byte_identical() {
    let output = run(with_tx(
        |tx_source| EditOp::ReorderInputs {
            tx_source,
            order: vec![0, 1],
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("identity reorder succeeds");
    assert_eq!(output.stdout.trim(), BIP143_P2WPKH_UNSIGNED_HEX);
    let outputs = run(with_tx(
        |tx_source| EditOp::ReorderOutputs {
            tx_source,
            order: vec![0, 1],
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("identity reorder succeeds");
    assert_eq!(outputs.stdout.trim(), BIP143_P2WPKH_UNSIGNED_HEX);
}

#[test]
fn reorder_swaps_inputs_exactly() {
    let output = run(with_tx(
        |tx_source| EditOp::ReorderInputs {
            tx_source,
            order: vec![1, 0],
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("swap succeeds");
    let edited = parse_output(&output);
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    assert_eq!(edited.input[0], original.input[1]);
    assert_eq!(edited.input[1], original.input[0]);
    assert_eq!(edited.output, original.output);
    assert!(output.stderr.is_empty(), "reorder is user-committed");
}

#[rstest]
#[case::wrong_length(&[0])]
#[case::duplicate(&[0, 0])]
#[case::out_of_range(&[0, 2])]
fn reorder_rejects_non_permutations(#[case] order: &[usize]) {
    let error = run(with_tx(
        |tx_source| EditOp::ReorderInputs {
            tx_source,
            order: order.to_vec(),
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("non-permutation must fail");
    assert!(matches!(error, CliError::Data(_)));
}

#[test]
fn other_operations_never_reorder() {
    // Adding an output and setting fields must leave the input and output
    // lists in their original order (spec section 8).
    let outputs = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
            value_sats: 1,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let edited = parse_output(&outputs);
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    assert_eq!(&edited.output[..2], &original.output[..]);
    assert_eq!(edited.input, original.input);
}

#[rstest]
#[trace]
fn random_permutations_preserve_multiset_of_inputs(random_seed: u64) {
    // Build a 4-input transaction from the Coinbin fixture by three
    // add-input edits, then apply every rotation and a few random
    // permutations: the edited inputs must be exactly the originals in the
    // requested order, every time.
    let mut rng = rng_from(random_seed);
    let mut hex = COINBIN_MAINNET_SIGNED_HEX.to_owned();
    for extra_vout in 1..=3u32 {
        let output = run(with_tx(
            |tx_source| EditOp::AddInput {
                tx_source,
                txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
                vout: extra_vout,
                script_sig_hex: "51".to_owned(),
                sequence: 0xffff_ffff,
            },
            &hex,
        ))
        .expect("add-input succeeds");
        hex = output.stdout.trim().to_owned();
    }
    let four_input =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(&hex).expect("hex")).expect("edited tx parses");
    assert_eq!(four_input.input.len(), 4);

    // Permutations: the four rotations plus one deterministic shuffle.
    let mut orders: Vec<Vec<usize>> = (0..4)
        .map(|shift| (0..4).map(|index| (index + shift) % 4).collect())
        .collect();
    // One Fisher-Yates shuffle from the seeded stream, so the run is
    // randomized yet reproducible (#[trace] prints the seed on failure).
    let mut shuffle: Vec<usize> = (0..4).collect();
    for index in (1..4).rev() {
        let swap_at = random_below(&mut rng, index + 1);
        shuffle.swap(index, swap_at);
    }
    orders.push(shuffle);
    orders.push(vec![3, 1, 0, 2]);

    for order in &orders {
        let output = run(with_tx(
            |tx_source| EditOp::ReorderInputs {
                tx_source,
                order: order.clone(),
            },
            &hex,
        ))
        .expect("validated permutation succeeds");
        let edited = parse_output(&output);
        let expected: Vec<bitcoin::TxIn> = order
            .iter()
            .map(|&old| four_input.input[old].clone())
            .collect();
        assert_eq!(edited.input, expected, "order {order:?}");
        // Non-input parts are untouched by a reorder.
        assert_eq!(edited.output, four_input.output);
        assert_eq!(edited.lock_time, four_input.lock_time);
    }
}

#[test]
fn repeated_runs_are_deterministic() {
    let first = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
            value_sats: 546,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("first run");
    let second = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
            value_sats: 546,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("second run");
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(first.stderr, second.stderr);
}

#[test]
fn malformed_tx_hex_is_data_error() {
    let error = run(with_tx(
        |tx_source| EditOp::SetVersion {
            tx_source,
            new_version: 2,
        },
        "not-hex",
    ))
    .expect_err("malformed hex must fail");
    assert!(matches!(error, CliError::Data(_)));
}

/// The compressed generator public key (same constant as commands/key tests).
const GENERATOR_PUBKEY_COMPRESSED: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// A testnet3 address built from the library seam, rejected against
/// --profile mainnet: the error names both sides (spec section 20).
#[test]
fn add_output_rejects_wrong_network_address_naming_both_sides() {
    let pubkey = anvil_keys::pubkey::from_hex(GENERATOR_PUBKEY_COMPRESSED).expect("valid key");
    let testnet_address =
        anvil_keys::pubkey::p2wpkh_address(&pubkey, anvil_chain::ChainProfile::Testnet3)
            .expect("testnet derivation")
            .to_string();
    let error = run(with_tx(
        |tx_source| EditOp::AddOutput {
            tx_source,
            profile: anvil_chain::ChainProfile::Mainnet,
            address_or_script: testnet_address,
            value_sats: 546,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("wrong-network address must fail");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let message = error.to_string();
    assert!(
        message.contains("Mainnet"),
        "names the asked-for profile: {message}"
    );
    assert!(
        message.contains("Testnet3"),
        "names a valid profile: {message}"
    );
}

#[test]
fn add_output_requires_the_profile_flag() {
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "edit",
        "add-output",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "1000",
        "--tx",
        "abcd",
    ])
    .expect_err("missing --profile is a usage error");
    assert_eq!(error.exit_code(), 2);
}

/// OP_RETURN on the tx layer matches the psbt semantics exactly: zero value
/// default, minimal push, and the standardness warning for a payload above
/// 80 bytes (the 81-byte acceptance case makes an 84-byte script).
#[test]
fn add_op_return_zero_value_default_and_standardness_warning() {
    let output = run(with_tx(
        |tx_source| EditOp::AddOpReturn {
            tx_source,
            data_hex: "aa".repeat(81),
            value: None,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["warnings"][0], "NonstandardOpReturnPayload");
    assert_eq!(report["warnings"].as_array().map(Vec::len), Some(1));
    let edited = parse_output(&output);
    let script = edited.output.last().expect("an output was appended");
    assert_eq!(script.value.to_sat(), 0);
    let script = script.script_pubkey.as_bytes();
    assert_eq!(script.len(), 84);
    assert_eq!(script[0], 0x6a, "OP_RETURN");
    assert_eq!(script[1], 0x4c, "OP_PUSHDATA1 for 81 bytes");
    assert_eq!(script[2], 81);
}

#[test]
fn add_op_return_nonzero_value_warns() {
    let output = run(with_tx(
        |tx_source| EditOp::AddOpReturn {
            tx_source,
            data_hex: "deadbeef".to_owned(),
            value: Some(1000),
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["warnings"][0], "NonzeroOpReturnValue");
    let edited = parse_output(&output);
    assert_eq!(edited.output[2].value.to_sat(), 1000);
}

#[test]
fn add_op_return_over_the_push_limit_is_data_error() {
    let error = run(with_tx(
        |tx_source| EditOp::AddOpReturn {
            tx_source,
            data_hex: "aa".repeat(256),
            value: None,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("256 bytes exceed the single-push limit");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn add_op_return_bad_data_hex_is_data_error() {
    let error = run(with_tx(
        |tx_source| EditOp::AddOpReturn {
            tx_source,
            data_hex: "not-hex".to_owned(),
            value: None,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("malformed data hex is a data error");
    assert!(matches!(error, CliError::Data(_)));
}

/// Raw scriptPubKey output: the bytes land exactly as given.
#[test]
fn add_script_output_pins_the_bytes() {
    let output = run(with_tx(
        |tx_source| EditOp::AddScriptOutput {
            tx_source,
            script_hex: "6a04deadbeef".to_owned(),
            value_sats: 0,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let edited = parse_output(&output);
    assert_eq!(edited.output[2].value.to_sat(), 0);
    assert_eq!(
        edited.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a04deadbeef"
    );
}

#[test]
fn add_script_output_malformed_hex_is_data_error() {
    let error = run(with_tx(
        |tx_source| EditOp::AddScriptOutput {
            tx_source,
            script_hex: "6a0".to_owned(),
            value_sats: 0,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("odd-length hex must fail");
    assert!(matches!(error, CliError::Data(_)));
}

/// The compressed generator point and three times the generator point
/// (BIP 340 test vector 0's public key); valid keys, fixed bytes (pinned
/// multisig script below).
const GENERATOR_PUBKEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const GENERATOR_3G_PUBKEY: &str =
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

#[test]
fn add_multisig_output_pins_the_script() {
    let output = run(with_tx(
        |tx_source| EditOp::AddMultisigOutput {
            tx_source,
            required: 1,
            pubkeys: vec![GENERATOR_PUBKEY.to_owned(), GENERATOR_3G_PUBKEY.to_owned()],
            value_sats: 1000,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    assert!(output.stderr.is_empty(), "2 keys: within standardness");
    let edited = parse_output(&output);
    let expected = format!("5121{GENERATOR_PUBKEY}21{GENERATOR_3G_PUBKEY}52ae");
    assert_eq!(edited.output[2].value.to_sat(), 1000);
    assert_eq!(
        edited.output[2]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        expected
    );
}

/// A bare multisig above the 3-key standardness limit is accepted with the
/// warning on stderr (spec section 9: surface, never refuse).
#[test]
fn add_multisig_output_warns_above_the_standard_key_count() {
    let keys: Vec<String> = (1..=4u8)
        .map(|scalar| {
            anvil_keys::pubkey::from_secret(
                &bitcoin::secp256k1::SecretKey::from_slice(&[scalar; 32])
                    .expect("small scalars are valid"),
                true,
            )
            .to_string()
        })
        .collect();
    let output = run(with_tx(
        |tx_source| EditOp::AddMultisigOutput {
            tx_source,
            required: 2,
            pubkeys: keys.clone(),
            value_sats: 1000,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("4 keys are consensus-legal");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["warnings"][0], "NonstandardBareMultisigKeys");
    assert_eq!(
        report["invalidated_inputs"].as_array().map(Vec::len),
        Some(0)
    );
    let edited = parse_output(&output);
    assert_eq!(edited.output[2].value.to_sat(), 1000);
}

#[rstest]
#[case::m_zero(0, 1)]
#[case::m_above_n(3, 2)]
#[case::n_over_consensus_limit(1, 21)]
fn add_multisig_output_refuses_degenerate_shapes(
    #[case] required: usize,
    #[case] key_count: usize,
) {
    // Deterministic valid keys (any 4 suffice for the m/n checks).
    let keys: Vec<String> = (1..=key_count as u8)
        .map(|scalar| {
            anvil_keys::pubkey::from_secret(
                &bitcoin::secp256k1::SecretKey::from_slice(&[scalar; 32])
                    .expect("small scalars are valid"),
                true,
            )
            .to_string()
        })
        .collect();
    let error = run(with_tx(
        |tx_source| EditOp::AddMultisigOutput {
            tx_source,
            required,
            pubkeys: keys,
            value_sats: 1000,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("degenerate m/n must fail");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
}

#[test]
fn add_multisig_output_rejects_malformed_pubkeys() {
    let error = run(with_tx(
        |tx_source| EditOp::AddMultisigOutput {
            tx_source,
            required: 1,
            pubkeys: vec!["abcd".to_owned()],
            value_sats: 1000,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("4 bytes are not a public key");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    let message = error.to_string();
    assert!(message.contains("--pubkey #1"), "names the key: {message}");
}

#[test]
fn replace_input_swaps_in_place_and_keeps_the_rest() {
    let output = run(with_tx(
        |tx_source| EditOp::ReplaceInput {
            tx_source,
            index: 0,
            txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
            vout: 2,
            script_sig_hex: String::new(),
            sequence: 0xffff_fffe,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let edited = parse_output(&output);
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    assert_eq!(edited.input.len(), 2, "replace never grows or shrinks");
    assert_eq!(
        edited.input[0].previous_output.txid.to_string(),
        "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec"
    );
    assert_eq!(edited.input[0].previous_output.vout, 2);
    assert_eq!(
        edited.input[0].sequence,
        bitcoin::Sequence::from_consensus(0xffff_fffe)
    );
    assert!(edited.input[0].script_sig.is_empty());
    // The replaced input sits at its own index; the survivor is
    // byte-identical and nothing else moved.
    assert_eq!(edited.input[1], original.input[1]);
    assert_eq!(edited.output, original.output);
    assert_eq!(edited.lock_time, original.lock_time);
    assert_eq!(edited.version, original.version);
    // The fixture is unsigned: no tracked signatures, no invalidations.
    assert!(output.stderr.is_empty());
}

#[test]
fn replace_input_reports_input_set_invalidation_for_tracked_signatures() {
    // The Coinbin signed fixture's only input carries signature material;
    // replacing it destroys that signature and the committed input set.
    let output = run(with_tx(
        |tx_source| EditOp::ReplaceInput {
            tx_source,
            index: 0,
            txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
            vout: 0,
            script_sig_hex: String::new(),
            sequence: 0xffff_ffff,
        },
        COINBIN_MAINNET_SIGNED_HEX,
    ))
    .expect("edit succeeds");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["invalidated_inputs"][0]["index"], 0);
    assert_eq!(report["invalidated_inputs"][0]["reason"], "InputSetChanged");
    // The replacement carries no scriptSig: the old signature is gone.
    let edited = parse_output(&output);
    assert!(edited.input[0].script_sig.is_empty());
}

#[test]
fn replace_output_swaps_in_place_and_keeps_the_rest() {
    let output = run(with_tx(
        |tx_source| EditOp::ReplaceOutput {
            tx_source,
            index: 1,
            script_hex: "6a04deadbeef".to_owned(),
            value_sats: 7,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect("edit succeeds");
    let edited = parse_output(&output);
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    assert_eq!(edited.output.len(), 2, "replace never grows or shrinks");
    assert_eq!(edited.output[0], original.output[0]);
    assert_eq!(edited.output[1].value.to_sat(), 7);
    assert_eq!(
        edited.output[1]
            .script_pubkey
            .as_bytes()
            .as_hex()
            .to_string(),
        "6a04deadbeef"
    );
    // Every signature commits to the output set, so the tracked
    // signatures of an unsigned fixture still report nothing.
    assert!(output.stderr.is_empty());
}

#[test]
fn replace_output_reports_output_set_invalidation_for_tracked_signatures() {
    let output = run(with_tx(
        |tx_source| EditOp::ReplaceOutput {
            tx_source,
            index: 0,
            script_hex: "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac".to_owned(),
            value_sats: 99_900_000,
        },
        COINBIN_MAINNET_SIGNED_HEX,
    ))
    .expect("edit succeeds");
    let report: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("report is valid JSON");
    assert_eq!(report["invalidated_inputs"][0]["index"], 0);
    assert_eq!(
        report["invalidated_inputs"][0]["reason"],
        "OutputSetChanged"
    );
}

#[test]
fn replace_indexes_out_of_range_are_data_errors() {
    let input_error = run(with_tx(
        |tx_source| EditOp::ReplaceInput {
            tx_source,
            index: 2,
            txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
            vout: 0,
            script_sig_hex: String::new(),
            sequence: 0xffff_ffff,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("input index 2 of 2 inputs is rejected");
    assert!(matches!(input_error, CliError::Data(_)), "exit code 3");
    assert!(input_error.to_string().contains("out of range"));
    let output_error = run(with_tx(
        |tx_source| EditOp::ReplaceOutput {
            tx_source,
            index: 2,
            script_hex: "6a".to_owned(),
            value_sats: 0,
        },
        BIP143_P2WPKH_UNSIGNED_HEX,
    ))
    .expect_err("output index 2 of 2 outputs is rejected");
    assert!(matches!(output_error, CliError::Data(_)), "exit code 3");
    assert!(output_error.to_string().contains("out of range"));
}

#[test]
fn replace_ops_parse_through_the_clap_boundary() {
    let parsed = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "edit",
        "replace-input",
        "1",
        "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec",
        "2",
        "",
        "4294967294",
        "--tx",
        "-",
    ])
    .expect("the documented shape parses");
    match parsed.command {
        crate::cli::Command::Tx(tx) => match tx.subcommand {
            crate::cli::TxSubcommand::Edit(edit) => match edit.op {
                EditOp::ReplaceInput {
                    tx_source,
                    index,
                    txid,
                    vout,
                    script_sig_hex,
                    sequence,
                } => {
                    assert_eq!(tx_source.tx, "-");
                    assert_eq!(index, 1);
                    assert_eq!(vout, 2);
                    assert_eq!(script_sig_hex, "");
                    assert_eq!(sequence, 0xffff_fffe);
                    assert_eq!(
                        txid,
                        "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec"
                    );
                }
                _ => panic!("wrong edit op"),
            },
            _ => panic!("wrong subcommand"),
        },
        _ => panic!("wrong command"),
    }
    let error = crate::cli::Cli::try_parse_from([
        "anvil",
        "tx",
        "edit",
        "replace-output",
        "1",
        "6a",
        "--tx",
        "-",
    ])
    .expect_err("replace-output without the value is a usage error");
    assert_eq!(error.exit_code(), 2, "usage error, not a data error");
}

/// Randomized sweep: replacing a random input of the 2-input fixture
/// always lands the new outpoint exactly at the requested index and
/// keeps the other input byte-identical.
#[rstest]
#[trace]
fn random_replacements_land_at_the_requested_index(random_seed: u64) {
    use randomness::distributions::uniform::SampleRange;
    let mut rng = rng_from(random_seed);
    let original =
        anvil_core::parse_tx(&Vec::<u8>::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).expect("hex"))
            .expect("fixture parses");
    for _ in 0..16 {
        let index = (0..2).sample_single(&mut rng).unwrap();
        let vout = (0..5u32).sample_single(&mut rng).unwrap();
        let output = run(with_tx(
            |tx_source| EditOp::ReplaceInput {
                tx_source,
                index,
                txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec".to_owned(),
                vout,
                script_sig_hex: String::new(),
                sequence: 0xffff_ffff,
            },
            BIP143_P2WPKH_UNSIGNED_HEX,
        ))
        .expect("edit succeeds");
        let edited = parse_output(&output);
        assert_eq!(edited.input[index].previous_output.vout, vout);
        let survivor = 1 - index;
        assert_eq!(edited.input[survivor], original.input[survivor]);
    }
}
