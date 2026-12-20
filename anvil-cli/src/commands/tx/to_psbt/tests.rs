//! `anvil tx to-psbt` tests: the BIP 143 fixture constructs and round
//! trips through the existing PSBT seams; the profile boundary and the
//! wrong-network refusal are pinned; randomized unsigned transactions
//! round trip.

use super::run;
use crate::cli::{
    Cli, Format, PsbtEditOp, PsbtEncoding, PsbtInspectArgs, PsbtSource, TxToPsbtArgs,
};
use crate::error::CliError;
use crate::test_util::{random_below, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash as _;
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use clap::Parser as _;
use randomness::Rng;
use randomness::distributions::{Distribution as _, StandardUniform};
use rstest::rstest;

/// BIP 143 native P2WPKH example, unsigned form (the fixture the tx tests
/// and the construct seam share; provenance in anvil-core/src/fixtures.rs).
const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

fn to_psbt_args(tx: &str, profile: ChainProfile) -> TxToPsbtArgs {
    TxToPsbtArgs {
        tx: tx.to_owned(),
        profile,
    }
}

/// The BIP 143 fixture converts, and the emitted base64 parses back with
/// the byte-identical unsigned transaction.
#[test]
fn bip143_fixture_to_psbt_parses_back_with_the_same_unsigned_tx() {
    let output = run(to_psbt_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("the BIP 143 unsigned tx constructs");
    assert_eq!(output.exit_code, 0);
    let parsed = anvil_psbt::parse_base64(output.stdout.trim()).expect("stdout is PSBT base64");
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).unwrap();
    let tx = anvil_core::parse_tx(&raw).unwrap();
    assert_eq!(parsed.unsigned_tx, tx);
}

/// The stderr JSON names the profile, the txid, and the per-input
/// known/unknown UTXO summary (the creator role records no UTXO data).
#[test]
fn the_report_names_the_utxo_state_per_input() {
    let output = run(to_psbt_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("the BIP 143 unsigned tx constructs");
    let parsed: serde_json::Value =
        serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
    let raw = Vec::from_hex(BIP143_P2WPKH_UNSIGNED_HEX).unwrap();
    let tx = anvil_core::parse_tx(&raw).unwrap();
    assert_eq!(parsed["profile"], "Mainnet");
    assert_eq!(parsed["txid"], tx.compute_txid().to_string());
    assert_eq!(parsed["input_count"], 2);
    assert_eq!(parsed["output_count"], 2);
    assert_eq!(parsed["inputs"].as_array().unwrap().len(), 2);
    for (index, row) in parsed["inputs"].as_array().unwrap().iter().enumerate() {
        assert_eq!(row["index"], index);
        assert_eq!(
            row["outpoint_txid"],
            tx.input[index].previous_output.txid.to_string()
        );
        assert_eq!(row["sequence"], tx.input[index].sequence.to_consensus_u32());
        assert_eq!(row["utxo"]["knowledge"], "unknown");
    }
    // The stdout channel carries the PSBT, not the report; stderr carries
    // the report, not the PSBT.
    assert!(output.stdout.starts_with("cHNidP8"));
    assert!(!output.stderr.contains("cHNidP8"));
}

/// The constructed PSBT feeds the existing inspect seam: inputs line up,
/// and the fee view stays unknown because no UTXO data is known (a number
/// is never fabricated, spec section 8).
#[test]
fn constructed_psbt_round_trips_through_the_existing_inspect() {
    let output = run(to_psbt_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("the BIP 143 unsigned tx constructs");
    let inspect_output = crate::commands::psbt::inspect(PsbtInspectArgs {
        psbt: output.stdout.trim().to_owned(),
        profile: ChainProfile::Mainnet,
        encoding: PsbtEncoding::Auto,
        format: Format::Human,
    })
    .expect("the constructed PSBT inspects");
    assert_eq!(inspect_output.exit_code, 0);
    assert!(inspect_output.stdout.contains("inputs: 2"));
    assert!(inspect_output.stdout.contains("outputs: 2"));
    assert!(inspect_output.stdout.contains("fee: unknown (2 missing)"));
}

/// The profile-network mismatch refusal through the constructed PSBT: a
/// testnet address against the mainnet profile is a data error naming
/// both profiles (spec section 20) -- the construct seam inherits the
/// workbench's checks, it does not bypass them.
#[test]
fn constructed_psbt_refuses_a_wrong_network_address_downstream() {
    let output = run(to_psbt_args(
        BIP143_P2WPKH_UNSIGNED_HEX,
        ChainProfile::Mainnet,
    ))
    .expect("the BIP 143 unsigned tx constructs");
    let error = crate::commands::psbt::edit::run(crate::cli::PsbtEditArgs {
        op: PsbtEditOp::AddOutput {
            psbt_source: PsbtSource {
                psbt: output.stdout.trim().to_owned(),
                encoding: PsbtEncoding::Auto,
            },
            profile: ChainProfile::Mainnet,
            address_or_script: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_owned(),
            value_sats: 1000,
        },
    })
    .expect_err("a testnet address never passes on mainnet");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    // The refusal names both profiles (canonical capitalized names).
    assert!(error.to_string().contains("Mainnet"));
    assert!(error.to_string().contains("Testnet3"));
}

/// The profile is never guessed: omitting `--profile` is a usage error.
#[test]
fn profile_is_required_at_the_clap_boundary() {
    let error = Cli::try_parse_from(["anvil", "tx", "to-psbt", "0100"])
        .expect_err("a to-psbt without --profile must not parse");
    assert_eq!(error.exit_code(), 2);
}

/// A transaction that is not unsigned (a scriptSig present) is the typed
/// data error, exit 3.
#[test]
fn a_signed_transaction_is_refused() {
    // The Coinbin signed vector: its scriptSig is non-empty.
    let signed_hex = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";
    let error = run(to_psbt_args(signed_hex, ChainProfile::Mainnet))
        .expect_err("a signed transaction is not a creator input");
    assert!(matches!(error, CliError::Data(_)), "exit code 3: {error}");
    assert!(error.to_string().contains("scriptSig"));
}

/// A random unsigned transaction converts, and the emitted PSBT parses
/// back with the byte-identical unsigned tx (base64 and hex forms).
#[rstest]
#[trace]
fn randomized_unsigned_transactions_round_trip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..8 {
        let tx = random_unsigned_tx(&mut rng);
        let hex = bitcoin::consensus::serialize(&tx).to_lower_hex_string();
        let output = run(to_psbt_args(&hex, ChainProfile::Regtest)).unwrap();
        let parsed = anvil_psbt::parse_base64(output.stdout.trim()).unwrap();
        assert_eq!(parsed.unsigned_tx, tx);
        let report: serde_json::Value =
            serde_json::from_str(&output.stderr).expect("stderr is valid JSON");
        assert_eq!(report["txid"], tx.compute_txid().to_string());
        assert_eq!(report["inputs"].as_array().unwrap().len(), tx.input.len());
    }
}

/// A random unsigned transaction of 1..=3 inputs and outputs, empty
/// scriptSigs and witnesses (the shape every raw wallet export has).
fn random_unsigned_tx(rng: &mut impl Rng) -> Transaction {
    let input_count = 1 + random_below(rng, 3);
    let output_count = 1 + random_below(rng, 3);
    let inputs = (0..input_count)
        .map(|_| {
            let vout: u32 = StandardUniform.sample(rng);
            TxIn {
                previous_output: OutPoint::new(random_txid(rng), vout % 3),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(StandardUniform.sample(rng)),
                witness: Witness::default(),
            }
        })
        .collect();
    let outputs = (0..output_count)
        .map(|_| {
            let sats: u64 = StandardUniform.sample(rng);
            TxOut {
                value: Amount::from_sat(100 + sats % 10_000),
                script_pubkey: ScriptBuf::from_hex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
                    .unwrap(),
            }
        })
        .collect();
    let version_byte: u8 = StandardUniform.sample(rng);
    let height_byte: u8 = StandardUniform.sample(rng);
    Transaction {
        version: Version(1 + i32::from(version_byte % 2)),
        lock_time: LockTime::from_consensus(u32::from(height_byte) % 500),
        input: inputs,
        output: outputs,
    }
}

fn random_txid(rng: &mut impl Rng) -> Txid {
    let bytes: Vec<u8> = (0..32).map(|_| StandardUniform.sample(rng)).collect();
    let array: [u8; 32] = bytes.try_into().expect("32 bytes requested");
    Txid::from_byte_array(array)
}
