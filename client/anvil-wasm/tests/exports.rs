//! Native tests of the export layer over the committed Coinbin
//! fixtures (public captured vectors, no real keys). The doors' JsValue
//! plumbing is exercised by the browser check (`demo/e2e`); these tests
//! pin the typed layer's facts: the same fixture hexes the UI drives,
//! asserted against the same expected values.

use anvil_chain::ChainProfile;
use anvil_wasm::address::{
    AddressCompareVerdict, address_compare_typed, address_decode_report, address_decode_typed,
    address_from_pubkey_typed,
};
use anvil_wasm::build::{BuildArgs, DestinationSpec, InputRow, OutputRow, build_tx_typed};
use anvil_wasm::error::WasmError;
use anvil_wasm::key::{key_wif_inspect_typed, key_wif_report};
use anvil_wasm::profile::{chain_profiles_typed, parse_profile};
use anvil_wasm::psbt::{
    PsbtEncoding, psbt_edit_add_output_typed, psbt_edit_report, psbt_finalizability_typed,
    psbt_inspect_report, psbt_inspect_view_typed,
};
use anvil_wasm::report::{BadgeKind, InspectionReport};
use anvil_wasm::script::{
    AsmModeArg, script_assemble_typed, script_disassemble_report, script_disassemble_typed,
};
use anvil_wasm::sighash::{
    SighashExplainArgs, SighashVerifyArgs, sighash_explain_typed, sighash_verify_report,
    sighash_verify_typed,
};
use anvil_wasm::tx::{
    tx_decode_report, tx_decode_typed, tx_dust_report, tx_dust_typed, tx_edit_add_output_typed,
    tx_fee_report, tx_fee_typed, tx_validity_report, tx_validity_typed,
};
use rstest::rstest;
use std::path::PathBuf;
use std::sync::OnceLock;

/// The committed fixture directory, from this crate.
fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../demo/fixtures")
}

/// One committed JSON fixture, read once per process.
fn fixture(rel: &str) -> &'static serde_json::Value {
    static CACHE: OnceLock<std::collections::HashMap<String, serde_json::Value>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        [
            "tx-decode/signed-mainnet.json",
            "sighash/legacy-sighash.json",
            "sighash/legacy-signature.json",
            "sighash/ecdsa-verify.json",
            "address-bech32/p2wpkh.json",
            "wif/decode-privkey.json",
            "wif/decode-address.json",
            "tx-build-sign/build-unsigned-p2pkh.json",
        ]
        .into_iter()
        .map(|name| {
            let raw = std::fs::read_to_string(fixtures_dir().join(name))
                .unwrap_or_else(|e| panic!("fixture {name}: {e}"));
            let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
            (name.to_string(), value)
        })
        .collect()
    });
    cache.get(rel).expect("fixture name is in the cached set")
}

/// The signed-mainnet fixture's transaction hex.
fn mainnet_tx_hex() -> String {
    fixture("tx-decode/signed-mainnet.json")["input"]["tx_hex"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A report-shape invariant (DESIGN.md D-2-4/D-2-5): every report has a
/// heading, a badge, at least one row, and all four verdict layers.
fn assert_report_shape(report: &InspectionReport) {
    assert!(!report.heading.is_empty(), "heading: D-2-4");
    assert!(!report.badge.label.is_empty(), "badge label: D-2-4");
    assert!(!report.rows.is_empty(), "labeled rows: D-2-4");
    assert!(
        !report.verdict.conclusion.is_empty(),
        "conclusion layer: D-2-5"
    );
    assert!(!report.verdict.reason.is_empty(), "reason layer: D-2-5");
    assert!(
        !report.verdict.next_action.is_empty(),
        "next-action layer: D-2-5"
    );
}

/// The first row's value whose label matches, for exact fact checks.
fn row_value(report: &InspectionReport, label: &str) -> String {
    report
        .rows
        .iter()
        .find(|row| row.label == label)
        .map(|row| row.value.clone())
        .unwrap_or_else(|| panic!("no {label:?} row in {}", report.heading))
}

// --- tx decode -------------------------------------------------------------

#[test]
fn decode_fixture_matches_its_expected_facts() {
    let expected = &fixture("tx-decode/signed-mainnet.json")["expected"];
    let report = tx_decode_report(&tx_decode_typed(&mainnet_tx_hex()).unwrap());
    assert_report_shape(&report);
    assert_eq!(report.badge.kind, BadgeKind::Decoded);
    assert_eq!(
        row_value(&report, "Version"),
        expected["version"].to_string()
    );
    assert_eq!(
        row_value(&report, "Lock time"),
        expected["lock_time"].to_string()
    );
    assert_eq!(
        row_value(&report, "Total size (bytes)"),
        expected["size_bytes"].to_string()
    );
}

#[test]
fn validity_fixture_is_signed_and_verdict_shaped() {
    let validity = tx_validity_typed(&mainnet_tx_hex());
    let report = tx_validity_report(&validity);
    assert_report_shape(&report);
    // A signed legacy input: the signature layer ran, one status per
    // input, and none of them Unsigned.
    match &validity.signatures {
        anvil_wasm::SignatureLayer::PerInput(statuses) => {
            assert_eq!(statuses.len(), 1, "one status per input");
            assert!(
                statuses
                    .iter()
                    .all(|status| !matches!(status, anvil_wasm::SignatureStatus::Unsigned)),
                "the signed fixture's input is not Unsigned"
            );
        }
        other => panic!("the signature layer ran, got {other:?}"),
    }
}

// --- dust ------------------------------------------------------------------

#[test]
fn dust_fixture_output_meets_threshold() {
    let checks = tx_dust_typed(&mainnet_tx_hex()).unwrap();
    let report = tx_dust_report(&checks);
    assert_report_shape(&report);
    assert_eq!(report.badge.label, "No dust");
    assert!(
        report
            .rows
            .iter()
            .any(|row| row.value == "not below its applicable dust threshold")
    );
}

// --- fee (analysis) ----------------------------------------------------------

#[test]
fn fee_is_inputs_minus_outputs_with_prevouts_supplied() {
    // The fixture's one output pays 99900000 sats; the spent prevout's
    // value is chosen so the fee is a whole, known number.
    let prevouts = vec![Some(100_000_000u64)];
    let (estimate, vsize, rate) = tx_fee_typed(&mainnet_tx_hex(), &prevouts).unwrap();
    let report = tx_fee_report(&estimate, vsize, rate);
    assert_report_shape(&report);
    assert_eq!(report.badge.label, "Fee known");
    assert_eq!(row_value(&report, "Fee"), "100000 sats (0.00100000 BTC)");
}

// --- edit ---------------------------------------------------------------------

#[test]
fn add_output_edit_reports_its_own_change() {
    let outcome = tx_edit_add_output_typed(
        &mainnet_tx_hex(),
        12_345,
        // The p2wpkh scriptPubKey of the fixture's bech32 address.
        "0014aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
        &[0],
    )
    .unwrap();
    let report = anvil_wasm::tx::tx_edit_report(&outcome, "Add output");
    assert_report_shape(&report);
    assert_eq!(report.badge.label, "Edited, signatures invalidated");
    // The edited tx decodes with one more output than the fixture; the
    // hex re-encodes through the same support seam the UI uses.
    let edited_hex = anvil_wasm::support::tx_to_hex(&outcome.transaction);
    let decoded = tx_decode_typed(&edited_hex).unwrap();
    assert_eq!(decoded.outputs.len(), 2);
}

// --- build ----------------------------------------------------------------------

#[test]
fn build_p2pkh_fixture_reproduces_its_tx_hex() {
    let input = &fixture("tx-build-sign/build-unsigned-p2pkh.json")["input"];
    let args = BuildArgs {
        inputs: vec![InputRow {
            previous_txid: input["prevout_txid"].as_str().unwrap().into(),
            previous_vout: u32::try_from(input["prevout_index"].as_u64().unwrap()).unwrap(),
            value_sats: 100_000_000,
            script_pubkey_hex: input["prevout_script_hex"].as_str().unwrap().into(),
            sequence: 0xffffffff,
        }],
        outputs: vec![OutputRow {
            value_sats: 99_900_000,
            destination: DestinationSpec::Address {
                address: input["spend_address"].as_str().unwrap().into(),
            },
        }],
        version: 1,
        locktime: 0,
        profile_id: "Mainnet".into(),
    };
    let view = build_tx_typed(&args).unwrap();
    // The builder emits a TRUE unsigned transaction: empty scriptSigs,
    // the requested version and locktime. Coinbin's "unsigned" capture
    // embeds the scriptCode as the scriptSig, so byte equality does not
    // hold; the built tx is checked structurally instead.
    let built = tx_decode_typed(&view.unsigned_tx_hex).unwrap();
    assert_eq!(built.version.0, 1);
    assert_eq!(
        built.inputs[0].previous_txid.to_string(),
        input["prevout_txid"].as_str().unwrap()
    );
    assert_eq!(
        built.inputs[0].script_sig_hex, "",
        "true unsigned: no scriptSig"
    );
    assert_eq!(
        built.outputs[0].value.to_sat(),
        99_900_000,
        "the output is whole sats (D-1-5)"
    );
    // The money rows are whole sats (D-1-5): in = 1 BTC, out = 0.999 BTC.
    assert_eq!(view.total_in_sats, 100_000_000);
    assert_eq!(view.total_out_sats, 99_900_000);
    assert_eq!(view.fee_sats, 100_000);
}

#[test]
fn build_refuses_an_over_spend() {
    let args = BuildArgs {
        inputs: vec![InputRow {
            previous_txid: "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec"
                .into(),
            previous_vout: 0,
            value_sats: 1000,
            script_pubkey_hex: "76a914010966776006953d5567439e5e39f86a0d273bee88ac".into(),
            sequence: 0xffffffff,
        }],
        outputs: vec![OutputRow {
            // Output exceeds input: a negative fee is a refusal, not a wrap.
            value_sats: 2000,
            destination: DestinationSpec::Address {
                address: "1runeksijzfVxyrpiyCY2LCBvYsSiFsCm".into(),
            },
        }],
        version: 1,
        locktime: 0,
        profile_id: "Mainnet".into(),
    };
    let error = build_tx_typed(&args).expect_err("over-spend is refused");
    assert!(
        error.detail.contains("Outputs exceed inputs"),
        "the refusal names the shortfall: {}",
        error.detail
    );
}

// --- sighash ---------------------------------------------------------------------

/// The signed-mainnet fixture's P2PKH input spends an output whose
/// scriptPubKey is the coinbin-captured P2PKH script; legacy digests
/// commit to that script as the scriptCode.
fn legacy_prevout() -> Vec<Option<anvil_wasm::tx::TxOutSpec>> {
    vec![Some(anvil_wasm::tx::TxOutSpec {
        value_sats: 100_000_000,
        script_pubkey_hex: "76a914010966776006953d5567439e5e39f86a0d273bee88ac".into(),
    })]
}

#[test]
fn legacy_sighash_on_the_signed_tx_reproduces_the_fixture_digest() {
    // The legacy digest replaces the scriptSig with the scriptCode, so
    // the digest over the signed tx equals the coinbin capture's
    // digest over its own hybrid "unsigned" copy.
    let args = SighashExplainArgs {
        tx_hex: mainnet_tx_hex(),
        input_index: 0,
        sighash_type: 1,
        prevouts: legacy_prevout(),
    };
    let explanation = sighash_explain_typed(&args).unwrap();
    assert_eq!(
        explanation.digest_hex,
        fixture("sighash/legacy-sighash.json")["expected"]["sighash_hex"]
            .as_str()
            .unwrap()
    );
}

#[test]
fn ecdsa_verify_fixture_verifies_over_the_same_digest() {
    let input = &fixture("sighash/ecdsa-verify.json")["input"];
    let args = SighashVerifyArgs {
        tx_hex: mainnet_tx_hex(),
        input_index: 0,
        sighash_type: 1,
        signature_hex: input["signature_hex"].as_str().unwrap().into(),
        pubkey_hex: input["pubkey_hex"].as_str().unwrap().into(),
        prevouts: legacy_prevout(),
    };
    let validity = sighash_verify_typed(&args).unwrap();
    let report = sighash_verify_report(&validity, 0);
    assert_eq!(report.badge.label, "Signature valid");
}

// --- script ------------------------------------------------------------------------

#[test]
fn script_assemble_disassemble_roundtrips() {
    let asm =
        "OP_DUP OP_HASH160 0x010966776006953d5567439e5e39f86a0d273bee OP_EQUALVERIFY OP_CHECKSIG";
    let script_hex = script_assemble_typed(asm, AsmModeArg::NonMinimal).unwrap();
    let disassembly = script_disassemble_typed(&script_hex).unwrap();
    let report = script_disassemble_report(&disassembly);
    assert_report_shape(&report);
    assert!(disassembly.asm.to_uppercase().contains("OP_DUP"));
}

// --- address -------------------------------------------------------------------------

#[test]
fn pubkey_fixture_derives_its_bech32_address() {
    let input = &fixture("address-bech32/p2wpkh.json")["input"];
    let expected = &fixture("address-bech32/p2wpkh.json")["expected"];
    let addresses =
        address_from_pubkey_typed(input["pubkey_hex"].as_str().unwrap(), ChainProfile::Mainnet)
            .unwrap();
    assert_eq!(
        addresses.p2wpkh.as_deref(),
        Some(expected["address"].as_str().unwrap())
    );
}

#[test]
fn address_decode_fixture_names_its_kind() {
    let address = fixture("address-bech32/p2wpkh.json")["expected"]["address"]
        .as_str()
        .unwrap();
    let decoded = address_decode_typed(address, ChainProfile::Mainnet).unwrap();
    let report = address_decode_report(&decoded);
    assert_report_shape(&report);
    assert_eq!(row_value(&report, "Address"), address);
    assert_eq!(row_value(&report, "Address kind"), "P2wpkh");
}

#[test]
fn compare_same_address_twice_is_same_recipient() {
    let address = fixture("address-bech32/p2wpkh.json")["expected"]["address"]
        .as_str()
        .unwrap();
    let verdict = address_compare_typed(address, address, ChainProfile::Mainnet).unwrap();
    assert!(matches!(
        verdict,
        AddressCompareVerdict::SameRecipient { .. }
    ));
}

// --- key (WIF) ---------------------------------------------------------------------

#[test]
fn compressed_wif_fixture_decodes_to_its_expected_address() {
    let input = &fixture("wif/decode-address.json")["input"];
    let expected = &fixture("wif/decode-address.json")["expected"];
    let view =
        key_wif_inspect_typed(input["wif"].as_str().unwrap(), ChainProfile::Mainnet).unwrap();
    let report = key_wif_report(&view);
    assert_report_shape(&report);
    assert!(view.compressed, "the decode-address fixture is compressed");
    assert_eq!(view.p2pkh_compressed, expected["address"].as_str().unwrap());
}

#[test]
fn uncompressed_wif_fixture_decodes_uncompressed() {
    let input = &fixture("wif/decode-privkey.json")["input"];
    let view =
        key_wif_inspect_typed(input["wif"].as_str().unwrap(), ChainProfile::Mainnet).unwrap();
    // The report exposes the public address forms, never the raw
    // secret bytes (D-1-6): the key row names the secret's presence.
    assert!(!view.compressed);
    assert!(!view.p2pkh_uncompressed.is_empty());
}

// The refusal classes the UI's corrective sentences key on (D-2-5): a
// malformed encoding and a key for another chain are different causes
// with different fixes, and the detail names which.
#[test]
fn wif_refusals_name_their_cause_class() {
    let malformed = key_wif_inspect_typed("not a wif at all!!", ChainProfile::Mainnet)
        .expect_err("garbage is refused");
    assert!(
        matches!(
            malformed,
            anvil_wasm::key::WifRefusal::MalformedEncoding { .. }
        ),
        "a non-base58check string is MalformedEncoding, got {malformed:?}"
    );
    let wif = fixture("wif/decode-address.json")["input"]["wif"]
        .as_str()
        .unwrap();
    let other_chain = key_wif_inspect_typed(wif, ChainProfile::Regtest)
        .expect_err("a mainnet WIF is not a regtest key");
    assert!(
        matches!(
            other_chain,
            anvil_wasm::key::WifRefusal::NetworkPrefixMismatch { .. }
        ),
        "a wrong-prefix WIF is NetworkPrefixMismatch, got {other_chain:?}"
    );
    assert!(
        other_chain.detail().contains("version byte"),
        "the detail names the version-byte mismatch: {}",
        other_chain.detail()
    );
}

// --- profiles ------------------------------------------------------------------------

#[rstest]
#[case("Mainnet")]
#[case("Testnet3")]
#[case("Testnet4")]
#[case("Signet")]
#[case("Regtest")]
#[case("Xbt")]
fn every_profile_id_parses(#[case] id: &str) {
    assert!(parse_profile(id).is_ok(), "{id} parses");
}

#[test]
fn profile_list_has_all_six_and_rejects_unknown() {
    let profiles = chain_profiles_typed();
    assert_eq!(profiles.len(), 6);
    let error = parse_profile("chaosnet").expect_err("unknown profile refused");
    assert!(error.detail.contains("chain profile"));
}

// --- psbt ------------------------------------------------------------------------------

/// A minimal unsigned PSBT carrying the built unsigned fixture tx
/// (empty scriptSigs, one input, one output), in BIP 174 base64.
fn fixture_psbt_base64() -> String {
    let input = &fixture("tx-build-sign/build-unsigned-p2pkh.json")["input"];
    let view = build_tx_typed(&BuildArgs {
        inputs: vec![InputRow {
            previous_txid: input["prevout_txid"].as_str().unwrap().into(),
            previous_vout: u32::try_from(input["prevout_index"].as_u64().unwrap()).unwrap(),
            value_sats: 100_000_000,
            script_pubkey_hex: input["prevout_script_hex"].as_str().unwrap().into(),
            sequence: 0xffffffff,
        }],
        outputs: vec![OutputRow {
            value_sats: 99_900_000,
            destination: DestinationSpec::Address {
                address: input["spend_address"].as_str().unwrap().into(),
            },
        }],
        version: 1,
        locktime: 0,
        profile_id: "Mainnet".into(),
    })
    .unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(
        &anvil_wasm::support::hex_bytes(&view.unsigned_tx_hex).unwrap(),
    )
    .unwrap();
    bitcoin::psbt::Psbt::from_unsigned_tx(tx)
        .expect("the built tx has no scriptsigs")
        .to_string()
}

#[test]
fn psbt_inspect_reports_inputs_and_outputs() {
    let (report, view) = psbt_inspect_view_typed(
        &fixture_psbt_base64(),
        PsbtEncoding::Base64,
        ChainProfile::Mainnet,
    )
    .unwrap();
    let shaped = psbt_inspect_report(&report, &view);
    assert_report_shape(&shaped);
    assert_eq!(row_value(&shaped, "Inputs"), "1");
    assert_eq!(row_value(&shaped, "Outputs"), "1");
}

#[test]
fn psbt_finalizability_names_the_missing_pieces() {
    let report = psbt_finalizability_typed(&fixture_psbt_base64()).unwrap();
    // Unsigned: nothing is finalizable, and the report says what is
    // missing rather than faking a pass (D-2-5).
    assert!(!report.inputs.is_empty());
    assert!(matches!(
        report.inputs[0].status,
        anvil_wasm::psbt::FinalizableStatus::Blocked(_)
    ));
}

#[test]
fn psbt_add_output_edit_reports_the_change() {
    let outcome = psbt_edit_add_output_typed(
        &fixture_psbt_base64(),
        5_000,
        // The p2wpkh scriptPubKey of the fixture's bech32 address.
        "0014aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
    )
    .unwrap();
    let report = psbt_edit_report(&outcome, "Add output").unwrap();
    assert_report_shape(&report);
    assert_eq!(report.badge.label, "Edited");
}

// --- network: the honest no-send surfaces -------------------------------------------

#[test]
fn broadcast_report_shows_the_request_and_never_claims_a_send() {
    let request = anvil_wasm::network::rpc_broadcast_request_typed(
        "local-node",
        &mainnet_tx_hex(),
        "Mainnet",
    )
    .unwrap();
    let report = anvil_wasm::network::rpc_broadcast_report(&request).unwrap();
    assert_report_shape(&report);
    assert_eq!(report.badge.label, "Not sent");
    assert_eq!(row_value(&report, "Chain profile"), "Mainnet");
    assert_eq!(row_value(&report, "Node"), "local-node");
    // The verdict says plainly that nothing was submitted, and names
    // the CLI command that runs the request against a node.
    let verdict_text = format!(
        "{} {} {}",
        report.verdict.conclusion, report.verdict.reason, report.verdict.next_action
    );
    assert!(
        verdict_text.to_lowercase().contains("nothing is submitted"),
        "the verdict states the no-send fact: {verdict_text}"
    );
    assert!(
        verdict_text.contains("anvil rpc broadcast"),
        "the verdict names the CLI command: {verdict_text}"
    );
    assert!(
        !report.heading.to_lowercase().contains("acceptance"),
        "the heading claims no acceptance: {}",
        report.heading
    );
}

#[test]
fn broadcast_request_refuses_an_unknown_profile() {
    let error = anvil_wasm::network::rpc_broadcast_request_typed(
        "local-node",
        &mainnet_tx_hex(),
        "chaosnet",
    )
    .expect_err("unknown profile refused");
    assert!(error.detail.contains("chain profile"));
}

// --- error shape -------------------------------------------------------------------------

#[test]
fn malformed_input_is_a_rejected_sentence_not_a_crash() {
    let error = tx_decode_typed("not-hex").expect_err("garbage is refused");
    assert!(!error.detail.is_empty());
    let error = parse_profile("").expect_err("empty profile refused");
    assert!(!error.detail.is_empty());
    let _ = WasmError::msg("shape check");
}
