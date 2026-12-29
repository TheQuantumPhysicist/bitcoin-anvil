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
    psbt_inspect_report, psbt_inspect_text_typed, psbt_inspect_view_typed,
};
use anvil_wasm::report::{BadgeKind, InspectionReport};
use anvil_wasm::script::{
    AsmModeArg, TraceContext, script_assemble_typed, script_disassemble_report,
    script_disassemble_typed, script_trace_report, script_trace_typed,
};
use anvil_wasm::sighash::{
    SighashExplainArgs, SighashVerifyArgs, sighash_explain_typed, sighash_verify_report,
    sighash_verify_typed,
};
use anvil_wasm::tx::{
    tx_decode_report, tx_decode_typed, tx_dust_report, tx_dust_typed, tx_edit_add_output_typed,
    tx_fee_report, tx_fee_typed, tx_validity_report, tx_validity_typed, unsigned_inputs_present,
};
use bitcoin::hex::{DisplayHex as _, FromHex as _};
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

/// The row value inside one named evidence group, for the per-output
/// and per-input fact checks.
fn evidence_row_value(report: &InspectionReport, group: &str, label: &str) -> String {
    let group = report
        .evidence
        .iter()
        .find(|candidate| candidate.label == group)
        .unwrap_or_else(|| panic!("no {group:?} group in {}", report.heading));
    group
        .rows
        .iter()
        .find(|row| row.label == label)
        .map(|row| row.value.clone())
        .unwrap_or_else(|| panic!("no {label:?} row in group {group:?}"))
}

/// A minimal one-output transaction paying the script hex, for the
/// per-output Type checks (the report formation's own input).
fn tx_with_output(script_hex: &str) -> String {
    use bitcoin::consensus::encode::serialize;
    let tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1),
            script_pubkey: bitcoin::ScriptBuf::from_hex(script_hex).expect("a fixed script vector"),
        }],
    };
    serialize(&tx).as_hex().to_string()
}

/// The decode report's Type row: the Type group of the one-output tx
/// paying `script_hex`, decoded under `profile`.
fn output_type(script_hex: &str, profile: ChainProfile) -> String {
    let report = tx_decode_report(
        &tx_decode_typed(&tx_with_output(script_hex)).unwrap(),
        profile,
    );
    evidence_row_value(&report, "Output #0", "Type")
}

// --- tx decode -------------------------------------------------------------

#[test]
fn decode_fixture_matches_its_expected_facts() {
    let expected = &fixture("tx-decode/signed-mainnet.json")["expected"];
    let report = tx_decode_report(
        &tx_decode_typed(&mainnet_tx_hex()).unwrap(),
        ChainProfile::Mainnet,
    );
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
    // The per-output money row is the fixture's own sats figure: the
    // displayed value comes from the decoded bytes, pinned by the
    // committed vector.
    assert_eq!(
        evidence_row_value(&report, "Output #0", "Value"),
        expected["outs"][0]["value_sats"].as_str().unwrap()
    );
}

/// The fixture output's Type row: the classified class plus the
/// address it pays under the report's profile. The address is the
/// Coinbin fixture output's hash160 (097072524438d003d23a2f23edb65aae1bb3e469),
/// base58check encoded with version byte 0x00, computed independently
/// of the engine's address code.
#[test]
fn decode_fixture_output_names_its_type_and_address() {
    let report = tx_decode_report(
        &tx_decode_typed(&mainnet_tx_hex()).unwrap(),
        ChainProfile::Mainnet,
    );
    assert_eq!(report.evidence.len(), 2, "one group per input and output");
    assert_eq!(
        evidence_row_value(&report, "Output #0", "Type"),
        "P2PKH - 1runeksijzfVxyrpiyCY2LCBvYsSiFsCm (the address under Mainnet)"
    );
}

/// The address re-derives under the profile: testnet3 renders its own
/// base58 form; Xbt is byte-identical to mainnet by design (its
/// chaincfg keeps Bitcoin's version bytes and HRP).
#[test]
fn decode_addresses_rederive_under_the_profile() {
    let report = tx_decode_report(
        &tx_decode_typed(&mainnet_tx_hex()).unwrap(),
        ChainProfile::Testnet3,
    );
    assert_eq!(
        evidence_row_value(&report, "Output #0", "Type"),
        "P2PKH - mgNs5hqrXmRvH5TUYHwaMwYX3v9aPQwvXn (the address under Testnet3)"
    );
    let report = tx_decode_report(
        &tx_decode_typed(&mainnet_tx_hex()).unwrap(),
        ChainProfile::Xbt,
    );
    assert_eq!(
        evidence_row_value(&report, "Output #0", "Type"),
        "P2PKH - 1runeksijzfVxyrpiyCY2LCBvYsSiFsCm (the address under Xbt)"
    );
}

/// The P2SH spend note: the script hash needs the redeem script to
/// spend, named beside the address. The address is the table script's
/// hash160, base58check encoded with version byte 0x05.
#[test]
fn p2sh_output_names_the_redeem_script_note() {
    assert_eq!(
        output_type(
            "a914010966776006953d5567439e5e39f86a0d273bee87",
            ChainProfile::Mainnet
        ),
        "P2SH - 31nVrspaydBz8aMpxH9WkS2DuhgqS1fCuG (the address under Mainnet; spending needs the redeem script)"
    );
}

/// The Type matrix through the report door, one case per class: the
/// witness forms' addresses are the BIP 173/350 reference encodings
/// of the table scripts' programs (validated against BIP 173's own
/// P2WPKH vector), the threshold renders "m-of-n", and the
/// addressless forms render bare.
#[test]
fn output_type_matrix_renders_each_class() {
    let multisig = {
        // OP_2, three 33-byte key pushes, OP_3, OP_CHECKMULTISIG.
        let key = format!("2102{}", "11".repeat(32));
        format!("52{key}{key}{key}53ae")
    };
    let cases = [
        (
            "001479091972186c449eb1ded22b78e40d009bdf0089",
            "P2WPKH - bc1q0yy3juscd3zfavw76g4h3eqdqzda7qyf58rj4m (the address under Mainnet)",
        ),
        (
            "0020ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
            "P2WSH - bc1qasykpl24f4jtgnjmtd3tt0ntts9u52d8nvh28ngrh8t7aeflhcdsvq2t9e (the address under Mainnet; spending needs the witness script)",
        ),
        (
            "5120ec0960fd554d64b44e5b5b62b5be6b5c0bca29a79b2ea3cd03b9d7eee53fbe1b",
            "P2TR - bc1pasykpl24f4jtgnjmtd3tt0ntts9u52d8nvh28ngrh8t7aeflhcdsxh2za9 (the address under Mainnet)",
        ),
        (multisig.as_str(), "Multisig 2-of-3"),
        ("6a03935587", "OP_RETURN"),
        ("02616e", "Bare data"),
        ("51", "Nonstandard"),
    ];
    for (script_hex, expected) in cases {
        assert_eq!(output_type(script_hex, ChainProfile::Mainnet), expected);
    }
}

/// A segwit input's evidence names the witness stack size beside its
/// items; the legacy fixture's inputs carry none and render none.
#[test]
fn witnessed_input_shows_its_stack_size() {
    use bitcoin::consensus::encode::serialize;
    let mut tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::null(),
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![],
    };
    let mut witness = bitcoin::Witness::new();
    witness.push(Vec::from_hex(
        "30440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01",
    ).unwrap());
    witness.push(vec![0x11; 33]);
    tx.input[0].witness = witness;
    let report = tx_decode_report(
        &tx_decode_typed(&serialize(&tx).as_hex().to_string()).unwrap(),
        ChainProfile::Mainnet,
    );
    assert_eq!(
        evidence_row_value(&report, "Input #0", "Witness stack"),
        "2 items"
    );
    // The legacy fixture's input carries no witness stack and names
    // none: absence, not a zero.
    let legacy = tx_decode_report(
        &tx_decode_typed(&mainnet_tx_hex()).unwrap(),
        ChainProfile::Mainnet,
    );
    let input_group = legacy
        .evidence
        .iter()
        .find(|group| group.label == "Input #0")
        .expect("the fixture's input group");
    assert!(
        !input_group
            .rows
            .iter()
            .any(|row| row.label == "Witness stack")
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
    let (estimate, vsize, _rate) = tx_fee_typed(&mainnet_tx_hex(), &prevouts).unwrap();
    // The signed fixture's size is final: the rate renders exact.
    let unsigned = unsigned_inputs_present(&mainnet_tx_hex());
    assert!(!unsigned, "the signed fixture carries signature material");
    let report = tx_fee_report(&estimate, vsize, unsigned);
    assert_report_shape(&report);
    assert_eq!(report.badge.label, "Fee known");
    // Both units: exact grouped sats plus the exact rate per vByte
    // (integer math over the engine's weight/4 ceil).
    let fee_row = row_value(&report, "Fee");
    assert!(fee_row.starts_with("100,000 sats ("), "fee row {fee_row:?}");
    assert!(fee_row.ends_with("sats/vByte)"), "fee row {fee_row:?}");
    assert!(!fee_row.contains("estimated"), "fee row {fee_row:?}");
}

/// The round-14 finding: a fee rate over an UNSIGNED transaction's
/// size is an estimate, labeled with the build report's own phrase;
/// the sats figure stays exact-labeled.
#[test]
fn a_fee_rate_over_an_unsigned_size_is_labeled_estimated() {
    // A minimal unsigned legacy transaction: two inputs with empty
    // scriptSigs and no witnesses (the builder's own shape).
    let unsigned_hex = "020000000222222222222222222222222222222222222222222222222222222222222222220000000000ffffffff11111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01e803000000000000015100000000";
    assert!(unsigned_inputs_present(unsigned_hex));
    let prevouts = vec![Some(1_000u64), Some(2_000u64)];
    let (estimate, vsize, _rate) = tx_fee_typed(unsigned_hex, &prevouts).unwrap();
    let report = tx_fee_report(&estimate, vsize, unsigned_inputs_present(unsigned_hex));
    assert_eq!(report.badge.label, "Fee known");
    let fee_row = row_value(&report, "Fee");
    // The sats figure stays exact; the rate names the estimate.
    assert!(fee_row.starts_with("2,000 sats ("), "fee row {fee_row:?}");
    assert!(
        fee_row.contains(
            "sats/vByte, estimated: the unsigned size; the signed transaction is larger)"
        ),
        "fee row {fee_row:?}"
    );
    // The Conclusion's two-fact split (the round-15 finding): the
    // exact sats, then the estimated rate as its own sentence. The
    // long qualification stays only on the Fee row.
    assert_eq!(
        report.verdict.conclusion,
        "The fee is exactly 2,000 sats. The fee rate is estimated from the unsigned transaction size."
    );
}

/// The round-14 finding: a standalone trace's next action explains
/// what the result establishes and what is missing, and never refers
/// to "this transaction in Analysis"; a transaction context keeps the
/// referral.
#[test]
fn the_trace_next_action_follows_the_context() {
    let trace = script_trace_typed("5151", &[]).expect("the trace runs");
    let standalone = script_trace_report(&trace, TraceContext::Standalone);
    assert_eq!(
        standalone.verdict.next_action,
        "This trace ran on the script alone. Full spend validation also needs the transaction and its previous outputs."
    );
    let contextual = script_trace_report(&trace, TraceContext::Transaction);
    assert!(
        contextual
            .verdict
            .next_action
            .contains("check this transaction in Analysis")
    );
}

// --- edit ---------------------------------------------------------------------

#[test]
fn add_output_edit_reports_its_own_change() {
    let outcome = tx_edit_add_output_typed(
        &mainnet_tx_hex(),
        12_345,
        // The p2wpkh scriptPubKey of the fixture's bech32 address.
        "0014aa46fd692ec0d39c49ddb4289a96ac3cd3a57075",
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
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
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
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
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

// --- authorization rows (sign) -------------------------------------------------

/// The sign page's authorization rows over the Coinbin signed fixture
/// with the fixture's own prevout: the three money facts the signer
/// must see before authorizing, each in exact sats.
#[test]
fn authorization_rows_pin_the_signed_fixture_money_facts() {
    let rows = anvil_wasm::tx::authorization_rows(
        &mainnet_tx_hex(),
        0,
        &legacy_prevout(),
        ChainProfile::Mainnet,
    )
    .unwrap();
    let row = |label: &str| {
        rows.iter()
            .find(|row| row.label == label)
            .map(|row| row.value.clone())
            .unwrap_or_else(|| panic!("no {label:?} row"))
    };
    assert_eq!(row("Previous output (sats)"), "100000000");
    assert_eq!(row("Output #0 (sats)"), "99900000");
    assert_eq!(row("Total outputs (sats)"), "99900000");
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
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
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
    // The per-output rows carry the exact sats figure and the exact
    // recipient: the address the build fixture pays (the same one its
    // own JSON pins), the sats its 0.999 BTC output is in whole sats.
    let spend_address =
        fixture("tx-build-sign/build-unsigned-p2pkh.json")["input"]["spend_address"]
            .as_str()
            .unwrap();
    assert_eq!(
        evidence_row_value(&shaped, "Output #0", "Value"),
        "99900000"
    );
    assert_eq!(
        evidence_row_value(&shaped, "Output #0", "Address"),
        spend_address
    );
    // The missing-for-signing rows fold into the input's own group:
    // an unfinalizable input's requirements are readable next to the
    // facts it already carries.
    assert_eq!(
        evidence_row_value(&shaped, "Input #0", "Input type"),
        "Unknown"
    );
    assert!(shaped
        .evidence
        .iter()
        .find(|group| group.label == "Input #0")
        .unwrap()
        .rows
        .iter()
        .any(|row| row.label == "Missing for signing"));
}

/// The committed BIP 174 P2SH-P2WSH multisig vector, in wire hex: one
/// input carrying its redeem + witness scripts, a partial signature,
/// and two derivation records — the richest map facts the inspection
/// surface can be pinned against.
const BIP174_MULTISIG_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";

#[test]
fn psbt_inspect_extracts_the_maps_facts() {
    // The fixture is wire hex: the both-forms door parses it without
    // any conversion first.
    let (report, view) =
        psbt_inspect_text_typed(BIP174_MULTISIG_HEX, ChainProfile::Mainnet).unwrap();
    let shaped = psbt_inspect_report(&report, &view);
    assert_report_shape(&shaped);
    assert_eq!(row_value(&shaped, "Inputs"), "1");
    // Every fact the input map carries is rendered in its group: the
    // exact spend, the redeem + witness scripts, the derivation
    // records with their master fingerprints, and the signature count.
    let input0 = shaped
        .evidence
        .iter()
        .find(|group| group.label == "Input #0")
        .expect("the first input gets its own group");
    let derivation = input0
        .rows
        .iter()
        .find(|row| row.label.contains("Derivation path"))
        .expect("the input's derivation records render");
    assert!(derivation.value.starts_with("0'/0'/4' "));
    assert!(derivation.label.contains("b4a6ba67"));
    assert_eq!(
        evidence_row_value(&shaped, "Input #0", "Partial signatures"),
        "1"
    );
    assert!(
        input0.rows.iter().any(|row| row.label == "Witness script"),
        "the witness script renders"
    );
    assert!(
        input0.rows.iter().any(|row| row.label == "Redeem script"),
        "the redeem script renders"
    );
    assert_eq!(
        evidence_row_value(&shaped, "Input #0", "Spends"),
        "39bc5c3b33d66ce3d7852a7942331e3ec10f8ba50f225fc41fb5dfa523239a27:0"
    );
}

#[test]
fn psbt_inspect_text_door_parses_base64_and_hex() {
    let base64 = anvil_psbt::to_base64(&anvil_psbt::parse_hex(BIP174_MULTISIG_HEX).unwrap());
    let (hex_report, hex_view) =
        psbt_inspect_text_typed(BIP174_MULTISIG_HEX, ChainProfile::Mainnet).unwrap();
    let (base64_report, base64_view) =
        psbt_inspect_text_typed(&base64, ChainProfile::Mainnet).unwrap();
    // One PSBT in either text form: the same unsigned transaction and
    // the same readiness, and the canonical base64 both ways.
    assert_eq!(
        base64_report.global.txid, hex_report.global.txid,
        "both encodings inspect to the same transaction"
    );
    assert_eq!(base64_view.readiness, hex_view.readiness);
    assert_eq!(base64_view.canonical_base64, hex_view.canonical_base64);
    // The loser of the try-order surfaces the base64 refusal so the
    // user sees the PSBT-text guidance, not an empty error.
    let error = psbt_inspect_text_typed("not a psbt", ChainProfile::Mainnet)
        .expect_err("garbage is refused");
    assert!(error.to_string().contains("PSBT"));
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

// --- network: the destination-first surfaces ----------------------------------------

/// A destination for the native rounds: the URL passes the shape
/// check but never dials (the browser fetch is not reachable from a
/// native test, so only the pre-network refusals run here).
fn probe_destination() -> anvil_wasm::network::NodeDestination {
    anvil_wasm::network::NodeDestination {
        url: "http://198.51.100.10:8332".to_string(),
        username: "anvil-user".to_string(),
        password: "anvil-pass".to_string(),
        kind: anvil_wasm::network::DestinationKind::Node,
    }
}

#[test]
fn broadcast_review_report_states_the_destination_and_the_txid() {
    let report = anvil_wasm::network::broadcast_review_report(
        "http://198.51.100.10:8332",
        &mainnet_tx_hex(),
        "Mainnet",
        anvil_wasm::network::DestinationKind::Node,
    )
    .unwrap();
    assert_report_shape(&report);
    // The destination is the report's first fact: the broadcast sends
    // there and nowhere else.
    assert_eq!(
        report.rows.first().map(|row| row.label.as_str()),
        Some("Destination")
    );
    assert_eq!(
        row_value(&report, "Destination"),
        "http://198.51.100.10:8332"
    );
    assert_eq!(row_value(&report, "Chain profile"), "Mainnet");
    // The armed gate's facts: the txid, the cannot-recall warning,
    // and the nothing-sent-yet statement.
    assert_eq!(report.badge.label, "Armed");
    let verdict_text = format!(
        "{} {} {}",
        report.verdict.conclusion, report.verdict.reason, report.verdict.next_action
    );
    assert!(
        verdict_text.contains("Nothing is sent yet"),
        "the verdict states the no-send fact: {verdict_text}"
    );
    assert!(
        verdict_text.contains("Broadcasting cannot be recalled"),
        "the verdict carries the cannot-recall warning: {verdict_text}"
    );
    assert!(
        verdict_text.contains("the transaction goes there and nowhere else"),
        "the verdict carries the destination statement: {verdict_text}"
    );
}

#[test]
fn broadcast_review_report_refuses_garbage_before_any_send() {
    let error = anvil_wasm::network::broadcast_review_report(
        "http://198.51.100.10:8332",
        "not-hex",
        "Mainnet",
        anvil_wasm::network::DestinationKind::Node,
    )
    .expect_err("garbage is refused before any send question arises");
    assert!(!error.detail.is_empty());
}

/// A minimal block-on for the async door tests that never reach a
/// browser call: a plain poll loop drives them to completion without
/// a runtime (the explorer pattern's helper).
fn drive_to_completion<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut future = std::pin::pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[test]
fn the_broadcast_and_probe_doors_refuse_an_unknown_profile() {
    let error = drive_to_completion(anvil_wasm::network::node_broadcast_typed(
        &probe_destination(),
        &mainnet_tx_hex(),
        "chaosnet",
    ))
    .expect_err("unknown profile refused");
    assert!(error.detail.contains("chain profile"));
    let error = drive_to_completion(anvil_wasm::network::node_connection_probe_typed(
        &probe_destination(),
        "chaosnet",
    ))
    .expect_err("unknown profile refused");
    assert!(error.detail.contains("chain profile"));
}

#[test]
fn a_malformed_destination_refuses_both_doors_without_a_request() {
    let mut destination = probe_destination();
    destination.url = "198.51.100.10:8332".to_string();
    let outcome = drive_to_completion(anvil_wasm::network::node_connection_probe_typed(
        &destination,
        "Mainnet",
    ))
    .unwrap();
    assert_eq!(
        outcome,
        anvil_wasm::network::ProbeOutcome::Failed(
            anvil_wasm::network::NodeCallFailure::BadDestination
        )
    );
    let verdict = drive_to_completion(anvil_wasm::network::node_broadcast_typed(
        &destination,
        &mainnet_tx_hex(),
        "Mainnet",
    ))
    .unwrap();
    assert_eq!(
        verdict,
        anvil_wasm::network::BroadcastVerdict::Failed(
            anvil_wasm::network::NodeCallFailure::BadDestination
        )
    );
}

#[test]
fn the_broadcast_door_refuses_garbage_before_any_send() {
    let verdict = drive_to_completion(anvil_wasm::network::node_broadcast_typed(
        &probe_destination(),
        "zzzz",
        "Mainnet",
    ));
    assert!(
        verdict.is_err(),
        "garbage hex is refused before any send question arises"
    );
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

/// The Sparrow round trip at the door: a built transaction's PSBT
/// export carries the source PSBT's per-input maps -- the witness
/// script the signer's tool supplied rides the added-output edit,
/// and the export parses back to it (the five-times-reported
/// missing-WitnessScript failure is this test's refusal).
#[test]
fn the_psbt_export_carries_the_source_witness_script() {
    use anvil_wasm::build::built_psbt_roundtrip_view;

    let input = &fixture("tx-build-sign/build-unsigned-p2pkh.json")["input"];
    let view = build_tx_typed(&BuildArgs {
        inputs: vec![InputRow {
            previous_txid: input["prevout_txid"].as_str().unwrap().into(),
            previous_vout: u32::try_from(input["prevout_index"].as_u64().unwrap()).unwrap(),
            value_sats: 100_000_000,
            script_pubkey_hex: input["prevout_script_hex"].as_str().unwrap().into(),
            script_sig_hex: String::new(),
            witness_items: Vec::new(),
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

    // The source PSBT: the same transaction with the input's map
    // carrying a witness script and the UTXO (the updater role's
    // facts a loaded Sparrow PSBT brings).
    let mut base = anvil_psbt::parse_base64(fixture_psbt_base64().trim())
        .map_err(|error| panic!("the fixture parses: {error}"))
        .unwrap();
    let witness_script = bitcoin::ScriptBuf::from_hex(
        "2103c1af1e5ec2a1c46a2c7a3a00d05aab0501c40e9cdafcdaeaa27f5a8cebe4ac",
    )
    .expect("a push-only witness script");
    base.inputs[0].witness_script = Some(witness_script.clone());
    base.inputs[0].witness_utxo = Some(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(100_000_000),
        script_pubkey: bitcoin::ScriptBuf::from_hex(input["prevout_script_hex"].as_str().unwrap())
            .expect("the fixture's script"),
    });

    // The edit: the built transaction with one OP_RETURN output added.
    let mut edited: bitcoin::Transaction = bitcoin::consensus::deserialize(
        &anvil_wasm::support::hex_bytes(&view.unsigned_tx_hex).unwrap(),
    )
    .unwrap();
    edited.output.push(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(0),
        script_pubkey: bitcoin::ScriptBuf::from_hex("6a05616e76696c")
            .expect("the OP_RETURN script"),
    });
    let built_hex = anvil_wasm::support::tx_to_hex(&edited);

    let round = built_psbt_roundtrip_view(&base.to_string(), &built_hex).unwrap();
    assert_eq!(round.carried_inputs, 1);
    assert_eq!(round.input_count, 1);
    let exported = anvil_psbt::parse_base64(round.psbt_base64.trim())
        .map_err(|error| panic!("the export parses back: {error}"))
        .unwrap();
    assert_eq!(
        exported.inputs[0].witness_script.as_ref(),
        Some(&witness_script),
        "the WitnessScript must ride the export"
    );
    assert!(
        exported.inputs[0].witness_utxo.is_some(),
        "the UTXO map must ride the export"
    );
    // The unsigned form: the export's global tx carries the edit and
    // no scriptSigs or witnesses (BIP 174's boundary).
    assert_eq!(exported.unsigned_tx.output.len(), edited.output.len());
    assert!(
        exported
            .unsigned_tx
            .input
            .iter()
            .all(|txin| txin.script_sig.is_empty() && txin.witness.is_empty())
    );
}
