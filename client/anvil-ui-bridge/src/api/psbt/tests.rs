//! Bridge-level tests for the PSBT tools, on BIP 174 test vectors
//! (ported byte-identically in `anvil-psbt/src/fixtures.rs` from the
//! BIPs repository, BSD-2-style license; copied here so the bridge is
//! tested against the same captured vectors the engine is).

use super::{
    BlockageReasonFrb, FinalizableStatusFrb, InputTypeFrb, MissingFieldFrb, PsbtFinalizeVerdictFrb,
    psbt_add_op_return, psbt_add_output, psbt_combine, psbt_finalizability, psbt_finalize,
    psbt_inspect_base64, psbt_inspect_hex, psbt_set_locktime,
};
use crate::api::ChainProfileFrb;
use crate::api::tx::ScriptClassFrb;

/// BIP 174 "Input 1" UTXO stage: unsigned tx plus non-witness UTXO, no
/// signatures yet.
const BIP174_INPUT1_UTXO_STAGE_BASE64: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

/// BIP 174 "Input 1" with `SIGHASH_ALL` and a non-witness UTXO: the
/// combine partner that carries the partial signatures.
const BIP174_INPUT1_SIGHASH_ALL_HEX: &str = "70736274ff0100750200000001268171371edff285e937adeea4b37b78000c0566cbb3ad64641713ca42171bf60000000000feffffff02d3dff505000000001976a914d0c59903c5bac2868760e90fd521a4665aa7652088ac00e1f5050000000017a9143545e6e33b832c47050f24d3eeb93c9c03948bc787b32e1300000100fda5010100000000010289a3c71eab4d20e0371bbba4cc698fa295c9463afa2e397f8533ccb62f9567e50100000017160014be18d152a9b012039daf3da7de4f53349eecb985ffffffff86f8aa43a71dff1448893a530a7237ef6b4608bbb2dd2d0171e63aec6a4890b40100000017160014fe3e9ef1a745e974d902c4355943abcb34bd5353ffffffff0200c2eb0b000000001976a91485cff1097fd9e008bb34af709c62197b38978a4888ac72fef84e2c00000017a914339725ba21efd62ac753a9bcd067d6c7a6a39d05870247304402202712be22e0270f394f568311dc7ca9a68970b8025fdd3b240229f07f8a5f3a240220018b38d7dcd314e734c9276bd6fb40f673325bc4baa144c800d2f2f02db2765c012103d2e15674941bad4a996372cb87e1856d3652606d98562fe39c5e9e7e413f210502483045022100d12b852d85dcd961d2f5f4ab660654df6eedcc794c0c33ce5cc309ffb5fce58d022067338a8e0e1725c197fb1a88af59f51e44e4255b20167c8684031c05d1f2592a01210223b72beef0965d10be0778efecd61fcac6f79a4ea169393380734464f84f2ab30000000001030401000000000000";

/// BIP 174 "Input 2" (P2SH-P2WSH) with a 2-of-2 multisig witness
/// script and both partial signatures: the finalization fixture.
const BIP174_INPUT2_MULTISIG_P2WSH_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";

#[test]
fn inspect_of_the_bip174_fixture_reports_fields_and_canonical_serializations() {
    let view = psbt_inspect_base64(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    // The fixture is canonical, so the re-serialization is a no-op.
    assert_eq!(view.canonical_base64, BIP174_INPUT1_UTXO_STAGE_BASE64);
    assert_ne!(view.hex, String::new());
    assert_eq!(view.report.inputs.len(), 1);
    assert_eq!(view.report.outputs.len(), 2);
    assert_eq!(view.report.global.xpubs, Vec::new());
    // The vector's single input is a legacy P2PKH stage: a non-witness
    // UTXO of exactly 200_000_000 sats, no witness UTXO.
    let non_witness_utxo = view.report.inputs[0]
        .non_witness_utxo
        .as_ref()
        .expect("the vector's input carries a non-witness UTXO");
    assert_eq!(non_witness_utxo.spent_output.value_sat, 200_000_000);
    assert!(view.report.inputs[0].witness_utxo.is_none());
    // Nothing is signed yet: the input misses its partial signature.
    for missing in &view.report.missing.inputs {
        assert!(
            missing
                .missing_for_signing
                .contains(&MissingFieldFrb::PartialSignature)
        );
    }
}

#[test]
fn inspect_of_hex_text_agrees_with_base64_inspection() {
    let from_base64 = psbt_inspect_base64(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    let from_hex = psbt_inspect_hex(from_base64.hex.clone(), ChainProfileFrb::Testnet3).unwrap();
    assert_eq!(from_base64, from_hex);
}

#[test]
fn combine_of_the_hex_partner_merges_and_re_serializes() {
    let combined = psbt_combine(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        // The partner arrives as hex: combine accepts the same text
        // formats the workbench does. The BIP 174 SIGHASH_ALL vector
        // carries its signature inside the UTXO's script, not as a
        // partial-sig entry, so this merge is structural; disjoint
        // signature merging is pinned by the engine's combine tests.
        hex_of(BIP174_INPUT1_SIGHASH_ALL_HEX),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert_eq!(combined.report.inputs.len(), 1);
    assert_eq!(combined.report.inputs[0].partial_sigs.count, 0);
    // The merged PSBT re-parses from its own canonical base64.
    let reparse =
        psbt_inspect_base64(combined.canonical_base64.clone(), ChainProfileFrb::Testnet3).unwrap();
    assert_eq!(reparse.report.inputs.len(), 1);
}

/// Re-encodes a hex PSBT into base64 so `psbt_combine`'s base64
/// arguments both go through the same parse path.
fn hex_of(psbt_hex: &str) -> String {
    psbt_inspect_hex(psbt_hex.to_owned(), ChainProfileFrb::Testnet3)
        .unwrap()
        .canonical_base64
}

#[test]
fn finalize_of_the_one_of_two_signed_multisig_reports_the_precise_blockage() {
    // Both the finalizability report and the finalize attempt count
    // the 2-of-2 script's signatures: one of two present, so the
    // blockage is typed, per input, naming the missing piece.
    let report = psbt_finalizability(hex_of(BIP174_INPUT2_MULTISIG_P2WSH_HEX)).unwrap();
    for status in &report.inputs {
        assert!(matches!(
            &status.status,
            FinalizableStatusFrb::Blocked { reasons } if reasons.len() == 1
        ));
    }
    let verdict = psbt_finalize(
        hex_of(BIP174_INPUT2_MULTISIG_P2WSH_HEX),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    match verdict {
        PsbtFinalizeVerdictFrb::Finalized {
            psbt: _,
            transaction_hex: _,
        } => panic!("one of two signatures cannot finalize"),
        PsbtFinalizeVerdictFrb::Blocked { blockages } => {
            assert_eq!(blockages.len(), 1);
            assert_eq!(blockages[0].index, 0);
            assert!(matches!(blockages[0].input_type, InputTypeFrb::P2shP2wsh));
            assert!(matches!(
                blockages[0].reason,
                BlockageReasonFrb::MissingField {
                    field: MissingFieldFrb::PartialSignature
                }
            ));
        }
    }
}

#[test]
fn finalization_of_the_unsigned_stage_reports_typed_blockages() {
    let verdict = psbt_finalize(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    match verdict {
        PsbtFinalizeVerdictFrb::Blocked { blockages } => {
            assert_eq!(blockages.len(), 1);
            assert_eq!(blockages[0].index, 0);
            assert!(matches!(blockages[0].input_type, InputTypeFrb::P2pkh));
            assert!(matches!(
                blockages[0].reason,
                BlockageReasonFrb::MissingField {
                    field: MissingFieldFrb::PartialSignature
                }
            ));
        }
        PsbtFinalizeVerdictFrb::Finalized {
            psbt: _,
            transaction_hex: _,
        } => {
            panic!("the unsigned stage cannot finalize")
        }
    }
}

#[test]
fn set_locktime_edit_changes_the_report_and_round_trips() {
    let outcome = psbt_set_locktime(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        1170,
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert_eq!(outcome.psbt.report.global.locktime, 1170);
    // Nothing is signed in this fixture, so no signature can be
    // invalidated by the edit.
    assert_eq!(outcome.invalidated.len(), 0);
    assert_eq!(outcome.warnings, Vec::new());
    // The edited PSBT re-parses and still reports the new locktime.
    let view = psbt_inspect_base64(
        outcome.psbt.canonical_base64.clone(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert_eq!(view.report.global.locktime, 1170);
}

#[test]
fn add_output_edit_appends_the_output_map_entry() {
    let outcome = psbt_add_output(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        1_000,
        "0014fe3e9ef1a745e974d902c4355943abcb34bd5353".to_owned(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert_eq!(outcome.psbt.report.outputs.len(), 3);
    assert_eq!(outcome.psbt.report.outputs[2].value_sat, 1_000);
    assert_eq!(
        outcome.psbt.report.outputs[2].address.as_deref(),
        Some("tb1qlclfaud8gh5hfkgzcs64jsatev6t656nmk0m3h")
    );
    // The edit destroys every input's partial-sig metadata potential;
    // nothing was signed yet, so nothing is invalidated.
    assert_eq!(outcome.invalidated, Vec::new());
}

#[test]
fn add_op_return_warns_on_the_nonstandard_payload() {
    // 81 bytes: one past the standardness limit; the warning must fire.
    let data = "00".repeat(81);
    let outcome = psbt_add_op_return(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        data,
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert!(matches!(
        outcome.warnings[..],
        [super::EditWarningFrb::NonstandardOpReturnPayload]
    ));
    // The unspendable output carries a zero value.
    let last = outcome.psbt.report.outputs.last().unwrap();
    assert_eq!(last.value_sat, 0);
    assert!(matches!(
        last.script_pubkey.script_class,
        ScriptClassFrb::OpReturn
    ));
}

#[test]
fn parse_failures_surface_as_rejected_with_the_layer_named() {
    let error =
        psbt_inspect_base64("not base64 ***".to_owned(), ChainProfileFrb::Testnet3).unwrap_err();
    assert!(error.to_string().contains("base64"), "detail: {error}");
}

#[test]
fn input_type_mirrors_stay_typed_for_the_missing_report() {
    // The legacy stage vector detects P2PKH from its non-witness UTXO.
    let view = psbt_inspect_base64(
        BIP174_INPUT1_UTXO_STAGE_BASE64.to_owned(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert_eq!(
        view.report.missing.inputs[0].input_type,
        InputTypeFrb::P2pkh
    );
    // The multisig vector detects P2SH-P2WSH from its witness UTXO's
    // wrapped script.
    let multisig = psbt_inspect_hex(
        BIP174_INPUT2_MULTISIG_P2WSH_HEX.to_owned(),
        ChainProfileFrb::Testnet3,
    )
    .unwrap();
    assert_eq!(
        multisig.report.missing.inputs[0].input_type,
        InputTypeFrb::P2shP2wsh
    );
}
