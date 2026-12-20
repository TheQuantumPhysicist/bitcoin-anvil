//! The external-wallet interoperability workflow as an executable,
//! fixture-based round trip (spec section 19's mandatory nine-step
//! workflow), consuming only the crate's public API.
//!
//! - Steps 1-4 (ours): the BIP 174 utxo-stage vector plays the imported
//!   unsigned PSBT; a set-value edit runs through the public edit API and
//!   the result exports through the public serialization.
//! - Steps 5-7 (wallet boundary): documented, not data-flowed. The BIP 174
//!   fully signed forms are not in the captured fixtures, so the bridge
//!   test pins the same-unsigned-transaction equality between the exported
//!   PSBT and the BIP 174 signed-form vector that makes the substitution
//!   honest, and the edited export stays on the Phase 5 side of the
//!   boundary.
//! - Steps 6 and 8-9 (ours): the controlled test signer is a throwaway
//!   test key that signs the recomputed sighash of the BIP 174 vector's
//!   own transaction through the public anvil-core explain API; the signed
//!   result re-imports through the public parse, finalizes through the
//!   public finalize API, and every input signature re-verifies
//!   independently through the anvil-core sighash verify path with
//!   prevouts from the vector.
//! - Live hardware (Sparrow plus a device) is never claimed here; the
//!   recorded checklist for a real device test lives in
//!   docs/TEST_PLAN.md.

use crate::edit::set_value;
use crate::finalize::finalize;
use crate::parse::{parse_base64, parse_hex};
use crate::roundtrip::{to_base64, to_hex};
use crate::test_util::{random_keypair, random_range, random_seed, rng_from};
use anvil_core::{SignatureValidity, explain, verify};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::{Amount, PublicKey, Transaction};
use rstest::rstest;

/// Steps 1-4: edit an output value on the utxo-stage vector and export it;
/// the edit report and the byte-level round trip through both encodings
/// are pinned.
#[test]
fn steps_1_to_4_edit_export_round_trip() {
    let psbt = parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let value = Amount::from_sat(90_000_000);
    let outcome = set_value(&psbt, 1, value).unwrap();

    // The utxo-stage vector carries no signature metadata, so the report
    // has nothing to invalidate and no warnings to surface.
    assert!(outcome.report.invalidated.is_empty());
    assert!(outcome.report.warnings.is_empty());
    assert_only_output_value_changed(&psbt.unsigned_tx, &outcome.psbt.unsigned_tx, 1, value);

    let exported = to_base64(&outcome.psbt);
    assert_ne!(exported, crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64);
    let reimported = parse_base64(&exported).unwrap();
    assert_eq!(reimported.serialize(), outcome.psbt.serialize());
    assert_eq!(to_base64(&reimported), exported);
    assert_eq!(parse_hex(&to_hex(&reimported)).unwrap(), outcome.psbt);
}

/// Randomized steps 1-4: the output index and the replacement value are
/// drawn per run; the same edit, report, and round-trip properties hold.
#[rstest]
#[trace]
fn steps_1_to_4_edit_export_round_trip_random(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let psbt = parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap();
    let index = random_range(&mut rng, 0..psbt.unsigned_tx.output.len());
    // Both vector outputs carry 100,000,000 sat, so the drawn value always
    // changes the transaction.
    let value = Amount::from_sat(random_range(&mut rng, 1..=50_000_000_u64));
    let outcome = set_value(&psbt, index, value).unwrap();

    assert!(outcome.report.invalidated.is_empty());
    assert!(outcome.report.warnings.is_empty());
    assert_only_output_value_changed(&psbt.unsigned_tx, &outcome.psbt.unsigned_tx, index, value);

    let exported = to_base64(&outcome.psbt);
    assert_ne!(exported, crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64);
    let reimported = parse_base64(&exported).unwrap();
    assert_eq!(reimported.serialize(), outcome.psbt.serialize());
    assert_eq!(to_base64(&reimported), exported);
}

/// Steps 5-7: the wallet boundary as a documented bridge. Sparrow is not
/// exercised; the BIP 174 signed-form vector plays the signer's return
/// value.
#[test]
fn steps_5_to_7_wallet_boundary_bridge() {
    // The PSBT at the wallet boundary: the utxo-stage vector exported and
    // re-imported (the wallet's parse view, unedited).
    let boundary = parse_base64(&to_base64(
        &parse_base64(crate::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).unwrap(),
    ))
    .unwrap();
    let signed = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();

    // Substitution honesty: signatures commit to the whole unsigned
    // transaction, so the signed vector stands in for the signer's return
    // value only if it describes the same unsigned transaction as the PSBT
    // the wallet received. The engine-level equality and the txid below
    // are that check.
    assert_eq!(boundary.unsigned_tx, signed.unsigned_tx);
    assert_eq!(
        boundary.unsigned_tx.compute_txid(),
        signed.unsigned_tx.compute_txid()
    );
    // The set-value edit of steps 1-4 changes the transaction, so the
    // fixture signer cannot sign the edited export: carrying an edited
    // PSBT through a real signer stays untested until Phase 5.
}

/// Steps 6 and 8-9: a controlled test signer signs the vector's own
/// transaction, the signed result re-imports through parse, finalizes
/// through the public API, and the signature re-verifies independently
/// against a digest recomputed from the vector's own prevout.
///
/// The workspace has no PSBT-level signing capability until Phase 5, so
/// the signer is a throwaway test key over the public anvil-core explain
/// digest: no crate API changes, no real keys, and the signature is real,
/// which is what makes the all-Valid verdict meaningful.
#[rstest]
#[trace]
fn steps_8_to_9_reimport_finalize_and_verify(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let psbt = parse_hex(crate::fixtures::BIP174_INPUT1_SIGHASH_ALL_HEX).unwrap();

    // The vector's input declares SIGHASH_ALL; the signer honors it.
    let sighash_type = psbt.inputs[0]
        .sighash_type
        .expect("the vector declares a sighash type")
        .to_u32();
    assert_eq!(sighash_type, 0x01);

    // Prevout from the vector: the non-witness utxo's output at the
    // outpoint's vout.
    let prev_tx = psbt.inputs[0]
        .non_witness_utxo
        .clone()
        .expect("the vector carries the non-witness utxo");
    let vout =
        usize::try_from(psbt.unsigned_tx.input[0].previous_output.vout).expect("vout fits usize");
    let prevout = prev_tx.output[vout].clone();

    // The controlled test signer: recompute the sighash through the
    // public explain API and sign it with a throwaway key.
    let explanation =
        explain(&psbt.unsigned_tx, 0, sighash_type, &[Some(prevout.clone())]).unwrap();
    let digest: [u8; 32] = Vec::from_hex(&explanation.digest_hex)
        .unwrap()
        .try_into()
        .expect("32-byte digest");
    let secp = Secp256k1::signing_only();
    let (secret, public) = random_keypair(&mut rng);
    let pubkey = PublicKey::new(public);
    let signature = bitcoin::ecdsa::Signature::sighash_all(
        secp.sign_ecdsa(&Message::from_digest(digest), &secret),
    );

    let mut signed = psbt.clone();
    signed.inputs[0].partial_sigs.insert(pubkey, signature);

    // Steps 7-8: the wallet exports the signed result; Bitcoin Anvil
    // re-imports it through parse. Signing changed nothing but the
    // signature map: the unsigned transaction is unchanged.
    let reimported = parse_base64(&to_base64(&signed)).unwrap();
    assert_eq!(reimported.unsigned_tx, psbt.unsigned_tx);

    // Step 9: finalize, extract, and re-verify the signature against a
    // digest recomputed from the vector's own prevout.
    let outcome = finalize(&reimported).unwrap();
    let sig_hex = signature.to_vec().as_hex().to_string();
    let validity = verify(
        &outcome.transaction,
        0,
        sighash_type,
        &sig_hex,
        &pubkey.to_bytes(),
        &[Some(prevout)],
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// The edit changed exactly one output's value: version, locktime, every
/// input, every scriptPubKey, and every other value are untouched.
fn assert_only_output_value_changed(
    original: &Transaction,
    edited: &Transaction,
    index: usize,
    value: Amount,
) {
    assert_eq!(original.version, edited.version);
    assert_eq!(original.lock_time, edited.lock_time);
    assert_eq!(original.input, edited.input);
    assert_eq!(original.output.len(), edited.output.len());
    for (i, (before, after)) in original.output.iter().zip(edited.output.iter()).enumerate() {
        assert_eq!(
            before.script_pubkey, after.script_pubkey,
            "output {i} scriptPubKey"
        );
        if i == index {
            assert_eq!(after.value, value, "output {i} value");
        } else {
            assert_eq!(before.value, after.value, "output {i} value");
        }
    }
}
