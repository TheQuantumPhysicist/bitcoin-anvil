//! Bridge-level tests for the sighash laboratory, on the Coinbin
//! signed vector (provenance in `anvil-core/src/fixtures.rs` and
//! Coinbin test.html test 18, MIT-licensed, Copyright (c) 2014
//! `OutCast3k`) and the BIP 143 native `P2WPKH` example.

use super::{
    FieldCoverageFrb, PrevoutFrb, SighashAlgorithmFrb, SighashModeFrb, SignatureValidityFrb,
    sighash_explain, sighash_verify,
};
use crate::api::BridgeError;

/// Coinbin test 18, signed (mainnet, legacy).
const MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// The digest the engine's own test suite pins for this vector under
/// `SIGHASH_ALL` (`anvil-core::sighash::tests::COINBIN_LEGACY_ALL`).
const COINBIN_LEGACY_ALL: &str = "9302bda273a887cb40c13e02a50b4071a31fd3aae3ae04021b0b843dd61ad18e";

/// The signature and pubkey pushes of the fixture's scriptSig, hex.
const COINBIN_SIG_HEX: &str = "30440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01";
const COINBIN_PUBKEY_HEX: &str = "0450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6";

/// The prevout the fixture spends: 1 BTC to the P2PKH script the
/// unsigned fixture carries as its scriptSig (the Coinbin signing
/// serialization embeds the prevout script).
fn coinbin_prevout() -> PrevoutFrb {
    PrevoutFrb {
        value_sat: 100_000_000,
        script_pubkey_hex: "76a914010966776006953d5567439e5e39f86a0d273bee88ac".to_owned(),
    }
}

#[test]
fn explain_of_the_coinbin_vector_matches_the_pinned_digest() {
    let explanation = sighash_explain(
        MAINNET_SIGNED_HEX.to_owned(),
        0,
        0x01,
        vec![Some(coinbin_prevout())],
    )
    .unwrap();
    assert_eq!(explanation.digest_hex, COINBIN_LEGACY_ALL);
    assert_eq!(explanation.algorithm, SighashAlgorithmFrb::Legacy);
    assert_eq!(explanation.sighash_type, SighashModeFrb::All);
    // Legacy commits to everything, by position ranges over one input
    // and one output; no amounts (BIP 143 brought those).
    assert!(matches!(explanation.coverage.inputs, FieldCoverageFrb::All));
    assert!(matches!(
        explanation.coverage.outputs,
        FieldCoverageFrb::All
    ));
    assert!(matches!(
        explanation.coverage.version,
        FieldCoverageFrb::All
    ));
    assert!(matches!(
        explanation.coverage.locktime,
        FieldCoverageFrb::All
    ));
    assert_eq!(explanation.prevout_amount_sat, None);
    // The script code is the prevout script itself for a legacy spend.
    assert_eq!(
        explanation.script_code_hex.as_deref(),
        Some("76a914010966776006953d5567439e5e39f86a0d273bee88ac")
    );
}

#[test]
fn verify_of_the_coinbin_signature_is_valid() {
    let verdict = sighash_verify(
        MAINNET_SIGNED_HEX.to_owned(),
        0,
        0x01,
        COINBIN_SIG_HEX.to_owned(),
        COINBIN_PUBKEY_HEX.to_owned(),
        vec![Some(coinbin_prevout())],
    )
    .unwrap();
    assert!(matches!(verdict, SignatureValidityFrb::Valid));
}

#[test]
fn verify_reports_a_mismatched_sighash_type_as_typed_invalid() {
    let verdict = sighash_verify(
        MAINNET_SIGNED_HEX.to_owned(),
        0,
        // The signature carries SIGHASH_ALL; asking for SINGLE must
        // name the mismatch, not a generic failure.
        0x03,
        COINBIN_SIG_HEX.to_owned(),
        COINBIN_PUBKEY_HEX.to_owned(),
        vec![Some(coinbin_prevout())],
    )
    .unwrap();
    match verdict {
        SignatureValidityFrb::Invalid {
            reason:
                super::InvalidReasonFrb::SighashTypeMismatch {
                    signature_type,
                    requested,
                },
        } => {
            assert_eq!(signature_type, 0x01);
            assert_eq!(requested, 0x03);
        }
        other => panic!("expected a typed mismatch, got {other:?}"),
    }
}

#[test]
fn verify_of_tampered_material_is_not_verifiable_not_an_error() {
    // The engine's policy: uninterpretable caller material is a
    // not-verifiable verdict, never a panic or a request error.
    let verdict = sighash_verify(
        MAINNET_SIGNED_HEX.to_owned(),
        0,
        0x01,
        "zz".to_owned(),
        COINBIN_PUBKEY_HEX.to_owned(),
        vec![Some(coinbin_prevout())],
    )
    .unwrap();
    assert!(matches!(
        verdict,
        SignatureValidityFrb::NotVerifiable {
            why: super::NotVerifiableReasonFrb::SignatureEncoding
        }
    ));
}

#[test]
fn explain_refuses_a_bad_sighash_type_with_the_engine_reason() {
    let error = sighash_explain(
        MAINNET_SIGNED_HEX.to_owned(),
        0,
        0x77,
        vec![Some(coinbin_prevout())],
    )
    .unwrap_err();
    match error {
        BridgeError::Rejected { detail } => {
            assert!(detail.contains("sighash type"), "detail: {detail}");
        }
    }
}

/// BIP 143's native-P2WPKH example: unsigned transaction (input 1 of
/// the vector), segwit v0, `SIGHASH_ALL`, the BIP's pinned digest.
const BIP143_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

#[test]
fn explain_of_the_bip143_example_commits_amounts_and_scripts() {
    // BIP 143 example 1 (native P2WPKH), input 1: the same setup the
    // engine's own suite pins, with the published ALL digest. The
    // unsigned input carries no outpoint script of its own; segwit v0
    // pulls the prevout's amount and script in as committed data.
    let prevouts = vec![
        None,
        Some(PrevoutFrb {
            value_sat: 600_000_000,
            script_pubkey_hex: "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1".to_owned(),
        }),
    ];
    let explanation = sighash_explain(BIP143_UNSIGNED_HEX.to_owned(), 1, 0x01, prevouts).unwrap();
    assert_eq!(explanation.algorithm, SighashAlgorithmFrb::SegwitV0);
    // The amount travels in satoshis, exact, beside the prevout script.
    assert_eq!(explanation.prevout_amount_sat, Some(600_000_000));
    assert_eq!(
        explanation.prevout_script_hex.as_deref(),
        Some("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
    );
    // The BIP pins the input-1 digest under SIGHASH_ALL.
    assert_eq!(
        explanation.digest_hex,
        "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    );
}
