//! Tests for the sighash module: official BIP 143 digests, the ported
//! Coinbin signed fixture (independent re-verification of a Coinbin
//! signature), the coverage tables cross-checked against engine digests,
//! typed error edges, and randomized sign/verify round trips.
//!
//! Round-trip tests generate throwaway secret keys from the test RNG; no
//! real keys or funds are ever involved (spec section 2).

use super::{
    ChangedCoverage, CommitmentChange, FieldCoverage, InvalidReason, NotVerifiableReason,
    SighashAlgorithm, SighashError, SighashMode, SignatureValidity, diff_coverage, explain, verify,
};
use crate::fixtures::{BIP143_P2WPKH_UNSIGNED_HEX, COINBIN_MAINNET_SIGNED_HEX};
use crate::test_util::{random_bytes, random_range, random_seed, rng_from};
use bitcoin::absolute::LockTime;
use bitcoin::blockdata::script::Instruction;
use bitcoin::blockdata::transaction::Version;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::{
    Amount, OutPoint, PubkeyHash, ScriptBuf, ScriptHash, Sequence, Transaction, TxIn, TxOut, Txid,
    WScriptHash, Witness,
};
use randomness::Rng;
use rstest::rstest;
use strum::IntoEnumIterator;

/// BIP 143 example 1 (native P2WPKH), input 1, SIGHASH_ALL digest. Published
/// in BIP 143 (https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki)
/// and asserted by bitcoin 0.32's own `bip143_p2wpkh` test.
const BIP143_NATIVE_ALL: &str = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670";

/// BIP 143 example 1 digests for the remaining flags, pinned from the
/// engine's SighashCache over the same published transaction; the ALL digest
/// above anchors the fixture and the plumbing.
const BIP143_NATIVE_NONE: &str = "6ff11a9b87fb510a3a31af006bd3811b632f8a39d88a2bfda49cee203dcc356e";
const BIP143_NATIVE_SINGLE: &str =
    "f4fe57286dd2ca8ac0e3dfccd54c352fcdcacbed80f194e264b75d7a7c74e4ce";
const BIP143_NATIVE_ALL_ANYONECANPAY: &str =
    "fc5b6bbc855883bcfdaefb77071740ccde4929f15e6a13286584e779b2529d91";

/// BIP 143 example 2 (P2SH-P2WPKH), input 0, SIGHASH_ALL digest. Published in
/// BIP 143 and asserted by bitcoin 0.32's `bip143_p2wpkh_nested_in_p2sh` test.
const BIP143_P2SH_P2WPKH_ALL: &str =
    "64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6";

/// BIP 143 P2WSH example digests (all six ECDSA flag combinations), as
/// asserted by bitcoin 0.32's `bip143_p2wsh_nested_in_p2sh*` tests, which
/// port the BIP 143 P2WSH example.
const BIP143_P2WSH_ALL: &str = "185c0be5263dce5b4bb50a047973c1b6272bfbd0103a89444597dc40b248ee7c";
const BIP143_P2WSH_NONE: &str = "e9733bc60ea13c95c6527066bb975a2ff29a925e80aa14c213f686cbae5d2f36";
const BIP143_P2WSH_SINGLE: &str =
    "1e1f1c303dc025bd664acb72e583e933fae4cff9148bf78c157d1e8f78530aea";
const BIP143_P2WSH_ALL_ANYONECANPAY: &str =
    "2a67f03e63a6a422125878b40b82da593be8d4efaafe88ee528af6e5a9955c6e";
const BIP143_P2WSH_NONE_ANYONECANPAY: &str =
    "781ba15f3779d5542ce8ecb5c18716733a5ee42a6f51488ec96154934e2c890a";
const BIP143_P2WSH_SINGLE_ANYONECANPAY: &str =
    "511e8e52ed574121fc1b654970395502128263f62662e076dc6baf05c2e6a99b";

/// Digest of the Coinbin mainnet signed fixture over its reconstructed P2PKH
/// script code, pinned from the engine's legacy sighash. The signature inside
/// the fixture verifies against this digest (see `coinbin_signature_verifies`),
/// which is the independent confirmation that Coinbin signed exactly these
/// bytes.
const COINBIN_LEGACY_ALL: &str = "9302bda273a887cb40c13e02a50b4071a31fd3aae3ae04021b0b843dd61ad18e";

/// The BIP 143 example 1 native P2WPKH prevout: amount and scriptPubKey.
fn bip143_native_prevout() -> TxOut {
    TxOut {
        value: Amount::from_sat(600_000_000),
        script_pubkey: ScriptBuf::from_hex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
            .expect("fixed valid P2WPKH program"),
    }
}

fn parsed(hex_str: &str) -> Transaction {
    deserialize::<Transaction>(&Vec::from_hex(hex_str).unwrap()).unwrap()
}

/// The scriptSig's data pushes, hex-encoded.
fn script_sig_pushes_hex(tx: &Transaction, index: usize) -> Vec<String> {
    tx.input[index]
        .script_sig
        .instructions()
        .map(|item| match item.unwrap() {
            Instruction::PushBytes(data) => data.as_bytes()[..].as_hex().to_string(),
            Instruction::Op(_) => panic!("fixture scriptSig is push-only"),
        })
        .collect()
}

/// All modes' digests of BIP 143 example 1 (native P2WPKH), against the
/// published ALL digest and the engine-pinned remaining flags.
#[rstest]
#[case(0x01, BIP143_NATIVE_ALL)]
#[case(0x02, BIP143_NATIVE_NONE)]
#[case(0x03, BIP143_NATIVE_SINGLE)]
#[case(0x81, BIP143_NATIVE_ALL_ANYONECANPAY)]
fn bip143_native_p2wpkh_digests(#[case] sighash_type: u32, #[case] expected: &str) {
    let tx = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
    let prevouts = [None, Some(bip143_native_prevout())];
    let explanation = explain(&tx, 1, sighash_type, &prevouts).unwrap();
    assert_eq!(explanation.digest_hex, expected);
    assert_eq!(explanation.algorithm, SighashAlgorithm::SegwitV0);
    assert_eq!(
        explanation.sighash_type,
        SighashMode::from_consensus(sighash_type).unwrap()
    );
}

/// The BIP 143 example 1 report: script code is the engine-derived P2PKH
/// form of the witness program, prevout amount and script are reported, and
/// non-ANYONECANPAY commits to everything.
#[test]
fn bip143_native_p2wpkh_report() {
    let tx = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
    let prevouts = [None, Some(bip143_native_prevout())];
    let explanation = explain(&tx, 1, 0x01, &prevouts).unwrap();
    assert_eq!(
        explanation.script_code_hex.as_deref(),
        Some("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac")
    );
    assert_eq!(
        explanation.prevout_amount,
        Some(Amount::from_sat(600_000_000))
    );
    assert_eq!(
        explanation.prevout_script_hex.as_deref(),
        Some("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
    );
    let coverage = explanation.coverage;
    assert_eq!(coverage.inputs, FieldCoverage::All);
    assert_eq!(coverage.outputs, FieldCoverage::All);
    assert_eq!(coverage.sequences, FieldCoverage::All);
    assert_eq!(coverage.version, FieldCoverage::All);
    assert_eq!(coverage.locktime, FieldCoverage::All);
}

/// BIP 143 example 2 (P2SH-P2WPKH): the scriptSig carries the witness-program
/// redeem script and the prevout is P2SH; the digest matches the published
/// value. The scriptSig push and witness contents do not enter the BIP 143
/// digest, so adding them to the fixture transaction preserves the pin.
#[test]
fn bip143_p2sh_p2wpkh_wrapped() {
    let mut tx = parsed(
        "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a547701000000\
         00feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac00\
         08af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000",
    );
    let redeem = ScriptBuf::from_hex("001479091972186c449eb1ded22b78e40d009bdf0089")
        .expect("fixed valid redeem script");
    tx.input[0].script_sig = ScriptBuf::builder()
        .push_slice(push_bytes(redeem.as_bytes()))
        .into_script();
    let prevout = TxOut {
        value: Amount::from_sat(1_000_000_000),
        script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_raw_hash(
            bitcoin::hashes::hash160::Hash::hash(redeem.as_bytes()),
        )),
    };
    let explanation = explain(&tx, 0, 0x01, &[Some(prevout)]).unwrap();
    assert_eq!(explanation.digest_hex, BIP143_P2SH_P2WPKH_ALL);
    assert_eq!(explanation.algorithm, SighashAlgorithm::SegwitV0);
    // The script code is the P2PKH form of the witness program, derived from
    // the redeem script push.
    assert_eq!(
        explanation.script_code_hex.as_deref(),
        Some("76a91479091972186c449eb1ded22b78e40d009bdf008988ac")
    );
}

/// The BIP 143 P2WSH example (bitcoin 0.32 `bip143_p2wsh_nested_in_p2sh*`
/// vectors): wrapped classification with the witness script as script code,
/// pinned digests for all six ECDSA flag combinations.
#[rstest]
#[case(0x01, BIP143_P2WSH_ALL)]
#[case(0x02, BIP143_P2WSH_NONE)]
#[case(0x03, BIP143_P2WSH_SINGLE)]
#[case(0x81, BIP143_P2WSH_ALL_ANYONECANPAY)]
#[case(0x82, BIP143_P2WSH_NONE_ANYONECANPAY)]
#[case(0x83, BIP143_P2WSH_SINGLE_ANYONECANPAY)]
fn bip143_p2wsh_wrapped_all_flags(#[case] sighash_type: u32, #[case] expected: &str) {
    let mut tx = parsed(
        "010000000136641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e0100000000\
         ffffffff0200e9a435000000001976a914389ffce9cd9ae88dcc0631e88a821ffdbe9bfe2688acc0832f\
         05000000001976a9147480a33f950689af511e6e84c138dbbd3c3ee41588ac00000000",
    );
    let witness_script = ScriptBuf::from_hex(
        "56210307b8ae49ac90a048e9b53357a2354b3334e9c8bee813ecb98e99a7e07e8c3ba32103b28f0c28\
         bfab54554ae8c658ac5c3e0ce6e79ad336331f78c428dd43eea8449b21034b8113d703413d57761b8b\
         9781957b8c0ac1dfe69f492580ca4195f50376ba4a21033400f6afecb833092a9a21cfdf1ed1376e58\
         c5d1f47de74683123987e967a8f42103a6d48b1131e94ba04d9737d61acdaa1322008af9602b3b1486\
         2c07a1789aac162102d8b661b0b3302ee2f162b09e07a55ad5dfbe673a9f01d9f0c19617681024306b\
         56ae",
    )
    .expect("fixed valid witness script");
    let redeem = ScriptBuf::new_p2wsh(&WScriptHash::from_raw_hash(
        bitcoin::hashes::sha256::Hash::hash(witness_script.as_bytes()),
    ));
    tx.input[0].script_sig = ScriptBuf::builder()
        .push_slice(push_bytes(redeem.as_bytes()))
        .into_script();
    tx.input[0].witness = Witness::from_slice(&[witness_script.as_bytes().to_vec()]);
    let prevout = TxOut {
        value: Amount::from_sat(987_654_321),
        script_pubkey: ScriptBuf::new_p2sh(&ScriptHash::from_raw_hash(
            bitcoin::hashes::hash160::Hash::hash(redeem.as_bytes()),
        )),
    };
    let explanation = explain(&tx, 0, sighash_type, &[Some(prevout)]).unwrap();
    assert_eq!(explanation.digest_hex, expected);
    assert_eq!(explanation.algorithm, SighashAlgorithm::SegwitV0);
    // The script code is the witness script itself.
    assert_eq!(
        explanation.script_code_hex.as_deref(),
        Some(witness_script.as_bytes()[..].as_hex().to_string()).as_deref()
    );
}

/// The ported Coinbin signed fixture: legacy algorithm, P2PKH script code
/// reconstructed from the scriptSig pubkey push, everything committed, and
/// the digest pinned (the embedded signature's verification below is the
/// independent confirmation).
#[test]
fn coinbin_legacy_explained() {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    let explanation = explain(&tx, 0, 0x01, &[None]).unwrap();
    assert_eq!(explanation.algorithm, SighashAlgorithm::Legacy);
    assert_eq!(explanation.sighash_type, SighashMode::All);
    assert_eq!(explanation.digest_hex, COINBIN_LEGACY_ALL);
    // The reconstruction equals the P2PKH script the unsigned Coinbin
    // fixture carries inside its scriptSig (see COINBIN_MAINNET_UNSIGNED_HEX).
    assert_eq!(
        explanation.script_code_hex.as_deref(),
        Some("76a914010966776006953d5567439e5e39f86a0d273bee88ac")
    );
    // Legacy sighash commits to everything and to no prevout data.
    let coverage = explanation.coverage;
    assert_eq!(coverage.inputs, FieldCoverage::All);
    assert_eq!(coverage.outputs, FieldCoverage::All);
    assert_eq!(coverage.sequences, FieldCoverage::All);
    assert_eq!(coverage.version, FieldCoverage::All);
    assert_eq!(coverage.locktime, FieldCoverage::All);
    assert_eq!(explanation.prevout_amount, None);
    assert_eq!(explanation.prevout_script_hex, None);
}

/// The embedded Coinbin signature verifies against the recomputed digest:
/// an independent re-verification of a Coinbin-signed transaction (spec
/// section 12, signature validity).
#[test]
fn coinbin_signature_verifies() {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    let pushes = script_sig_pushes_hex(&tx, 0);
    let (sig_hex, pubkey_hex) = (pushes[0].clone(), pushes[1].clone());
    assert_eq!(
        verify(
            &tx,
            0,
            0x01,
            &sig_hex,
            &Vec::from_hex(&pubkey_hex).unwrap(),
            &[None]
        )
        .unwrap(),
        SignatureValidity::Valid
    );
    // The same digest when the prevout script is supplied instead of
    // reconstructed: prevout and reconstruction agree.
    let prevout = TxOut {
        value: Amount::from_sat(100_000_000),
        script_pubkey: ScriptBuf::from_hex("76a914010966776006953d5567439e5e39f86a0d273bee88ac")
            .expect("fixed valid P2PKH script"),
    };
    assert_eq!(
        verify(
            &tx,
            0,
            0x01,
            &sig_hex,
            &Vec::from_hex(&pubkey_hex).unwrap(),
            &[Some(prevout)]
        )
        .unwrap(),
        SignatureValidity::Valid
    );
}

/// Tampering any committed field after signing invalidates the signature.
#[rstest]
#[case("version")]
#[case("locktime")]
#[case("output value")]
#[case("sequence")]
fn coinbin_tampered_signature_is_invalid(#[case] field: &str) {
    let mut tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    let pushes = script_sig_pushes_hex(&tx, 0);
    let (sig_hex, pubkey_hex) = (pushes[0].clone(), pushes[1].clone());
    let pubkey = Vec::from_hex(&pubkey_hex).unwrap();
    match field {
        "version" => tx.version = Version::TWO,
        "locktime" => tx.lock_time = LockTime::from_consensus(1),
        "output value" => tx.output[0].value = Amount::from_sat(tx.output[0].value.to_sat() + 1),
        "sequence" => tx.input[0].sequence = Sequence::from_consensus(0xFFFF_FFFE),
        _ => unreachable!("test table"),
    }
    assert_eq!(
        verify(&tx, 0, 0x01, &sig_hex, &pubkey, &[None]).unwrap(),
        SignatureValidity::Invalid {
            reason: InvalidReason::EcdsaMismatch
        }
    );
}

/// Unparsable signature or key material is NotVerifiable, never Invalid and
/// never Valid.
#[rstest]
#[case("not hex at all", NotVerifiableReason::SignatureEncoding)]
#[case("aabb", NotVerifiableReason::SignatureEncoding)]
#[case(
    "30440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01",
    NotVerifiableReason::PubkeyEncoding
)]
fn unparsable_material_is_not_verifiable(
    #[case] signature_hex: &str,
    #[case] expected_reason: NotVerifiableReason,
) {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    assert_eq!(
        verify(&tx, 0, 0x01, signature_hex, &[0x00; 33], &[None]).unwrap(),
        SignatureValidity::NotVerifiable {
            why: expected_reason
        }
    );
    // Valid signature hex, invalid pubkey material.
    let pushes = script_sig_pushes_hex(&tx, 0);
    assert_eq!(
        verify(&tx, 0, 0x01, &pushes[0], &[], &[None]).unwrap(),
        SignatureValidity::NotVerifiable {
            why: NotVerifiableReason::PubkeyEncoding
        }
    );
}

/// A signature whose encoded sighash type differs from the requested one is
/// reported as a type mismatch, not a cryptographic failure.
#[test]
fn sighash_type_mismatch_is_reported() {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    let pushes = script_sig_pushes_hex(&tx, 0);
    // Same DER signature bytes, NONE (0x02) suffix instead of ALL (0x01).
    let sig_bytes = Vec::from_hex(&pushes[0]).unwrap();
    let mut none_sig = sig_bytes.clone();
    *none_sig.last_mut().unwrap() = 0x02;
    assert_eq!(
        verify(
            &tx,
            0,
            0x01,
            &none_sig[..].as_hex().to_string(),
            &Vec::from_hex(&pushes[1]).unwrap(),
            &[None]
        )
        .unwrap(),
        SignatureValidity::Invalid {
            reason: InvalidReason::SighashTypeMismatch {
                signature_type: 0x02,
                requested: 0x01,
            }
        }
    );
}

/// SIGHASH_SINGLE for an input with no output at the same index is a typed
/// error for every algorithm; the legacy consensus one-hash behavior is
/// never surfaced (spec section 20; the Coinbin crash is prevented).
#[rstest]
#[case("legacy", 0)]
#[case("segwit v0", 1)]
#[case("taproot", 0)]
fn single_beyond_outputs_is_typed_error(#[case] algorithm: &str, #[case] outputs: usize) {
    let (tx, prevouts, index) = match algorithm {
        "legacy" => {
            let mut tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
            tx.output.clear();
            (tx, vec![None], 0)
        }
        "segwit v0" => {
            let mut tx = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
            tx.output.truncate(1);
            // Signing input 1 with one output: 1 >= 1 is the bound violation.
            (tx, vec![None, Some(bip143_native_prevout())], 1)
        }
        "taproot" => {
            let mut tx = taproot_spend_tx();
            tx.output.clear();
            (tx, vec![Some(taproot_prevout())], 0)
        }
        _ => unreachable!("test table"),
    };
    assert_eq!(
        explain(&tx, index, 0x03, &prevouts).unwrap_err(),
        SighashError::SingleIndexBeyondOutputs { index, outputs }
    );
}

/// Invalid sighash type combinations and SIGHASH_DEFAULT on non-taproot
/// inputs are typed errors (spec section 20).
#[rstest]
#[case(0x04)]
#[case(0x7f)]
#[case(0x80)]
#[case(0x84)]
fn invalid_sighash_type_is_typed_error(#[case] sighash_type: u32) {
    let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
    assert_eq!(
        explain(&tx, 0, sighash_type, &[None]).unwrap_err(),
        SighashError::InvalidSighashType {
            value: sighash_type
        }
    );
}

#[rstest]
#[case("legacy")]
#[case("segwit v0")]
fn default_sighash_type_requires_taproot(#[case] algorithm: &str) {
    match algorithm {
        "legacy" => {
            let tx = parsed(COINBIN_MAINNET_SIGNED_HEX);
            assert_eq!(
                explain(&tx, 0, 0x00, &[None]).unwrap_err(),
                SighashError::DefaultSighashTypeRequiresTaproot
            );
        }
        "segwit v0" => {
            let tx = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
            let prevouts = [None, Some(bip143_native_prevout())];
            assert_eq!(
                explain(&tx, 1, 0x00, &prevouts).unwrap_err(),
                SighashError::DefaultSighashTypeRequiresTaproot
            );
        }
        _ => unreachable!("test table"),
    }
}

/// Missing prevout metadata is refused with typed errors: prevout slice
/// length, taproot prevout needs, and prevout count mismatch.
#[test]
fn missing_metadata_is_typed_error() {
    let tx = taproot_spend_tx();
    assert_eq!(
        explain(&tx, 0, 0x00, &[]).unwrap_err(),
        SighashError::PrevoutCountMismatch {
            supplied: 0,
            inputs: 1
        }
    );
    // A witness-less input with no prevout script cannot be classified.
    assert_eq!(
        explain(&tx, 0, 0x00, &[None]).unwrap_err(),
        SighashError::PrevoutUnavailable { input: 0 }
    );
    // A known taproot input that commits to a missing prevout: the typed
    // needs-prevouts error, never a guessed digest.
    let mut two_input = taproot_spend_tx();
    two_input.input.push(two_input.input[0].clone());
    let known_taproot = vec![Some(taproot_prevout()), None];
    assert_eq!(
        explain(&two_input, 0, 0x00, &known_taproot).unwrap_err(),
        SighashError::TaprootNeedsPrevouts {
            input: 0,
            missing: 1
        }
    );
    // Under ANYONECANPAY only the signing input's prevout is needed.
    let explanation = explain(&tx, 0, 0x81, &[Some(taproot_prevout())]).unwrap();
    assert_eq!(explanation.algorithm, SighashAlgorithm::Taproot);
    assert_eq!(explanation.sighash_type, SighashMode::AllAnyoneCanPay);
    assert_eq!(
        explanation.coverage.inputs,
        FieldCoverage::Range { start: 0, end: 1 }
    );
}

/// A deterministic taproot key-path spend: one input whose prevout is a P2TR
/// output keyed by the test key, one output.
fn taproot_spend_tx() -> Transaction {
    let (xpk, _) = test_keypair().x_only_public_key();
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                    [0x11u8; 32],
                )),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(5_000),
            script_pubkey: p2tr_script(&xpk.serialize()),
        }],
    }
}

/// The P2TR prevout keyed by the fixed test key: SIGHASH_DEFAULT (mode 0)
/// digest, 64-byte signature round trip, 65-byte ALL round trip, type
/// mismatch verdicts, tamper invalidation, and missing prevouts.
#[test]
fn taproot_keypath_roundtrip() {
    let secp = Secp256k1::signing_only();
    let keypair = test_keypair();
    let (xpk, _) = keypair.x_only_public_key();
    let tx = taproot_spend_tx();
    let prevouts = [Some(taproot_prevout())];

    // SIGHASH_DEFAULT: 64-byte signature, everything committed.
    let explanation = explain(&tx, 0, 0x00, &prevouts).unwrap();
    assert_eq!(explanation.algorithm, SighashAlgorithm::Taproot);
    assert_eq!(explanation.sighash_type, SighashMode::Default);
    assert_eq!(explanation.script_code_hex, None);
    assert_eq!(explanation.prevout_amount, Some(Amount::from_sat(10_000)));
    assert_eq!(explanation.coverage.outputs, FieldCoverage::All);
    let digest = digest_bytes(&explanation.digest_hex);
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
    assert_eq!(
        verify(
            &tx,
            0,
            0x00,
            &signature.serialize()[..].as_hex().to_string(),
            xpk.serialize().as_slice(),
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Valid
    );

    // SIGHASH_ALL: 65-byte signature with the 0x01 suffix.
    let all = explain(&tx, 0, 0x01, &prevouts).unwrap();
    let digest = digest_bytes(&all.digest_hex);
    let mut sig65 = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
        .serialize()
        .to_vec();
    sig65.push(0x01);
    assert_eq!(
        verify(
            &tx,
            0,
            0x01,
            &sig65[..].as_hex().to_string(),
            xpk.serialize().as_slice(),
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Valid
    );

    // A 64-byte (SIGHASH_DEFAULT) signature requested as ALL is a type
    // mismatch, not a cryptographic failure.
    let digest = digest_bytes(&all.digest_hex);
    let sig64 = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
    assert_eq!(
        verify(
            &tx,
            0,
            0x01,
            &sig64.serialize()[..].as_hex().to_string(),
            xpk.serialize().as_slice(),
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Invalid {
            reason: InvalidReason::SighashTypeMismatch {
                signature_type: 0x00,
                requested: 0x01,
            }
        }
    );

    // Tampering a committed output invalidates the Schnorr signature.
    let mut tampered = tx.clone();
    tampered.output[0].value = Amount::from_sat(5_001);
    let digest = digest_bytes(&all.digest_hex);
    let sig65 = {
        let mut sig = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
            .serialize()
            .to_vec();
        sig.push(0x01);
        sig
    };
    assert_eq!(
        verify(
            &tampered,
            0,
            0x01,
            &sig65[..].as_hex().to_string(),
            xpk.serialize().as_slice(),
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Invalid {
            reason: InvalidReason::SchnorrMismatch
        }
    );

    // A 33-byte key is not a taproot key.
    let ecdsa_pubkey = keypair.public_key().serialize().to_vec();
    assert_eq!(
        verify(
            &tx,
            0,
            0x00,
            &sig64.serialize()[..].as_hex().to_string(),
            &ecdsa_pubkey,
            &prevouts
        )
        .unwrap(),
        SignatureValidity::NotVerifiable {
            why: NotVerifiableReason::PubkeyEncoding
        }
    );
}

/// A fixed throwaway test key (never a real key; spec section 2).
fn test_keypair() -> Keypair {
    let secp = Secp256k1::signing_only();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x01u8; 32]).unwrap())
}

fn taproot_prevout() -> TxOut {
    let (xpk, _) = test_keypair().x_only_public_key();
    TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: p2tr_script(&xpk.serialize()),
    }
}

fn digest_bytes(digest_hex: &str) -> [u8; 32] {
    let bytes = Vec::from_hex(digest_hex).unwrap();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&bytes);
    digest
}

/// A deterministic legacy 2-input/2-output transaction for coverage diffs.
fn legacy_two_by_two() -> Transaction {
    let p2pkh = |seed: u8| {
        ScriptBuf::new_p2pkh(&PubkeyHash::from_raw_hash(
            bitcoin::hashes::hash160::Hash::from_byte_array([seed; 20]),
        ))
    };
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        [0x21u8; 32],
                    )),
                    vout: 1,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        [0x22u8; 32],
                    )),
                    vout: 2,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(0xFFFF_FFFF),
                witness: Witness::new(),
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: p2pkh(0x31),
            },
            TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: p2pkh(0x32),
            },
        ],
    }
}

fn legacy_two_by_two_prevouts() -> Vec<Option<TxOut>> {
    vec![
        Some(TxOut {
            value: Amount::from_sat(150_000),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_raw_hash(
                bitcoin::hashes::hash160::Hash::from_byte_array([0x31; 20]),
            )),
        }),
        None,
    ]
}

/// Diff of a version change: the version is committed by every algorithm, so
/// the signature no longer verifies and both digests are reported.
#[test]
fn diff_version_change() {
    let before = legacy_two_by_two();
    let mut after = before.clone();
    after.version = Version::TWO;
    let report: ChangedCoverage =
        diff_coverage(&before, &after, 0, 0x01, &legacy_two_by_two_prevouts()).unwrap();
    assert_eq!(report.version, CommitmentChange::CommittedChanged);
    assert_eq!(report.locktime, CommitmentChange::CommittedUnchanged);
    assert_eq!(report.sequences, CommitmentChange::CommittedUnchanged);
    assert_eq!(report.inputs, CommitmentChange::CommittedUnchanged);
    assert_eq!(report.outputs, CommitmentChange::CommittedUnchanged);
    assert_eq!(report.script_code, CommitmentChange::CommittedUnchanged);
    assert_ne!(report.digest_before_hex, report.digest_after_hex.unwrap());
}

/// Diff of an output change under ALL: committed; under NONE: not committed
/// and the digests stay equal.
#[test]
fn diff_output_change_vs_none() {
    let before = legacy_two_by_two();
    let mut after = before.clone();
    after.output[0].value = Amount::from_sat(100_001);

    let all = diff_coverage(&before, &after, 0, 0x01, &legacy_two_by_two_prevouts()).unwrap();
    assert_eq!(all.outputs, CommitmentChange::CommittedChanged);
    assert_ne!(all.digest_before_hex, all.digest_after_hex.unwrap());

    let none = diff_coverage(&before, &after, 0, 0x02, &legacy_two_by_two_prevouts()).unwrap();
    assert_eq!(none.outputs, CommitmentChange::NotCommitted);
    assert_eq!(none.digest_before_hex, none.digest_after_hex.unwrap());
}

/// Legacy SIGHASH_SINGLE coverage: only the output at the signing index and
/// the sequences of inputs up to it are committed; later output and later
/// sequence changes are free (digests stay equal).
#[test]
fn diff_legacy_single_bounds() {
    let before = legacy_two_by_two();
    let prevouts = legacy_two_by_two_prevouts();

    let mut later_output = before.clone();
    later_output.output[1].value = Amount::from_sat(200_001);
    let report = diff_coverage(&before, &later_output, 0, 0x03, &prevouts).unwrap();
    assert_eq!(
        report.digest_before_hex,
        report.digest_after_hex.unwrap(),
        "legacy SINGLE does not commit to outputs after the signing index"
    );

    let mut later_sequence = before.clone();
    later_sequence.input[1].sequence = Sequence::from_consensus(0xFFFF_FFFD);
    let report = diff_coverage(&before, &later_sequence, 0, 0x03, &prevouts).unwrap();
    assert_eq!(
        report.digest_before_hex,
        report.digest_after_hex.unwrap(),
        "legacy SINGLE does not commit to sequences after the signing input"
    );

    let mut covered_output = before.clone();
    covered_output.output[0].value = Amount::from_sat(100_001);
    let report = diff_coverage(&before, &covered_output, 0, 0x03, &prevouts).unwrap();
    assert_eq!(report.outputs, CommitmentChange::CommittedChanged);
    assert_ne!(report.digest_before_hex, report.digest_after_hex.unwrap());
}

/// ANYONECANPAY narrows input commitments to the signing input: another
/// input's outpoint change is free under ACP and fatal without it; without
/// the changed input's prevout data the after-digest is None, not a guess.
#[test]
fn diff_anyonecanpay_input_bounds() {
    let before = legacy_two_by_two();
    let prevouts = legacy_two_by_two_prevouts();
    let mut after = before.clone();
    after.input[1].previous_output.vout = 7;

    let acp = diff_coverage(&before, &after, 0, 0x81, &prevouts).unwrap();
    assert_eq!(acp.inputs, CommitmentChange::CommittedUnchanged);
    assert_eq!(acp.digest_before_hex, acp.digest_after_hex.unwrap());

    let all = diff_coverage(&before, &after, 0, 0x01, &prevouts).unwrap();
    assert_eq!(all.inputs, CommitmentChange::CommittedChanged);
    // The covered outpoint changed, so the shared prevout slice describes
    // only the before-transaction: no honest after-digest exists.
    assert_eq!(all.digest_after_hex, None);
}

/// Segwit v0 commits to no scriptSig: a scriptSig change on another input
/// leaves the digest unchanged, while the same change on a legacy signature
/// breaks it.
#[test]
fn diff_segwit_v0_ignores_script_sigs() {
    let before = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
    let prevouts = [None, Some(bip143_native_prevout())];
    let mut after = before.clone();
    after.input[0].script_sig = ScriptBuf::builder()
        .push_slice(push_bytes(&[0x51u8; 4]))
        .into_script();
    let report = diff_coverage(&before, &after, 1, 0x01, &prevouts).unwrap();
    assert_eq!(report.inputs, CommitmentChange::CommittedUnchanged);
    assert_eq!(report.digest_before_hex, report.digest_after_hex.unwrap());
}

/// Randomized round trip: a random legacy transaction signed with a random
/// throwaway key verifies against the recomputed digest, and tampering a
/// committed field invalidates it.
#[rstest]
#[trace]
fn randomized_legacy_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secp = Secp256k1::signing_only();
    let (secret, pubkey_bytes) = random_key_and_pubkey(&mut rng);
    // ECDSA algorithms have no SIGHASH_DEFAULT; redraw until a mode with an
    // ECDSA type comes up.
    let mode = loop {
        let drawn = random_mode(&mut rng);
        if drawn != SighashMode::Default {
            break drawn;
        }
    };
    let mut tx = random_sighash_tx(&mut rng);
    // SINGLE requires an output at the signing index; index 0 with >= 1
    // outputs always satisfies that.
    let prevout = TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_raw_hash(
            bitcoin::hashes::hash160::Hash::hash(&pubkey_bytes),
        )),
    };
    let prevouts = (0..tx.input.len())
        .map(|i| (i == 0).then(|| prevout.clone()))
        .collect::<Vec<_>>();
    let explanation = explain(&tx, 0, mode.to_consensus_u32(), &prevouts).unwrap();
    assert_eq!(explanation.algorithm, SighashAlgorithm::Legacy);
    let signature = secp.sign_ecdsa(
        &Message::from_digest(digest_bytes(&explanation.digest_hex)),
        &secret,
    );
    let signed = bitcoin::ecdsa::Signature {
        signature,
        sighash_type: mode.ecdsa_type().unwrap(),
    };
    assert_eq!(
        verify(
            &tx,
            0,
            mode.to_consensus_u32(),
            &signed.to_vec()[..].as_hex().to_string(),
            &pubkey_bytes,
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Valid
    );

    // Tamper a field committed by every legacy mode: version, locktime, or
    // the signing input's sequence (committed even under SINGLE, which only
    // frees the sequences of later inputs).
    match random_range(&mut rng, 0..3usize) {
        0 => tx.version = flip_version(tx.version),
        1 => {
            tx.input[0].sequence =
                Sequence::from_consensus(tx.input[0].sequence.to_consensus_u32() ^ 0x1)
        }
        _ => tx.lock_time = LockTime::from_consensus(tx.lock_time.to_consensus_u32() + 1),
    }
    assert_eq!(
        verify(
            &tx,
            0,
            mode.to_consensus_u32(),
            &signed.to_vec()[..].as_hex().to_string(),
            &pubkey_bytes,
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Invalid {
            reason: InvalidReason::EcdsaMismatch
        }
    );
}

/// Randomized round trip: a random taproot key-path spend signed with a
/// random throwaway key verifies for every sighash type.
#[rstest]
#[trace]
fn randomized_taproot_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let secp = Secp256k1::signing_only();
    let keypair = random_keypair(&mut rng);
    let (xpk, _) = keypair.x_only_public_key();
    let xpk_bytes = xpk.serialize();
    let mode = random_mode(&mut rng);
    let tx = random_sighash_tx(&mut rng);
    let prevout = taproot_prevout_for(&xpk_bytes);
    let prevouts = vec![Some(prevout); tx.input.len()];
    let explanation = explain(&tx, 0, mode.to_consensus_u32(), &prevouts).unwrap();
    assert_eq!(explanation.algorithm, SighashAlgorithm::Taproot);
    let digest = digest_bytes(&explanation.digest_hex);
    let mut signature = secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
        .serialize()
        .to_vec();
    if mode != SighashMode::Default {
        signature.push(u8::try_from(mode.to_consensus_u32()).expect("mode values fit in u8"));
    }
    assert_eq!(
        verify(
            &tx,
            0,
            mode.to_consensus_u32(),
            &signature[..].as_hex().to_string(),
            &xpk_bytes,
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Valid
    );
    // Tamper the signing input's sequence: committed in every taproot mode
    // (ANYONECANPAY narrows to exactly this input, which stays committed).
    let mut tampered = tx.clone();
    tampered.input[0].sequence =
        Sequence::from_consensus(tampered.input[0].sequence.to_consensus_u32() ^ 0x1);
    assert_eq!(
        verify(
            &tampered,
            0,
            mode.to_consensus_u32(),
            &signature[..].as_hex().to_string(),
            &xpk_bytes,
            &prevouts
        )
        .unwrap(),
        SignatureValidity::Invalid {
            reason: InvalidReason::SchnorrMismatch
        }
    );
}

/// The load-bearing randomized cross-check: for a random transaction and
/// every (algorithm, mode) pair, tampering a field INSIDE the reported
/// coverage range always changes the engine digest, and tampering an
/// equivalent field OUTSIDE the range never does.
#[rstest]
#[trace]
fn randomized_coverage_tables_match_engine(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let tx = random_sighash_tx(&mut rng);
    let (_, pubkey_bytes) = random_key_and_pubkey(&mut rng);
    let (tap_xpk, _) = random_keypair(&mut rng).x_only_public_key();

    for mode in SighashMode::iter() {
        for algorithm in SighashAlgorithm::iter() {
            // SIGHASH_DEFAULT exists only for taproot.
            if mode == SighashMode::Default && algorithm != SighashAlgorithm::Taproot {
                continue;
            }
            let prevouts: Vec<Option<TxOut>> = match algorithm {
                SighashAlgorithm::Legacy => {
                    let script = ScriptBuf::new_p2pkh(&PubkeyHash::from_raw_hash(
                        bitcoin::hashes::hash160::Hash::hash(&pubkey_bytes),
                    ));
                    (0..tx.input.len())
                        .map(|i| {
                            (i == 0).then(|| TxOut {
                                value: Amount::from_sat(50_000),
                                script_pubkey: script.clone(),
                            })
                        })
                        .collect()
                }
                SighashAlgorithm::SegwitV0 => (0..tx.input.len())
                    .map(|i| {
                        (i == 0).then(|| TxOut {
                            value: Amount::from_sat(50_000),
                            script_pubkey: witness_program_script(&random_bytes(&mut rng, 20)),
                        })
                    })
                    .collect(),
                SighashAlgorithm::Taproot => (0..tx.input.len())
                    .map(|_| Some(taproot_prevout_for(&tap_xpk.serialize())))
                    .collect(),
            };
            let base = explain(&tx, 0, mode.to_consensus_u32(), &prevouts).expect("coverage probe");
            let inside = |coverage: FieldCoverage, i: usize| match coverage {
                FieldCoverage::None => false,
                FieldCoverage::All => true,
                FieldCoverage::Range { start, end } => i >= start && i < end,
            };
            let digest_of = |tx: &Transaction| {
                explain(tx, 0, mode.to_consensus_u32(), &prevouts)
                    .expect("coverage probe")
                    .digest_hex
            };
            let committed_change = |name: &str, tamper: &dyn Fn(&mut Transaction)| {
                let mut tampered = tx.clone();
                tamper(&mut tampered);
                assert_ne!(
                    base.digest_hex,
                    digest_of(&tampered),
                    "{algorithm}/{mode}/{name}: tampered a committed field and the digest did not move"
                );
            };
            let free_change =
                |coverage: FieldCoverage,
                 total: usize,
                 tamper_index: &dyn Fn(&mut Transaction, usize)| {
                    let outside = (0..total)
                        .filter(|i| !inside(coverage, *i))
                        .collect::<Vec<_>>();
                    for i in outside {
                        let mut tampered = tx.clone();
                        tamper_index(&mut tampered, i);
                        assert_eq!(
                            base.digest_hex,
                            digest_of(&tampered),
                            "{algorithm}/{mode}: tampered outside the covered range at {i} and the digest moved"
                        );
                    }
                };

            // Version and locktime are committed by every algorithm.
            committed_change("version", &|tx| tx.version = flip_version(tx.version));
            committed_change("locktime", &|tx| {
                tx.lock_time = LockTime::from_consensus(tx.lock_time.to_consensus_u32() + 1)
            });

            // Sequences: tamper a covered index (must move) and every
            // uncovered index (must not move).
            let sequence_tamper = |tx: &mut Transaction, i: usize| {
                tx.input[i].sequence =
                    Sequence::from_consensus(tx.input[i].sequence.to_consensus_u32() ^ 0x1);
            };
            match base.coverage.sequences {
                FieldCoverage::None => {}
                FieldCoverage::All => committed_change("seq-covered", &|tx| sequence_tamper(tx, 1)),
                FieldCoverage::Range { start, end } => {
                    assert!(start < end.min(tx.input.len()), "probe table");
                    committed_change("seq-start", &|tx| sequence_tamper(tx, start));
                }
            }
            free_change(base.coverage.sequences, tx.input.len(), &sequence_tamper);

            // Outputs.
            let output_tamper = |tx: &mut Transaction, i: usize| {
                tx.output[i].value = Amount::from_sat(tx.output[i].value.to_sat() + 1);
            };
            match base.coverage.outputs {
                FieldCoverage::None => {}
                FieldCoverage::All => committed_change("out-covered", &|tx| output_tamper(tx, 1)),
                FieldCoverage::Range { start, end } => {
                    assert!(start < end.min(tx.output.len()), "probe table");
                    committed_change("out-start", &|tx| output_tamper(tx, start));
                }
            }
            free_change(base.coverage.outputs, tx.output.len(), &output_tamper);

            // Inputs (outpoints).
            let outpoint_tamper = |tx: &mut Transaction, i: usize| {
                tx.input[i].previous_output.vout += 1;
            };
            match base.coverage.inputs {
                FieldCoverage::None => {}
                FieldCoverage::All => committed_change("inp-covered", &|tx| outpoint_tamper(tx, 1)),
                FieldCoverage::Range { start, end } => {
                    assert!(start < end.min(tx.input.len()), "probe table");
                    committed_change("inp-start", &|tx| outpoint_tamper(tx, start));
                }
            }
            free_change(base.coverage.inputs, tx.input.len(), &outpoint_tamper);

            // No algorithm commits to any scriptSig: legacy zeroes other
            // inputs' scriptSigs and replaces the signing input's with the
            // script code; BIP 143 and BIP 341 omit scriptSigs entirely.
            let scriptsig_tamper = |tx: &mut Transaction, i: usize| {
                tx.input[i].script_sig = ScriptBuf::builder()
                    .push_slice(push_bytes(&[0x51u8; 4]))
                    .into_script();
            };
            free_change(FieldCoverage::All, tx.input.len(), &scriptsig_tamper);
        }
    }
}

fn flip_version(version: Version) -> Version {
    if version == Version::ONE {
        Version::TWO
    } else {
        Version::ONE
    }
}

fn random_mode(rng: &mut impl Rng) -> SighashMode {
    let count = SighashMode::iter().count();
    SighashMode::iter()
        .nth(random_range(rng, 0..count))
        .unwrap()
}

/// A random throwaway keypair and its compressed ECDSA public key.
fn random_keypair(rng: &mut impl Rng) -> Keypair {
    let secp = Secp256k1::signing_only();
    loop {
        let bytes = random_bytes(rng, 32);
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return Keypair::from_secret_key(&secp, &secret);
        }
    }
}

fn random_key_and_pubkey(rng: &mut impl Rng) -> (SecretKey, Vec<u8>) {
    let secp = Secp256k1::signing_only();
    let keypair = random_keypair(rng);
    (
        keypair_secret(&secp, &keypair),
        keypair.public_key().serialize().to_vec(),
    )
}

fn keypair_secret(_secp: &Secp256k1<bitcoin::secp256k1::SignOnly>, keypair: &Keypair) -> SecretKey {
    keypair.secret_key()
}

fn taproot_prevout_for(xpk: &[u8]) -> TxOut {
    TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: p2tr_script(xpk),
    }
}

/// A P2TR script paying to an x-only output key directly (no tweak): the
/// analysis engine and the sighash digest never re-derive the tweak, so a
/// signature by the untweaked key verifies against it.
fn p2tr_script(output_key: &[u8]) -> ScriptBuf {
    use bitcoin::opcodes::all::OP_PUSHNUM_1;
    ScriptBuf::builder()
        .push_opcode(OP_PUSHNUM_1)
        .push_slice(push_bytes(output_key))
        .into_script()
}

fn push_bytes(bytes: &[u8]) -> bitcoin::blockdata::script::PushBytesBuf {
    let mut buf = bitcoin::blockdata::script::PushBytesBuf::new();
    // Pushing a bounded slice never exceeds PushBytesBuf's limits.
    buf.extend_from_slice(bytes)
        .expect("bounded push cannot fail");
    buf
}

fn witness_program_script(program: &[u8]) -> ScriptBuf {
    use bitcoin::opcodes::all::OP_PUSHBYTES_0;
    ScriptBuf::builder()
        .push_opcode(OP_PUSHBYTES_0)
        .push_slice(push_bytes(program))
        .into_script()
}

/// A random 2-3 input / 2-3 output transaction with empty scriptSigs and
/// empty witnesses: sign-shaped for every algorithm's digest.
fn random_sighash_tx(rng: &mut impl Rng) -> Transaction {
    let input_count = random_range(rng, 2..=3usize);
    let output_count = random_range(rng, 2..=3usize);
    let input = (0..input_count)
        .map(|_| {
            let txid_bytes = random_bytes(rng, 32);
            let mut txid_array = [0u8; 32];
            txid_array.copy_from_slice(&txid_bytes);
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        txid_array,
                    )),
                    vout: random_range(rng, 0..=0xFFFFu32),
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(random_range(rng, 0..=0xFFFF_FFFEu32)),
                witness: Witness::new(),
            }
        })
        .collect();
    let output = (0..output_count)
        .map(|_| TxOut {
            value: Amount::from_sat(random_range(rng, 1..1_000_000u64)),
            script_pubkey: {
                let hash_bytes = random_bytes(rng, 20);
                let mut hash_array = [0u8; 20];
                hash_array.copy_from_slice(&hash_bytes);
                ScriptBuf::new_p2pkh(&PubkeyHash::from_raw_hash(
                    bitcoin::hashes::hash160::Hash::from_byte_array(hash_array),
                ))
            },
        })
        .collect();
    Transaction {
        version: if random_range(rng, 0..2u8) == 0 {
            Version::ONE
        } else {
            Version::TWO
        },
        lock_time: LockTime::from_consensus(random_range(rng, 0..=0xFFFF_FFFEu32)),
        input,
        output,
    }
}

/// The explanation report serializes with integer satoshi amounts and no
/// float money (spec section 2).
#[test]
fn explanation_serialization() {
    let tx = parsed(BIP143_P2WPKH_UNSIGNED_HEX);
    let prevouts = [None, Some(bip143_native_prevout())];
    let explanation = explain(&tx, 1, 0x01, &prevouts).unwrap();
    let json = serde_json::to_value(&explanation).unwrap();
    assert_eq!(json["digest_hex"], BIP143_NATIVE_ALL);
    assert_eq!(json["prevout_amount"], 600_000_000u64);
    assert_eq!(json["sighash_type"], "All");
    assert_eq!(json["algorithm"], "SegwitV0");
    let validity = serde_json::to_value(SignatureValidity::Valid).unwrap();
    assert_eq!(validity, "Valid");
}
