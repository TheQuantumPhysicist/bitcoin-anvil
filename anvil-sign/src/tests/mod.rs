//! Captured-protocol-vector runners: published vectors transcribed
//! verbatim under `fixtures/` (provenance and layout beside each file,
//! see fixtures/README.md) and exercised end to end.

use crate::{UnifiedScriptContext, unified_sighash, verify_unified};
use anvil_core::{InvalidReason, SignatureValidity};
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Amount, ScriptBuf, Sequence, Transaction, TxOut};
use serde::Deserialize;
use serde_json::Value;

/// The captured Knots vector file, byte-verbatim (fixtures/README.md has
/// the provenance: URL, tag, and SHA-256).
const UNIFIED_SIGHASH_JSON: &str = include_str!("fixtures/unified_sighash.json");

/// The expected header row, pinned before any vector is trusted.
const HEADER: [&str; 7] = [
    "scriptCode",
    "rawTx",
    "inIdx",
    "hashType",
    "scriptType",
    "spentOutputs",
    "sighash",
];

/// One row of unified_sighash.json, in column order: the scriptCode, the
/// transaction serialized without witness, the input index, the hash
/// type byte, the script type (0 bare, 1 witness v0, 2 taproot, 3
/// tapscript), one `[amount, scriptPubKey]` spent output per input, and
/// the expected hash bytes in natural (non-reversed) order.
#[derive(Debug, Deserialize)]
struct UnifiedVector(String, String, usize, u8, u8, Vec<(i64, String)>, String);

/// Every vector from Knots' `unified_sighash.json` (BKIP-0001 section
/// 8.2): the constructed digest matches the captured bytes, and a
/// signature over the message verifies through the unified seam -- ECDSA
/// for the bare and segwit v0 families, Schnorr for taproot and
/// tapscript -- while a tampered sequence invalidates it. The vectors pin
/// the MESSAGE, not a signature, so the test signs with a throwaway key
/// (spec section 2) and the engine's deterministic nonces.
#[test]
fn unified_sighash_vectors_match_knots() {
    let rows: Vec<Value> = serde_json::from_str(UNIFIED_SIGHASH_JSON).expect("well-formed JSON");
    let header: Vec<String> =
        serde_json::from_value(rows[0].clone()).expect("the first row is the header");
    assert_eq!(header, HEADER, "the captured file's header changed");
    assert_eq!(
        rows.len() - 1,
        166,
        "166 vectors (76 bare, 66 segwit v0, 12 taproot, 12 tapscript)"
    );

    let secret =
        SecretKey::from_slice(&[0x01u8; 32]).expect("0x01 repeated 32 times is a valid key");
    let secp = Secp256k1::signing_only();
    let mut checked = 0usize;

    for (position, row) in rows.iter().enumerate().skip(1) {
        let vector: UnifiedVector =
            serde_json::from_value(row.clone()).expect("a well-formed vector row");
        let UnifiedVector(
            script_code,
            raw_tx,
            input_index,
            hash_type,
            script_type,
            spent,
            expected,
        ) = vector;
        let script_code = ScriptBuf::from_hex(&script_code).expect("hex script code");
        let tx: Transaction = deserialize(&Vec::from_hex(&raw_tx).expect("hex transaction"))
            .expect("a transaction serialized without witness");
        let spent: Vec<TxOut> = spent
            .into_iter()
            .map(|(amount, script_pubkey)| TxOut {
                value: Amount::from_sat(u64::try_from(amount).expect("non-negative amount")),
                script_pubkey: ScriptBuf::from_hex(&script_pubkey).expect("hex scriptPubKey"),
            })
            .collect();

        let tapleaf =
            TapLeafHash::from_script(&script_code, LeafVersion::TapScript).to_byte_array();
        let context = match script_type {
            0 => UnifiedScriptContext::Bare {
                script_code: &script_code,
            },
            1 => UnifiedScriptContext::WitnessV0 {
                script_code: &script_code,
            },
            // Section 8.2: the vectors carry no annex and no
            // OP_CODESEPARATOR, so the tapleaf hash is derived from the
            // script code and the codeseparator position is the
            // no-separator sentinel.
            2 => UnifiedScriptContext::Taproot { annex: None },
            3 => UnifiedScriptContext::TapScript {
                annex: None,
                tapleaf_hash: tapleaf,
                codeseparator_pos: 0xffff_ffff,
            },
            other => panic!("bad script type {other} at vector {position}"),
        };

        let digest = unified_sighash(&tx, input_index, hash_type, context, &spent)
            .unwrap_or_else(|error| panic!("vector {position} should be computable: {error}"));
        let expected_bytes = Vec::from_hex(&expected).expect("hex sighash");
        assert_eq!(
            expected_bytes.len(),
            32,
            "vector {position}: the digest is 32 bytes"
        );
        assert_eq!(
            digest,
            expected_bytes.as_slice(),
            "vector {position}: constructed digest"
        );

        // A signature over the message verifies against the vector's
        // script family, and the same signature against a tampered
        // transaction (the signed input's sequence flipped) does not.
        let message = Message::from_digest(digest);
        let (item, pubkey, mismatch) = match script_type {
            0 | 1 => {
                let mut signature = secp.sign_ecdsa(&message, &secret);
                signature.normalize_s();
                let mut item = signature.serialize_der().to_vec();
                item.push(hash_type);
                let pubkey = PublicKey::from_secret_key(&secp, &secret)
                    .serialize()
                    .to_vec();
                (item, pubkey, InvalidReason::EcdsaMismatch)
            }
            _ => {
                let keypair = Keypair::from_secret_key(&secp, &secret);
                let mut item = secp
                    .sign_schnorr_no_aux_rand(&message, &keypair)
                    .serialize()
                    .to_vec();
                item.push(hash_type);
                let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
                (
                    item,
                    xonly.serialize().to_vec(),
                    InvalidReason::SchnorrMismatch,
                )
            }
        };
        let validity =
            verify_unified(&tx, input_index, &item, &pubkey, context, &spent).expect("computable");
        assert_eq!(
            validity,
            SignatureValidity::Valid,
            "vector {position}: verification"
        );

        let mut tampered = tx.clone();
        let sequence = tampered.input[input_index].sequence.to_consensus_u32();
        tampered.input[input_index].sequence = Sequence::from_consensus(sequence ^ 1);
        let validity = verify_unified(&tampered, input_index, &item, &pubkey, context, &spent)
            .expect("computable");
        assert_eq!(
            validity,
            SignatureValidity::Invalid { reason: mismatch },
            "vector {position}: the tampered transaction must not verify"
        );

        checked += 1;
    }
    assert_eq!(checked, 166, "every vector ran");
}
