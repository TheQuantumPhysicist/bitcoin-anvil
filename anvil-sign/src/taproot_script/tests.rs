//! Tests for script-path signing: anvil-core cross-checks (the explain
//! digest over the assembled witness and the verify verdict), typed
//! refusals, BIP 341 key-path vector pinning, and randomized round trips
//! over every sighash mode.

use super::{ScriptPathSignature, sign_script_path_input, validate_control_block};
use crate::fixtures::{
    BIP341_KEYPATH_0_EXPECTED, BIP341_KEYPATH_0_SECRET, BIP341_KEYPATH_8_EXPECTED,
    BIP341_KEYPATH_8_SECRET, BIP341_KEYPATH_UNSIGNED_TX_HEX, BIP341_KEYPATH_UTXOS,
    BIP341_V5_MERKLE_ROOT,
};
use crate::taproot::sign_schnorr_input;
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_core::{SighashMode, SignatureValidity, explain, verify};
use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::opcodes::all::OP_CHECKSIG;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, LeafVersion};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Txid, Witness};
use rstest::rstest;
use strum::IntoEnumIterator;

fn secret_from_hex(hex: &str) -> SecretKey {
    SecretKey::from_slice(&Vec::from_hex(hex).unwrap()).unwrap()
}

fn xonly(secret: &SecretKey) -> XOnlyPublicKey {
    let secp = Secp256k1::signing_only();
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, secret)).0
}

/// A tapscript leaf spending through the leaf key: `<leaf_key> OP_CHECKSIG`.
fn checksig_leaf(leaf_secret: &SecretKey) -> ScriptBuf {
    let key = xonly(leaf_secret);
    ScriptBuf::builder()
        .push_slice(key.serialize())
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// The P2TR scriptPubKey paying the tree built over `internal`.
fn tree_script_pubkey(internal: &XOnlyPublicKey, spend: &crate::TaptreeSpend) -> ScriptBuf {
    let secp = Secp256k1::verification_only();
    let root = spend.merkle_root_hex().map(|hex| {
        bitcoin::taproot::TapNodeHash::from_byte_array(
            Vec::<u8>::from_hex(&hex).unwrap().try_into().unwrap(),
        )
    });
    ScriptBuf::new_p2tr(&secp, *internal, root)
}

/// A one-input transaction whose prevout is the P2TR output of the tree
/// over `internal_secret` holding `leaf_script`, plus the leaf's control
/// block.
fn script_path_spend(
    internal_secret: &SecretKey,
    leaf_script: &ScriptBuf,
) -> (
    Transaction,
    Vec<Option<TxOut>>,
    ControlBlock,
    Option<[u8; 32]>,
) {
    let internal = xonly(internal_secret);
    let tree = crate::Taptree::Leaf {
        script: leaf_script.clone(),
        version: LeafVersion::TapScript,
    };
    let spend = crate::TaptreeSpend::build(internal, Some(&tree)).unwrap();
    let control = spend
        .control_block(leaf_script, LeafVersion::TapScript)
        .expect("the tree's only leaf has a control block");
    let root: Option<[u8; 32]> = spend
        .merkle_root_hex()
        .map(|hex| Vec::<u8>::from_hex(&hex).unwrap().try_into().unwrap());
    let prevout = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: tree_script_pubkey(&internal, &spend),
    };
    let tx = Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::from_consensus(0),
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                    [0x22u8; 32],
                )),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(5_000),
            script_pubkey: prevout.script_pubkey.clone(),
        }],
    };
    (tx, vec![Some(prevout)], control, root)
}

/// The signing input's tx clone with the script-path witness assembled:
/// signature, leaf script, control block.
fn spending_tx(
    tx: &Transaction,
    signed: &ScriptPathSignature,
    leaf_script: &ScriptBuf,
    control: &ControlBlock,
) -> Transaction {
    let mut spending = tx.clone();
    let mut witness = Witness::new();
    witness.push(signed.encoded.as_slice());
    witness.push(leaf_script.as_bytes());
    witness.push(control.serialize().as_slice());
    spending.input[0].witness = witness;
    spending
}

/// The BIP 341 key-path vector's pinned entries (inputs 0 and 8): the
/// published internal secret signs, and the witness signature matches the
/// published bytes exactly (deterministic BIP 340 nonces).
#[rstest]
fn bip341_key_path_vector_signatures(#[values(0usize, 8usize)] entry: usize) {
    let tx: Transaction =
        deserialize(&Vec::from_hex(BIP341_KEYPATH_UNSIGNED_TX_HEX).unwrap()).unwrap();
    let prevouts: Vec<Option<TxOut>> = BIP341_KEYPATH_UTXOS
        .iter()
        .map(|(spk, sats)| {
            Some(TxOut {
                value: Amount::from_sat(*sats),
                script_pubkey: ScriptBuf::from_hex(spk).unwrap(),
            })
        })
        .collect();
    let (secret_hex, expected, index, mode) = match entry {
        0 => (
            BIP341_KEYPATH_0_SECRET,
            BIP341_KEYPATH_0_EXPECTED,
            0usize,
            SighashMode::Single,
        ),
        _ => (
            BIP341_KEYPATH_8_SECRET,
            BIP341_KEYPATH_8_EXPECTED,
            8usize,
            SighashMode::AllAnyoneCanPay,
        ),
    };
    // The vector's given merkle root (None for entry 0; the two-leaf
    // vector's root for entry 8) drives the BIP 341 tweak.
    let merkle_root = match entry {
        0 => None,
        _ => Some(
            Vec::<u8>::from_hex(BIP341_V5_MERKLE_ROOT)
                .unwrap()
                .try_into()
                .expect("a merkle root is 32 bytes"),
        ),
    };
    let signed = sign_schnorr_input(
        &tx,
        index,
        mode,
        &prevouts,
        &secret_from_hex(secret_hex),
        merkle_root,
    )
    .unwrap();
    assert_eq!(signed.encoded.as_hex().to_string(), expected);
}

/// A script-path spend: the signer's digest equals anvil-core's explain
/// digest over the assembled witness, and anvil-core's verify accepts the
/// signature against the leaf's key (SIGHASH_DEFAULT, the 64-byte form).
#[test]
fn script_path_signs_and_verifies_through_anvil_core() {
    let internal_secret = SecretKey::from_slice(&[0x02u8; 32]).unwrap();
    let leaf_secret = SecretKey::from_slice(&[0x01u8; 32]).unwrap();
    let leaf_script = checksig_leaf(&leaf_secret);
    let (tx, prevouts, control, _root) = script_path_spend(&internal_secret, &leaf_script);
    let signed = sign_script_path_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &leaf_script,
        &control,
        &leaf_secret,
    )
    .unwrap();
    assert_eq!(signed.encoded.len(), 64);
    let spending = spending_tx(&tx, &signed, &leaf_script, &control);
    let explained = explain(
        &spending,
        0,
        SighashMode::Default.to_consensus_u32(),
        &prevouts,
    )
    .unwrap();
    assert_eq!(explained.digest_hex, signed.sighash_hex);
    let validity = verify(
        &spending,
        0,
        SighashMode::Default.to_consensus_u32(),
        &signed.encoded.as_hex().to_string(),
        &xonly(&leaf_secret).serialize(),
        &prevouts,
    )
    .unwrap();
    assert_eq!(validity, SignatureValidity::Valid);
}

/// Every sighash mode signs a script-path spend that anvil-core's explain
/// and verify agree with; the key-path digest over the unsigned form
/// differs from the script-path digest (the leaf hash extension).
#[rstest]
#[trace]
fn randomized_all_modes_roundtrip(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for mode in SighashMode::iter() {
        let internal_secret = random_secret(&mut rng);
        let leaf_secret = random_secret(&mut rng);
        let leaf_script = checksig_leaf(&leaf_secret);
        let (tx, prevouts, control, _root) = script_path_spend(&internal_secret, &leaf_script);
        let signed = sign_script_path_input(
            &tx,
            0,
            mode,
            &prevouts,
            &leaf_script,
            &control,
            &leaf_secret,
        )
        .unwrap();
        let expected_len = match mode {
            SighashMode::Default => 64,
            SighashMode::All
            | SighashMode::None
            | SighashMode::Single
            | SighashMode::AllAnyoneCanPay
            | SighashMode::NoneAnyoneCanPay
            | SighashMode::SingleAnyoneCanPay => 65,
        };
        assert_eq!(signed.encoded.len(), expected_len);
        let spending = spending_tx(&tx, &signed, &leaf_script, &control);
        let explained = explain(&spending, 0, mode.to_consensus_u32(), &prevouts).unwrap();
        assert_eq!(explained.digest_hex, signed.sighash_hex);
        let validity = verify(
            &spending,
            0,
            mode.to_consensus_u32(),
            &signed.encoded.as_hex().to_string(),
            &xonly(&leaf_secret).serialize(),
            &prevouts,
        )
        .unwrap();
        assert_eq!(validity, SignatureValidity::Valid);
        // The key-path digest over the unsigned tx (empty witness) is a
        // different digest than the script-path one: the leaf hash
        // extension changes the message.
        let key_path_digest = explain(&tx, 0, mode.to_consensus_u32(), &prevouts)
            .unwrap()
            .digest_hex;
        assert_ne!(key_path_digest, signed.sighash_hex);
    }
}

/// A control block from a different tree does not commit the leaf, and the
/// signer refuses before producing a signature.
#[rstest]
#[trace]
fn foreign_control_block_is_refused(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    let internal_secret = random_secret(&mut rng);
    let leaf_secret = random_secret(&mut rng);
    let leaf_script = checksig_leaf(&leaf_secret);
    let (tx, prevouts, _control, _root) = script_path_spend(&internal_secret, &leaf_script);
    let other_internal = random_secret(&mut rng);
    let (_, _, other_control, _) = script_path_spend(&other_internal, &leaf_script);
    let error = sign_script_path_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &leaf_script,
        &other_control,
        &leaf_secret,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        crate::SignError::TaprootControlBlockNotCommitted
    ));
}

/// A prevout scriptPubKey that is not P2TR has no output key to validate
/// against.
#[test]
fn non_taproot_prevout_is_refused() {
    let internal_secret = SecretKey::from_slice(&[0x02u8; 32]).unwrap();
    let leaf_secret = SecretKey::from_slice(&[0x01u8; 32]).unwrap();
    let leaf_script = checksig_leaf(&leaf_secret);
    let (tx, mut prevouts, control, _root) = script_path_spend(&internal_secret, &leaf_script);
    prevouts[0] = Some(TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_raw_hash(
            bitcoin::hashes::hash160::Hash::hash(&[1u8; 33]),
        )),
    });
    let error = sign_script_path_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &leaf_script,
        &control,
        &leaf_secret,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        crate::SignError::TaprootPrevoutNotTaproot { input: 0 }
    ));
}

/// A leaf script carrying OP_CODESEPARATOR shifts the executed digest; the
/// signer refuses instead of digesting the unmodeled position.
#[test]
fn code_separator_leaf_is_refused() {
    let internal_secret = SecretKey::from_slice(&[0x02u8; 32]).unwrap();
    let leaf_secret = SecretKey::from_slice(&[0x01u8; 32]).unwrap();
    let (tx, prevouts, _control, _root) =
        script_path_spend(&internal_secret, &checksig_leaf(&leaf_secret));
    let separator_leaf = ScriptBuf::builder()
        .push_opcode(bitcoin::opcodes::all::OP_CODESEPARATOR)
        .push_slice(xonly(&leaf_secret).serialize())
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let error = sign_script_path_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &separator_leaf,
        &script_path_spend(&internal_secret, &checksig_leaf(&leaf_secret)).2,
        &leaf_secret,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        crate::SignError::TaprootLeafScriptCodeSeparator
    ));
}

/// A malformed leaf script (a push running past the end) is refused.
#[test]
fn malformed_leaf_is_refused() {
    let internal_secret = SecretKey::from_slice(&[0x02u8; 32]).unwrap();
    let leaf_secret = SecretKey::from_slice(&[0x01u8; 32]).unwrap();
    let (tx, prevouts, control, _root) =
        script_path_spend(&internal_secret, &checksig_leaf(&leaf_secret));
    let malformed = ScriptBuf::from_bytes(vec![0x4c, 0x20, 0x01]);
    let error = sign_script_path_input(
        &tx,
        0,
        SighashMode::Default,
        &prevouts,
        &malformed,
        &control,
        &leaf_secret,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        crate::SignError::TaprootLeafScriptMalformed
    ));
}

/// A future-leaf-version control block is refused before any commitment
/// check: BIP 342 defines CHECKSIG semantics only for 0xC0, so the
/// signature's meaning at spend time is undefined.
#[test]
fn future_leaf_version_control_is_refused() {
    let internal_secret = SecretKey::from_slice(&[0x02u8; 32]).unwrap();
    let leaf_secret = SecretKey::from_slice(&[0x01u8; 32]).unwrap();
    let leaf_script = checksig_leaf(&leaf_secret);
    let future = LeafVersion::from_consensus(0xFA).unwrap();
    let internal = xonly(&internal_secret);
    let tree = crate::Taptree::Leaf {
        script: leaf_script.clone(),
        version: future,
    };
    let spend = crate::TaptreeSpend::build(internal, Some(&tree)).unwrap();
    let control = spend
        .control_block(&leaf_script, future)
        .expect("the tree's only leaf has a control block");
    let secp = Secp256k1::verification_only();
    let prevout = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, internal, None),
    };
    let error = validate_control_block(0, &prevout, &leaf_script, &control).unwrap_err();
    assert!(matches!(
        error,
        crate::SignError::TaprootFutureLeafVersion { version: 0xFA }
    ));
}
