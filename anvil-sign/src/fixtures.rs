//! Test fixtures: published vectors ported with provenance. Immutable.
//!
//! The BIP 143 example 1 transaction and native P2WPKH prevout are the
//! published BIP 143 (https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki)
//! values, also carried by anvil-core's own sighash tests.

use bitcoin::hashes::{Hash, sha256d};
use bitcoin::secp256k1::{Keypair, SecretKey, XOnlyPublicKey};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime, blockdata::transaction::Version, secp256k1::Secp256k1,
};

/// BIP 143 example 1: the two-input transaction, inputs unsigned (empty
/// scriptSigs), input 1 native P2WPKH.
pub const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

/// BIP 143 example 1 input 1: amount 6 BTC, the witness program the BIP
/// publishes.
pub fn bip143_native_prevout() -> TxOut {
    TxOut {
        value: Amount::from_sat(600_000_000),
        script_pubkey: ScriptBuf::from_hex("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")
            .expect("fixed valid P2WPKH program"),
    }
}

/// A deterministic one-input taproot key-path spend keyed to `secret`'s
/// x-only key: P2TR output back to the same key, empty witness (the key-path
/// to-be-signed form). Returns the transaction and its prevout slice.
pub fn taproot_spend_tx(secret: &SecretKey) -> (Transaction, Vec<Option<TxOut>>) {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, secret);
    let (xonly, _) = XOnlyPublicKey::from_keypair(&keypair);
    let script_pubkey = ScriptBuf::new_p2tr(&secp, xonly, None);
    let tx = Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(sha256d::Hash::from_byte_array([0x11u8; 32])),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(5_000),
            script_pubkey: script_pubkey.clone(),
        }],
    };
    let prevouts = vec![Some(TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey,
    })];
    (tx, prevouts)
}
