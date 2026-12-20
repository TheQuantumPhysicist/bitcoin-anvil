//! Test-only helpers: fresh-entropy seed fixture and random PSBT
//! generators. Mirrors the `anvil-core::test_util` pattern.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash;
use bitcoin::psbt;
use bitcoin::secp256k1::{self, Secp256k1, SecretKey};
use bitcoin::{
    Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use randomness::distributions::uniform::SampleRange;
use randomness::distributions::{Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};
use rstest::fixture;

/// Fresh-entropy seed drawn each run; feed it to `rng_from` for a
/// reproducible ChaCha stream. `#[trace]` on the rstest that takes it prints
/// the seed when the test fails.
#[fixture]
pub fn random_seed() -> u64 {
    StandardUniform.sample(&mut make_true_rng())
}

/// Deterministic ChaCha20 stream from a fixed seed.
pub fn rng_from(seed: u64) -> impl Rng {
    test_rng(seed)
}

/// Uniform random value from an inclusive range.
pub fn random_range<T>(rng: &mut impl Rng, range: impl SampleRange<T>) -> T {
    range.sample_single(rng).unwrap()
}

/// Random data of `len` bytes.
pub fn random_bytes(rng: &mut impl Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| StandardUniform.sample(rng)).collect()
}

/// A random valid txid.
pub fn random_txid(rng: &mut impl Rng) -> Txid {
    let bytes = random_bytes(rng, 32);
    let array: [u8; 32] = bytes.try_into().expect("32 bytes requested");
    Txid::from_byte_array(array)
}

/// A random script: a random push payload, so the byte form is decodable
/// but carries no structure the engine would classify.
pub fn random_script(rng: &mut impl Rng) -> ScriptBuf {
    let len = random_range(rng, 1..=40usize);
    let data = random_bytes(rng, len);
    let mut bytes = vec![u8::try_from(len).expect("len capped at 40")];
    bytes.extend_from_slice(&data);
    ScriptBuf::from_bytes(bytes)
}

/// A random unsigned transaction: empty scriptSigs and witnesses (PSBT
/// legality), 1..=3 inputs and outputs, mixed sequences and locktimes.
pub fn random_unsigned_tx(rng: &mut impl Rng) -> Transaction {
    let input_count = random_range(rng, 1..=3usize);
    let output_count = random_range(rng, 1..=3usize);
    let inputs = (0..input_count)
        .map(|_| TxIn {
            previous_output: OutPoint::new(random_txid(rng), random_range(rng, 0..=2u32)),
            script_sig: ScriptBuf::new(),
            sequence: Sequence(random_range(rng, 0..=u32::MAX)),
            witness: Witness::default(),
        })
        .collect();
    let outputs = (0..output_count)
        .map(|_| TxOut {
            value: Amount::from_sat(random_range(rng, 100..=10_000_000_u64)),
            script_pubkey: random_script(rng),
        })
        .collect();
    Transaction {
        version: Version(random_range(rng, 1..=2_i32)),
        lock_time: LockTime::from_consensus(random_range(rng, 0..=500_000_u32)),
        input: inputs,
        output: outputs,
    }
}

/// A random valid secp256k1 keypair (signing-only context; throwaway keys,
/// never real funds).
pub fn random_keypair(rng: &mut impl Rng) -> (SecretKey, secp256k1::PublicKey) {
    let secp = Secp256k1::signing_only();
    loop {
        let mut bytes = [0u8; 32];
        for byte in &mut bytes {
            *byte = StandardUniform.sample(rng);
        }
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            let public = secp256k1::PublicKey::from_secret_key(&secp, &secret);
            return (secret, public);
        }
        // Out-of-range scalar (probability below 2^-100): redraw.
    }
}

/// A random valid ECDSA partial signature for `public_key`, over a random
/// 32-byte message, with SIGHASH_ALL.
pub fn random_partial_sig(rng: &mut impl Rng) -> (PublicKey, bitcoin::ecdsa::Signature) {
    use bitcoin::ecdsa::Signature;
    let secp = Secp256k1::signing_only();
    let (secret, public) = random_keypair(rng);
    let message = secp256k1::Message::from_digest(
        <[u8; 32]>::try_from(random_bytes(rng, 32)).expect("32 bytes requested"),
    );
    let signature = secp.sign_ecdsa(&message, &secret);
    (PublicKey::new(public), Signature::sighash_all(signature))
}

/// A random PSBT: unsigned transaction plus matching input/output maps,
/// one random partial signature per input, and random unknown and
/// proprietary fields everywhere. Sufficiently generic input for round-trip
/// and preservation properties.
pub fn random_psbt(rng: &mut impl Rng) -> psbt::Psbt {
    let unsigned_tx = random_unsigned_tx(rng);
    let inputs = unsigned_tx
        .input
        .iter()
        .map(|_| psbt::Input {
            partial_sigs: [random_partial_sig(rng)].into_iter().collect(),
            unknown: random_unknown(rng),
            proprietary: random_proprietary(rng),
            ..psbt::Input::default()
        })
        .collect();
    let outputs = (0..unsigned_tx.output.len())
        .map(|_| psbt::Output {
            unknown: random_unknown(rng),
            proprietary: random_proprietary(rng),
            ..psbt::Output::default()
        })
        .collect();
    psbt::Psbt {
        unsigned_tx,
        version: 0,
        xpub: Default::default(),
        proprietary: random_proprietary(rng),
        unknown: random_unknown(rng),
        inputs,
        outputs,
    }
}

/// One random unknown field: a type byte outside the assigned space with a
/// random key and value.
pub fn random_unknown(rng: &mut impl Rng) -> std::collections::BTreeMap<psbt::raw::Key, Vec<u8>> {
    let key_len = random_range(rng, 0..=8usize);
    let key = psbt::raw::Key {
        type_value: random_range(rng, 100..=200_u8),
        key: random_bytes(rng, key_len),
    };
    let value_len = random_range(rng, 0..=16usize);
    let value = random_bytes(rng, value_len);
    [(key, value)].into_iter().collect()
}

/// One random proprietary field (BIP 174 proprietary key shape).
pub fn random_proprietary(
    rng: &mut impl Rng,
) -> std::collections::BTreeMap<psbt::raw::ProprietaryKey, Vec<u8>> {
    let prefix_len = random_range(rng, 0..=4usize);
    let key_len = random_range(rng, 0..=4usize);
    let value_len = random_range(rng, 0..=16usize);
    let key = psbt::raw::ProprietaryKey {
        prefix: random_bytes(rng, prefix_len),
        subtype: StandardUniform.sample(rng),
        key: random_bytes(rng, key_len),
    };
    let value = random_bytes(rng, value_len);
    [(key, value)].into_iter().collect()
}

/// A crafted unknown field pair, for pinning preservation byte-for-byte.
pub fn crafted_unknown(type_value: u8, key: &[u8], value: &[u8]) -> (psbt::raw::Key, Vec<u8>) {
    (
        psbt::raw::Key {
            type_value,
            key: key.to_vec(),
        },
        value.to_vec(),
    )
}
