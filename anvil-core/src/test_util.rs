//! Test-only helpers: fresh-entropy seed fixture and deterministic
//! transaction generators. Mirrors the `anvil-script::test_util` pattern.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::script::PushBytesBuf;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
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

/// Uniform random byte.
pub fn random_u8(rng: &mut impl Rng) -> u8 {
    StandardUniform.sample(rng)
}

/// Random data of `len` bytes.
pub fn random_bytes(rng: &mut impl Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| random_u8(rng)).collect()
}

/// Uniform random u32.
pub fn random_u32(rng: &mut impl Rng) -> u32 {
    StandardUniform.sample(rng)
}

/// Deterministic transaction with a segwit-serialization witness stack, for
/// structure-offset tests. Not a real transaction: the outpoint bytes and
/// witness item contents are fixed placeholders, chosen so every byte of the
/// serialization is predictable and the offsets can be hand-checked.
///
/// Layout: version 1; one input spending txid 0101...01 (32 bytes), vout 0,
/// empty scriptSig, sequence 0xffffffff; one P2WPKH output of 2,000,000 sats
/// to the BIP 173 example program `0014 751e76e8199196d454941c45d1b3a323f1433bd6`;
/// witness stack with a 70-byte item of 0xa5 and a 33-byte item of 0x11;
/// locktime 0.
pub fn segwit_small_tx() -> Transaction {
    let txid_bytes = [0x01u8; 32];
    let script_pubkey = ScriptBuf::from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6")
        .expect("fixed valid P2WPKH program");
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                    txid_bytes,
                )),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0xa5; 70], vec![0x11; 33]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(2_000_000),
            script_pubkey,
        }],
    }
}

/// Upper satoshi bound for generated amounts: MAX_MONEY (21M BTC in sats).
const MAX_GENERATED_SATS: u64 = 2_100_000_000_000_000;

/// Random-but-valid transaction for round-trip properties: 1..=4 inputs,
/// 1..=4 outputs, push-only scriptSigs of up to 75 bytes, witness stacks on
/// some inputs (driving the segwit marker), random sequences (MAX, RBF, and
/// locktime-enabled forms), random locktime, version 1 or 2.
pub fn random_transaction(rng: &mut impl Rng) -> Transaction {
    let input_count = random_range(rng, 1..=4usize);
    let output_count = random_range(rng, 1..=4usize);
    let input: Vec<TxIn> = (0..input_count)
        .map(|_| {
            let txid_bytes = random_bytes(rng, 32);
            let mut txid_array = [0u8; 32];
            txid_array.copy_from_slice(&txid_bytes);
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        txid_array,
                    )),
                    vout: random_u32(rng),
                },
                script_sig: random_push_script(rng),
                sequence: random_sequence(rng),
                witness: random_witness(rng),
            }
        })
        .collect();
    let output: Vec<TxOut> = (0..output_count)
        .map(|_| TxOut {
            value: Amount::from_sat(random_range(rng, 0..=MAX_GENERATED_SATS)),
            script_pubkey: random_push_script(rng),
        })
        .collect();
    Transaction {
        version: if random_range(rng, 0..2u8) == 0 {
            Version::ONE
        } else {
            Version::TWO
        },
        lock_time: LockTime::from_consensus(random_u32(rng)),
        input,
        output,
    }
}

/// A push-only script: 0..=3 pushes of up to 75 random bytes each.
pub fn random_push_script(rng: &mut impl Rng) -> ScriptBuf {
    let mut script = ScriptBuf::new();
    for _ in 0..random_range(rng, 0..=3usize) {
        let len = random_range(rng, 0..=75usize);
        let bytes = random_bytes(rng, len);
        let mut push = PushBytesBuf::new();
        push.extend_from_slice(&bytes)
            .expect("pushes are capped at 75 bytes, within PushBytes limits");
        script.push_slice(&push);
    }
    script
}

/// A random sequence covering the three meaningful forms: MAX (final),
/// below the RBF threshold (replaceable), and in between (locktime-enabled).
fn random_sequence(rng: &mut impl Rng) -> Sequence {
    match random_range(rng, 0..3u8) {
        0 => Sequence::MAX,
        // BIP 125: sequences below 0xFFFFFFFE signal replaceability.
        1 => Sequence::from_consensus(random_range(rng, 0..0xFFFF_FFFEu32)),
        _ => Sequence::from_consensus(random_u32(rng)),
    }
}

/// A witness stack: empty for some inputs, else 1..=3 items of up to 80 bytes.
fn random_witness(rng: &mut impl Rng) -> Witness {
    if random_range(rng, 0..4u8) == 0 {
        return Witness::default();
    }
    let items: Vec<Vec<u8>> = (0..random_range(rng, 1..=3usize))
        .map(|_| {
            let len = random_range(rng, 0..=80usize);
            random_bytes(rng, len)
        })
        .collect();
    Witness::from_slice(&items)
}
