//! Test-only helpers: fresh-entropy seed fixture, parsed Coinbin fixture
//! transactions, and deterministic transaction generators. Mirrors the
//! anvil-core test_util pattern.

use bitcoin::absolute::LockTime;
use bitcoin::blockdata::transaction::Version;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use randomness::distributions::uniform::SampleRange;
use randomness::distributions::{Distribution, StandardUniform};
use randomness::{Rng, make_true_rng, test_rng};
use rstest::fixture;
use strum::{EnumCount, EnumIter, IntoEnumIterator};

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

/// Uniform random u32.
pub fn random_u32(rng: &mut impl Rng) -> u32 {
    StandardUniform.sample(rng)
}

/// Uniform random u64.
pub fn random_u64(rng: &mut impl Rng) -> u64 {
    StandardUniform.sample(rng)
}

/// Random data of `len` bytes.
pub fn random_bytes(rng: &mut impl Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| StandardUniform.sample(rng)).collect()
}

/// Parses a fixture transaction from its hex. Test-only: a fixture that does
/// not parse is a broken fixture, not a test outcome.
pub fn fixture_tx(hex: &str) -> Transaction {
    let raw = Vec::from_hex(hex).expect("fixture hex decodes");
    anvil_core::parse_tx(&raw).expect("fixture parses as a transaction")
}

// Fixture transactions below are verbatim copies from the shared fixture
// home (anvil-core's fixtures module, which is test-gated and private to
// that crate); provenance is quoted per constant. Captured fixtures are
// immutable: never edit these in place, recapture instead.

/// Coinbin test.html "basic transaction building bitcoin" (test 18; vector
/// origin: https://bitcoin.stackexchange.com/questions/3374, runeks).
/// Unsigned, legacy, mainnet: 1 input (vout 1), 1 P2PKH output, 0.999 BTC.
pub const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant (same outpoint; scriptSig carries the
/// uncompressed-pubkey ECDSA signature).
pub const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test.html "basic transaction building bitcoin-testnet" (test 19).
/// Unsigned, legacy, testnet3: 1 input (vout 0), 1 P2PKH output, 0.00998 BTC.
pub const COINBIN_TESTNET_UNSIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

/// BIP 143 native P2WPKH example, unsigned transaction. Source: BIP 143
/// (https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki), as
/// embedded in bitcoin 0.32's `src/crypto/sighash.rs` (`bip143_p2wpkh` test).
/// Legacy serialization, 2 inputs, 2 outputs, locktime 17.
pub const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

/// Upper satoshi bound for generated amounts: MAX_MONEY (21M BTC in sats).
const MAX_GENERATED_SATS: u64 = 2_100_000_000_000_000;

/// Deterministic transaction with `input_count` inputs over random outpoints
/// and `output_count` outputs with random values and random scripts.
/// Sequences come from `random_sequence`. Legacy serialization (empty
/// witnesses), so sizes are stable. Not spendable or signable: the analysis
/// layers read structure, not validity.
pub fn random_transaction(
    rng: &mut impl Rng,
    input_count: usize,
    output_count: usize,
) -> Transaction {
    let input: Vec<TxIn> = (0..input_count)
        .map(|_| TxIn {
            previous_output: random_outpoint(rng),
            script_sig: ScriptBuf::new(),
            sequence: random_sequence(rng),
            witness: Witness::new(),
        })
        .collect();
    let output: Vec<TxOut> = (0..output_count)
        .map(|_| {
            let script_len = random_range(rng, 2..=34usize);
            TxOut {
                value: Amount::from_sat(random_range(rng, 0..=MAX_GENERATED_SATS)),
                script_pubkey: ScriptBuf::from_bytes(random_bytes(rng, script_len)),
            }
        })
        .collect();
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::from_consensus(0),
        input,
        output,
    }
}

/// Random outpoint over random txid bytes and vout.
pub fn random_outpoint(rng: &mut impl Rng) -> OutPoint {
    let txid_bytes = random_bytes(rng, 32);
    let mut txid_array = [0u8; 32];
    txid_array.copy_from_slice(&txid_bytes);
    OutPoint {
        txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(txid_array)),
        vout: random_range(rng, 0..=2u32),
    }
}

/// The four semantic sequence regions (BIP 125): final (0xffffffff), the
/// non-signal non-final boundary (0xfffffffe), the reserved explicit RBF
/// signal (0xfffffffd), and the legacy signaling range below that.
#[derive(Debug, Clone, Copy, EnumCount, EnumIter)]
enum SequenceRegion {
    Final,
    NoSignalNonFinal,
    ExplicitSignal,
    LegacySignal,
}

/// Random sequence covering every semantic region; the legacy region draws
/// a uniformly random value in its range.
pub fn random_sequence(rng: &mut impl Rng) -> Sequence {
    let region_index = random_range(rng, 0..SequenceRegion::COUNT);
    let region = SequenceRegion::iter()
        .nth(region_index)
        .expect("region index within the enum count");
    match region {
        SequenceRegion::Final => Sequence::MAX,
        SequenceRegion::NoSignalNonFinal => Sequence(0xFFFF_FFFE),
        SequenceRegion::ExplicitSignal => Sequence(0xFFFF_FFFD),
        SequenceRegion::LegacySignal => Sequence(random_u32(rng) & 0xFFFF_FFFC),
    }
}
