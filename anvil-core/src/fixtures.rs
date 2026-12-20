//! Immutable test fixtures with provenance. Never edit a fixture in place;
//! add a new one and cite its source.
//!
//! - Coinbin vectors: Coinbin is MIT-licensed, Copyright (c) 2014 OutCast3k;
//!   vectors ported from its `test.html` at pinned commit `cda4559`.
//! - The Coinbin private-key literals from those tests are deliberately NOT
//!   ported: this crate never touches keys (spec section 2).

/// Coinbin test.html "basic transaction building bitcoin" (test 18; vector
/// origin: https://bitcoin.stackexchange.com/questions/3374, runeks).
/// Unsigned, legacy, mainnet: 1 input (vout 1), 1 P2PKH output, 0.999 BTC.
pub const COINBIN_MAINNET_UNSIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000001976a914010966776006953d5567439e5e39f86a0d273bee88acffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Coinbin test 18, signed variant (same outpoint; scriptSig carries the
/// uncompressed-pubkey ECDSA signature).
pub const COINBIN_MAINNET_SIGNED_HEX: &str = "0100000001eccf7e3034189b851985d871f91384b8ee357cd47c3024736e5676eb2debb3f2010000008a4730440220299fffaf20745458111e7826e5c2cca3b78dd27c97e0a513aab807f0d724103402203247498cfb019bbbd3d629814c8703e974f177478f6fde53503a9b1088852fad01410450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6ffffffff01605af405000000001976a914097072524438d003d23a2f23edb65aae1bb3e46988ac00000000";

/// Display-order txid of test 18's prevout, from Coinbin's `inputTx` value.
pub const COINBIN_MAINNET_PREVOUT_TXID: &str =
    "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec";

/// Coinbin test.html "basic transaction building bitcoin-testnet" (test 19).
/// Unsigned, legacy, testnet3: 1 input (vout 0), 1 P2PKH output, 0.00998 BTC.
pub const COINBIN_TESTNET_UNSIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000001976a914b9e16a03bbf40ebb78cbc35e22d72a695f27624088acffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

/// Coinbin test 19, signed variant.
pub const COINBIN_TESTNET_SIGNED_HEX: &str = "0100000001c72eabf9f208cacc908538e2609bbe665ffda680e2a6c39475941389dd5b14de000000008b483045022100d909d4d3d2b540891c102d06fc8eaf1e9b914b93ea28626990666554a75b369102205a73b38071eab5b0acb8381c1454e7d998c80cd6d229645231b6bc1fb024d1d70141046fad107ba21fae3f047096152d0298291168bc0cb6b834f7cc77510dcb41839206b936649623988f7ca58c6104a22105c5b398912ded514685ebd0d8ac4011c2ffffffff01703a0f00000000001976a914a447681601eef322926c0b3de5dfbb4157bbe40988ac00000000";

/// Display-order txid of test 19's prevout, from Coinbin's `inputTx` value.
pub const COINBIN_TESTNET_PREVOUT_TXID: &str =
    "de145bdd8913947594c3a6e280a6fd5f66be9b60e2388590ccca08f2f9ab2ec7";

/// Txid of Coinbin test 19's signed transaction, from the bitaps URL cited in
/// the test's comment (https://tbtc.bitaps.com/04bbae58...01e90f6f). The only
/// externally pinned txid in the Coinbin suite; grounds local txid computation.
pub const COINBIN_TESTNET_SIGNED_TXID: &str =
    "04bbae5806d2b8fb17ed9339f42c6f6d731191a974b975d2e1df8e7601e90f6f";

/// BIP 143 native P2WPKH example, unsigned transaction. Source: BIP 143
/// (https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki), as
/// embedded in bitcoin 0.32's `src/crypto/sighash.rs` (`bip143_p2wpkh` test).
/// Legacy serialization, 2 inputs, 2 outputs, locktime 17.
pub const BIP143_P2WPKH_UNSIGNED_HEX: &str = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";
