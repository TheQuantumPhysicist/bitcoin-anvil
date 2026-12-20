# Protocol references

- Always verify against primary sources before relying on a behavior (spec section 26).

## Reference implementations

- Coinbin (behavioral reference, pinned): https://github.com/OutCast3k/coinbin/ commit `cda4559cfd5948dbb18dc078c48a3e62121218e5` (v1.7 beta, MIT).
- Bitcoin Core: https://github.com/bitcoin/bitcoin
- rust-bitcoin: https://github.com/rust-bitcoin/rust-bitcoin
- libsecp256k1: https://github.com/bitcoin-core/secp256k1
- Sparrow (interop target): https://github.com/sparrowwallet/sparrow
- Shrike: https://github.com/privkeyio/shrike

## Specifications

| Topic | BIP / doc |
|---|---|
| P2SH | BIP 16 |
| HD wallets | BIP 32 |
| Mnemonics | BIP 39 |
| CLTV | BIP 65 |
| Relative timelocks | BIP 68 |
| CSV | BIP 112 |
| RBF | BIP 125 |
| SegWit | BIP 141 |
| SegWit sighash | BIP 143 |
| SegWit serialization | BIP 144 |
| Bech32 | BIP 173 |
| PSBT | BIP 174 |
| Generic signed messages | BIP 322 |
| Schnorr | BIP 340 |
| Taproot | BIP 341 |
| Tapscript | BIP 342 |
| Bech32m | BIP 350 |
| PSBT v2 | BIP 370 |
| Taproot PSBT fields | BIP 371 |

- SIGHASH_UNIFIED (BIP 118): NOT assumed active or specified; independently verify specification, implementations, and security considerations before any support (spec section 15).
- Bitcoin Core release notes and `doc/` trees for policy/standardness behavior (mempool policy is not consensus).
