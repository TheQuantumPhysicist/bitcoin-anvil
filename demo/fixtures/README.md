# Coinbin behavior fixtures

Captured outputs of Coinbin's own browser library, run headlessly under
node, one JSON per case: `{input, expected, coinbin_fn, captured_from}`.
These fixtures are the substrate for the Anvil-vs-Coinbin side-by-side
comparison at termination: the comparison harness re-verifies Coinbin's
real behavior from this directory even after the pinned clone is deleted.

Nothing here is part of Anvil:

- `coinbin/` is verbatim reference code from Coinbin (MIT), never a
  dependency of any Anvil crate.
- `stub.js` fakes the browser globals coin.js reads at load time. It is a
  test fixture; the values in it are inert placeholders.
- `capture.js` / `run.js` are the capture and drift-check tools (node only,
  no npm dependencies).

## Provenance and license

- Source project: Coinbin, https://github.com/OutCast3k/coinbin/
- Pinned commit: `cda4559` (spec section 3 review commit
  `cda4559cfd5948dbb18dc078c48a3e62121218e5`).
- License: MIT, Copyright (c) 2014 OutCast3k. Full license text vendored at
  `coinbin/LICENSE`. The vendored library subset (`coinbin/*.js`) is
  unmodified; SHA-256:
  - `crypto-min.js` `b77344207979f326907b6e657efa976b130f4e17008d647f303bb1972b5e2aa3`
  - `crypto-sha256.js` `0986afc5406f98969f18d999f512027132a6040062de605f8340088644a3a1ae`
  - `crypto-sha256-hmac.js` `935c2881e7dad9071644293279cf8f725b63544cbece734d9b62f7b2fdceb6be`
  - `sha512.js` `ebc11e1ae16df1e29d5533fb898179a70498b57bede817f326e9c1bcaf6aaa26`
  - `ripemd160.js` `a4f1bab8277c859d4553a47c5a96efcb1510e9f7faf8d1d961b7f9154d7f12ca`
  - `jsbn.js` `d7533cf4dafa9351777d8ec81c1c6e8e0fe74c2114bdf37744561fc722776fa0`
  - `ellipticcurve.js` `ec2e31faae01d56c58799052ea684ac20a7d00ebc081c664f2d2277e3a6cd1ea`
  - `coin.js` `94c0ef3c1bde5260a745a979cf204be82b5bb05227360d34e30ddc1f5285a0e8`
- Captured from the pinned clone at `/tmp/coinbin-ref` with node
  v26.15.1, before clone removal, per the termination condition.
- Attribution style follows `anvil-core/src/fixtures.rs`: Coinbin vectors
  keep their origin, and Coinbin private-key literals from its test suite
  are not used here either. Every key in these fixtures is derived inside
  `capture.js` as SHA-256 of a fixed fixture-only passphrase
  (`coinjs.newKeys(PASSPHRASE)`); none ever held funds.

## Offline guarantee

No network access anywhere in the harness. The network-touching functions
in coin.js (`ajax` line 1924, `addressBalance` line 323, `listUnspent`,
`getTransaction`, `addUnspent` inside `transaction()`) are never called;
the stubbed `document.location` only feeds inert host-name strings.

## Coinbin surface enumerated at capture time

All of `coinjs.*` in `coinbin/coin.js` at commit `cda4559`:

- Keys: `newKeys` (line 33, deterministic with an input), `newPrivkey`
  (line 46, browser entropy, nondeterministic), `newPubkey` (line 77),
  `pubkeydecompress` (line 328).
- Addresses: `pubkey2address` (line 103, P2PKH), `scripthash2address`
  (line 112), `pubkeys2MultisigAddress` (line 122), `simpleHodlAddress`
  (line 152, CLTV), `segwitAddress` (line 181, P2SH-P2WPKH),
  `bech32Address` (line 194), `bech32redeemscript` (line 201),
  `addressDecode` (line 256), bech32 helpers (lines 348-440).
- WIF: `privkey2wif` (line 212), `wif2privkey` (line 227), `wif2pubkey`
  (line 240), `wif2address` (line 250).
- HD: `hd` (line 583, BIP 32).
- Script: `script` (line 810) with `spendToScript` (line 911) and
  `pubkeyHash` (line 932).
- Transactions: `transaction` (line 980) with `addinput`, `addoutput`
  (float BTC input), `addstealth`, `adddata` (OP_RETURN), `transactionHash`
  (line 1147, legacy sighash), `transactionHashSegWitV0` (line 1227),
  `extractScriptKey` (line 1324), `transactionSig` (line 1373),
  `deterministicK` (line 1429, RFC 6979), `signinput` (line 1491),
  `signhodl` (line 1503), `signmultisig` (line 1515), `signsegwit`
  (line 1570), `sign` (line 1637), `serialize` (line 1666),
  `deserialize` (line 1709), `size` (line 1790).
- ECDSA verify: `verifySignature` (line 1799), `verifySignatureRaw`
  (line 1851).
- Base58: `base58encode` (line 1877), `base58decode` (line 1900).

## What was captured

34 cases across 11 capability directories (one README per directory with
its re-capture command):

- `tx-decode/` 5: the pinned anvil-core Coinbin pair (unsigned/signed,
  mainnet/testnet) plus the BIP 143 P2WPKH unsigned tx; full field
  summary + re-serialization round trip.
- `address-p2pkh/` 3: uncompressed and compressed derivation,
  `addressDecode` round trip.
- `address-multisig/` 2: 2-of-2 and 2-of-3 address + redeem script.
- `address-hodl/` 3: CLTV by block height, by timestamp, minimal OP_16 push.
- `address-segwit/` 1: P2SH-P2WPKH.
- `address-bech32/` 2: native P2WPKH + redeem-script round trip.
- `pubkey-decompress/` 1.
- `wif/` 5: encode (both compression modes) and decode (privkey, address,
  pubkey).
- `opreturn-build/` 3: 20-byte payload build; 80-byte and 81-byte payloads
  rejected by Coinbin (captured as-is).
- `tx-build-sign/` 5: unsigned P2PKH build (byte-identical to anvil-core's
  pinned `COINBIN_MAINNET_UNSIGNED_HEX` cross-check), P2PKH sign, native
  P2WPKH sign (witness stack), hodl sign, 2-of-2 multisig sign (both keys).
- `sighash/` 4: legacy sighash, legacy signature, ECDSA verify (true),
  BIP 143-style segwit v0 sighash over Coinbin's embedded-value encoding.

## Deferred, not captured (with reason)

- Fee estimation: Coinbin has no local fee logic; the app fetches fee
  rates from the coinb.in API. Network-only, so deferred. Anvil's offline
  fee arithmetic (anvil-core `fee`) has no Coinbin counterpart to
  differentiate against here.
- Message sign/verify: not present in Coinbin at all (no such function in
  coin.js, coinbin.js, or index.html). Nothing to capture; Anvil's
  `anvil sign message` is a pure superset capability.
- Balance/UTXO fetch and broadcast: network-only (`addressBalance`,
  `listUnspent`, `getTransaction`, `addUnspent`). Anvil deliberately does
  not auto-broadcast (spec section 2).
- `newPrivkey` / `coinjs.random` / `addstealth`: nondeterministic browser
  entropy; cannot be captured as deterministic fixtures.
- HD/BIP 32 (`coinjs.hd`): offline-capable but not captured this pass;
  remaining capture work, not a Coinbin gap.

## Warts captured as-is

Per the capture doctrine, Coinbin's outputs are recorded exactly as the
vendored library produces them; discrepancies are documented, never
smoothed over:

- `addoutput` takes BTC as a float and rounds (`Math.round(value * 1e8)`,
  coin.js line ~1003). Exact for the fixture values used; the float-money
  pattern itself is the documented deviation from spec section 2's no-float
  rule.
- `adddata` accepts fewer payloads than the standardness limit: it requires
  `data.length < 160` hex chars (coin.js line ~1046), so an 80-byte
  payload (160 chars) is rejected; 79 bytes is the effective max. Both the
  80- and 81-byte rejections are pinned as fixtures. Anvil warns at 80
  bytes but builds them.
- Segwit sighash embeds the input value in the input script (a
  non-standard encoding Coinbin documents in its own comment at
  `transactionHashSegWitV0`, coin.js lines 1227-1234); `signsegwit` strips
  it before emitting the witness stack.
- `coinjs.compressed` is global mutable state; every capture sets it
  explicitly before the calls that read it.
- `transaction.sign` routes multisig inputs to `signmultisig` without
  checking whether they are already signed (coin.js line ~1651).

## Re-running

```sh
# drift gate: re-executes all 34 cases, byte-compares, exits nonzero on drift
PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/run.js

# organized recapture (writes fixture JSONs + per-directory READMEs)
PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/capture.js --write

# single capability
PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/capture.js --write --only tx-decode
```

Determinism was verified by running the capture twice and byte-diffing the
whole tree (identical). The fixture JSONs are immutable capture data: to
change one, re-run the capture, never hand-edit.
