# Test plan

- Status: Phase 0 draft. Toolchain verified: rustc 1.100.1 (stable), cargo-nextest 0.9.154.
- Governing rules: RULES.md (Testing section), spec section 19-20. Behavioral suite is the executable specification.
- No test-skip mechanisms. Fixed-value AND randomized variants for anything with a value space. No `#[ignore]` without explicit approval.

## 1. Sources of truth

1. Ported Coinbin vectors (MIT, (c) 2014 OutCast3k, attribution kept in fixture files): 20 tests from `test.html` covering WIF/base58/bech32 round trips, hash160->address, 4-network version bytes, full legacy unsigned+signed txs (mainnet + testnet), 8 CLTV redeem-script timelock vectors, plus the 10 RFC-6979 deterministic-K vectors embedded (dead code) in `coin.js` (provenance: bitcore ECDSA tests).
2. Bitcoin Core published test vectors and regenerated fixtures from regtest nodes (exact core version recorded per fixture).
3. BIP test vectors (BIP 143, 173, 174, 340, 341, 350) from the bitcoin/bips repository.
4. Our own golden fixtures, captured once via an organized recapture process, never hand-edited.

## 2. Test layers

- Unit tests per module (`tests.rs` siblings): pure logic, in-memory, hermetic. Randomized via rstest + ChaCha20 RNG seeded non-deterministically per test, `#[trace]` printing the seed on failure (RULES.md).
- Crate integration tests: each crate's public surface, offline.
- Top-level `tests/` integration crate: cross-crate golden tests, differential tests, security regression tests.
- Fuzz targets (Phase 3, `cargo-fuzz`): raw tx parse, PSBT parse, script decode, address decode, pubkey/xkey decode, hex, varint, witness. Persist minimized regressions as fixtures.
- Regtest integration (Phase 4): Bitcoin Core regtest nodes for acceptance/broadcast tests; env-var gated so they run only in CI or on request (RULES.md backend-contract pattern); never real funds.
- Differential vs Coinbin (test-only harness, spec section 19): run pinned Coinbin in an isolated offline JS engine or pinned browser container, feed identical deterministic inputs, compare serialized outputs. Coinbin is never a runtime dependency.

## 3. Coverage targets per Phase 1

- Amount arithmetic: overflow/underflow, boundaries, no-float property (randomized).
- Varint: canonical/noncanonical encodings, boundary lengths (75/76/80/81/255/256 pushes...), truncation, trailing bytes.
- Tx parse: round-trip property on arbitrary valid txs; golden decode of every fixture; malformed corpus rejects with structured errors (no panics).
- Fee: exact when prevouts known; unknown when not (never fabricate, spec section 8).
- Addresses: all ported vectors + BIP 173/350 vectors + wrong-network rejection.
- Script: asm<->hex round trip incl. nonminimal pushes (allowed, labeled).
- Editing: every op preserves unrelated fields; never reorders; signature-invalidation tracking tested.
- Security regression tests listed in docs/THREAT_MODEL.md section 4.

## 4. Mandatory edge cases

Spec section 20 list, enforced as a checklist in this file per phase; tracked in TRACKS.md as part of each phase's definition of done.

## 5. CI gates

- `cargo fmt --check` (Unix newlines).
- `cargo clippy --all` with warnings denied, via `do_checks.sh`.
- `cargo nextest run --all` (container/regtest tests env-var gated).
- `cargo deny check advisories` (yanked = deny).

## 6. External wallet interoperability (Sparrow)

- Spec section 19's mandatory nine-step workflow as an executable, fixture-based round trip in `anvil-psbt/src/roundtrip/workflow.rs`.
- Run command: `cargo nextest run -p anvil-psbt workflow`.
- Fixture boundary: the BIP 174 "Input 1" vectors from `anvil-psbt/src/fixtures.rs` (public-domain test data). The utxo-stage base64 vector plays the wallet-imported unsigned PSBT; the signed-form hex vector plays the signer's return value.
- Step 1-2 (executed): import the utxo-stage vector through the public parse API.
- Step 3 (executed): modify an output value through the public edit API; asserts the edit report (nothing invalidated: the PSBT is unsigned) and that exactly one output's value changed.
- Step 4 (executed): export through the public serialization; asserts a byte-identical re-import through base64 and hex.
- Step 5-7 (documented boundary, not executed): Sparrow is not exercised. The bridge test asserts the exported PSBT and the signed-form vector describe the same unsigned transaction (engine-level equality plus txid), which is what makes the substitution honest.
- The edited export cannot be carried through the fixture signer because signatures commit to the edited outputs; that link is untested until Phase 5 signing.
- Step 6 (executed with a stand-in signer): the controlled test signer is a throwaway test key signing the recomputed sighash of the vector's own transaction through the public anvil-core explain API; the crate's public API gains no signing capability until Phase 5.
- Step 8 (executed): the signed result re-imports through the public parse API; asserts the unsigned transaction is unchanged by signing.
- Step 9 (executed): finalize through the public finalize API, extract the transaction, and independently re-verify the signature through the anvil-core sighash verify path with prevouts from the vector; asserts Valid.
- Live-hardware checklist (record here when a real device test happens, spec section 19): hardware model, firmware version, test setup, limitations; do not claim all hardware wallets support arbitrary transaction structures.
- Status: Sparrow itself has not been exercised; the workflow above is the executable stand-in on captured fixtures.
- Fuzz smoke run on PRs touching parsers (short budget); full runs scheduled separately.

## 7. Captured Coinbin behavior fixtures (differential substrate)

- `demo/fixtures/` pins Coinbin's own outputs for fixed inputs: 34 JSON cases across 11 capability directories (tx decode, P2PKH/multisig/hodl/segwit/bech32 addresses, pubkey decompression, WIF encode/decode, OP_RETURN build, tx build + sign incl. segwit/hodl/multisig, legacy + segwit-v0 sighash, ECDSA verify). One JSON per case: `{input, expected, coinbin_fn, captured_from}`; each directory's README carries its re-capture command.
- Provenance: captured by executing the vendored Coinbin library (`demo/fixtures/coinbin/`, verbatim from pinned commit `cda4559`, load order copied from Coinbin's own index.html) under node v26.15.1, before the pinned clone's removal. Expected values are Coinbin's real outputs, captured as-is; warts (float-money `addoutput`, the sub-80-byte `adddata` limit, the embedded-value segwit sighash encoding) are pinned as fixtures and documented, never smoothed over.
- License and attribution: Coinbin is MIT, Copyright (c) 2014 OutCast3k; the full license text is vendored at `demo/fixtures/coinbin/LICENSE` and per-file SHA-256s are recorded in `demo/fixtures/README.md`, matching the attribution pattern of `anvil-core/src/fixtures.rs`. The vendored JS and the browser-globals stub (`stub.js`) are test fixtures only, never Anvil dependencies; fixture keys are SHA-256-of-passphrase scratch keys with no funds.
- Deferred, with reason recorded in `demo/fixtures/README.md`: fee estimation (Coinbin fetches it from its API; no local logic to capture), message sign/verify (not present in Coinbin; Anvil's is a pure superset capability), balance/UTXO/broadcast paths (network-only), and nondeterministic entropy-based functions.
- Re-run: `PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/run.js` re-executes every case and exits nonzero on drift. Determinism was proven by two capture runs byte-diffed identical; the JSONs are immutable capture data, changed only by an organized recapture.
- Scope: the repo gate does not cover `demo/` (no Rust); `cargo nextest run -p anvil-core` guards that no crate code was touched by the capture.
