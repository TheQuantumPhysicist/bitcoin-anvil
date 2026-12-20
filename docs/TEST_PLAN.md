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
- Differential vs Coinbin (test-only harness, spec section 19): run pinned Coinbin in an isolated offline JS engine or pinned browser container, feed identical deterministic inputs, compare serialized outputs. Coinbin is never a runtime dependency. Executed by the termination harness below (section 8).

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

## 8. The termination comparison harness (`demo/harness/`)

- What it is: the runnable side-by-side comparison of the termination condition. `run.sh` builds the real binary (`cargo build --locked -p anvil-cli`) and runs `compare.js` (node, zero npm dependencies, no network); the reports land as `demo/harness/report.md` (the verdict table) and `report.json` (machine-readable, exit codes and parsed outputs attached).
- What it compares: Coinbin's OWN vendored library, re-executed LIVE for every case and byte-checked against the committed fixture first (drift check), against the real `anvil` binary on the SAME fixture inputs, capability by capability: WIF encode/decode, P2PKH/multisig/hodl/segwit/bech32 addresses, tx decode + re-serialization round trips, OP_RETURN build, tx build, sighash digests, ECDSA sign/verify, script assembly. It also introspects the live `anvil --help` surface and runs fixture-grounded smokes of the Anvil-only capabilities (replay-mark -> replay-check, rbf-check, cpfp, diff, validate, to-psbt -> psbt inspect, sign message, `--structure`, the argv-secret refusal).
- Verdict classes per case: MATCH, DOCUMENTED-DEVIATION (the tools differ exactly where a documented deviation says they must - the deviation registry in `compare.js` names the parity-matrix row; a verdict without a registry entry is a harness bug), ANVIL-ONLY, COINBIN-ONLY, MISMATCH (undocumented disagreement: a harness FAILURE), COINBIN-DRIFT (the vendored library no longer reproduces the committed fixture).
- Signing comparisons are made at the VERIFY layer: both signers are RFC 6979 deterministic + low-S so signature bytes are expected equal, but Anvil's signer is reachable on these fixture inputs only through verification (`sighash explain --sig --pubkey`); Coinbin's signatures are verified under Anvil's engine and digests are compared directly. This is recorded in the report, not hidden.
- Run command: `./demo/harness/run.sh`. Exit code: 0 iff zero undocumented mismatches and zero fixture drift. Deterministic: no timestamps, fixed inputs; reports are byte-stable across re-runs on the same HEAD (panic evidence has the OS thread id normalized).
- Findings at HEAD `162a8d1` (17 MATCH, 7 DOCUMENTED-DEVIATION, 1 COINBIN-ONLY, 9 MISMATCH, 0 drift over 34 cases), both RESOLVED in the same uncommitted tree (re-run: 27 MATCH, 7 DOCUMENTED-DEVIATION, 0 COINBIN-ONLY, 0 MISMATCH, 0 drift, exit 0): (1) `anvil address encode` was unusable - debug builds aborted (clap: 'profile' is marked as both global and required), release builds refused the unsatisfiable required global; all nine address-derivation MISMATCHes traced to this one root cause (decode-side sub-checks passed on every one). Fixed by moving the required profile/format args out of `global = true` into a flattened `AddressEncodeCommon` on every encode kind (cli_surface.rs binary regression pins each kind's exit-0 run), and the harness's encode tail now compares the JSON report's address field. (2) COINBIN-ONLY (superset gap): no CLI op took a standalone pubkey and printed its uncompressed form. Fixed by `anvil key decompress <PUBKEY|->` (anvil-keys pubkey seam; typed refusals for malformed keys); the harness case byte-MATCHes Coinbin's `pubkeydecompress` fixture.
- Parity-matrix coupling: where a harness verdict confirms a row's implementation status, the row is annotated `Harness-verified`/`Harness smoke`/`Harness` in docs/PARITY_MATRIX.md; documented-defer rows stay untouched unless the harness proves them implemented.

## 9. The regtest integration harness (T4, `demo/regtest/`)

- What it is: the offline suite's complement. `run-regtest.sh` builds the real binary (`cargo build --locked -p anvil-cli`), starts ONE fresh Bitcoin Core regtest container via podman's user socket (unique name per run, no sudo, image required to be pre-pulled: if it is missing the script reports and stops, it never pulls), waits by PROBING getblockchaininfo (the rootless port proxy accepts TCP before the backend listens; a connect proves nothing), mines 101 blocks to the pinned TEST-ONLY key's regtest address, and drives the end-to-end scenario with the real `anvil` binary, capturing every step as artifacts.
- Offline boundary: the only network touched is the local container on loopback. Every `anvil rpc` step otherwise follows the product's own law: the dry-run broadcast never dials, `--yes` sends exactly once, no retries.
- What it proves (that the offline library tests cannot): real XBT-family chain behavior. (a) the constructed transaction is accepted by a real node's mempool at the exact predicted fee; (b) `anvil tx rbf-check` predicts the node's REAL BIP 125 replacement (the node evicts the lower-fee conflict) in both directions, allowed and rejected-with-both-fee-rules; (c) `anvil tx replay-check` verdicts match the mempool truth (the same-input pair is a `replayable-pair`; the marked candidate is `marked` with the canonical mark counted once); (d) the OP_RETURN replay-mark workflow: marked and unmarked spends ride the SAME mempool and confirm in ONE block (the one-chain propagation half of the docs/CHAIN_PROFILES.md recipe), and the canonical 81-byte mark is accepted and confirmed by the pinned node (Core 29+ relaxed the historical 83-byte policy cap; the subversion is recorded per run, so the recipe's NonstandardOpReturnPayload warning is read against the node version); (e) the confirmation count moves (1 -> 2) in `anvil rpc utxos`, and the spent outpoint reports `absent`; (f) `anvil rpc fee` answers sanely (the typed Insufficient refusal on a statistic-free node).
- Test companion: `ANVIL_REGTEST_HARNESS=1 cargo nextest run -p anvil-rpc regtest_harness --timeout 600` executes the script and re-asserts its core results from the artifacts (broadcast accepted, fee/UTXO reports sane, replay verdicts matching the mempool truth). Never run by default (offline principle): the env var is set by the caller only; the script never sets it.
- Run command: `./demo/regtest/run-regtest.sh [ARTIFACTS-PARENT]`. Artifact layout: `artifacts-<runid>/run.log` (step exit codes + assertion trail), `manifest.json` (runid, image, node subversion), `<step>.out`/`<step>.err` per `anvil` call (human stdout, JSON stderr), `<step>.json` per raw node reply. Gitignored (`demo/regtest/artifacts-*`).
- Honest boundary: regtest is NOT mainnet and regtest is NOT the XBT chain. Fee economics, policy details beyond the pinned node's observed behavior, and everything about the XBT chain's own rules stay unproven here; the XBT-restriction half of the replay recipe (a marked transaction REJECTED on the restrictive side) requires the pinned XBT reference node and remains UNVERIFIED (docs/CHAIN_PROFILES.md). The test key is TEST-ONLY (sha256-derived regtest WIF, never real funds); the node is a throwaway loopback container removed on exit.
- Known shipped defect the harness pins (reported upstream, not owned here): `anvil rpc broadcast --yes` exits 3 on a SUCCESSFUL send -- the typed client parses Core's txid reply as null (anvil-rpc/src/methods/mod.rs `send_raw_transaction`). The harness asserts the node's mempool truth instead of the CLI's exit code; the artifact captures the refusal evidence.
