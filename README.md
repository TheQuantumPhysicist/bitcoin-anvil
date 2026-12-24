# Bitcoin Anvil

- A security-first Bitcoin transaction workbench, protocol inspection toolkit, and script laboratory in Rust.
- Open-source alternative to [Coinbin](https://github.com/OutCast3k/coinbin/), with substantially greater functionality, security, reliability, and test coverage.
- Low-level Bitcoin engineering tool with wallet primitives; not a wallet itself.

## Where everything lives

- `DESIGN.md` -- architecture: crate map, engine choice, security boundaries, chain profiles, dependency records, protocol references, and the UI design rules.
- `INVARIANTS.md` -- the security invariants, the threat model mapped to them, and the honest limitations.
- Product spec: `.claude/bitcoin-anvil.md` (authoritative).

## Status

- Phases 1-5 landed: the offline engine (decode/validate/edit/diff/fee, scripts, addresses, keys), the PSBT workbench (v0 plus the minimal v2 codec), software signing (ECDSA/Schnorr/taproot script-path), node RPC + reachability probe + native Electrum fetch, and the wasm UI (twelve pages over the engine seam).
- Verification at close-out: the offline gates green, the 34-case side-by-side Coinbin harness exit 0 (`demo/harness/report.md`), the regtest harness against a pinned Bitcoin Core node (`demo/regtest/`), and browser e2e in podman chromium (`demo/e2e/`).
- Nothing here has been audited; do not trust it with funds. Open limitations: `INVARIANTS.md`.

## Principles (spec `.claude/bitcoin-anvil.md` section 2)

- Fully functional offline; networking optional and explicitly enabled.
- No telemetry, no auto-broadcast, no third-party services, no secret transmission.
- Integer satoshi arithmetic; no floating point for money.
- Established, reviewed cryptography only; no homegrown primitives.
- Every operation explainable, inspectable, predictable, reproducible.

## Build

### Requirements

- Rust stable (verified with rustc 1.100.1 / cargo 1.100.1 on an aarch64-unknown-linux-gnu host). The toolchain version is recorded here rather than pinned by a toolchain file (toolchain files are banned in this workspace); release builders record the exact version and host triple used.
- `cargo-nextest` for tests (verified 0.9.154).
- `cargo-deny` for the advisories gate (verified 0.22.3).
- `samlinter` method linter (gate step; config `samlinter.toml` at the workspace root; exemptions live at the violation site via `cfg_attr(samlinter, expect(...))`).
- `cargo-fuzz` 0.13.2 plus the `nightly` toolchain for fuzz targets (see `fuzz/README.md`).
- Trunk for the wasm UI; bash + python3 for packaging; podman (rootless, never sudo) for the regtest and e2e harnesses.

### Commands

- Build: `cargo build --locked`
- Format: `cargo fmt`
- Tests: `cargo nextest run --all` (regtest/container tests are env-var gated, see Test below)
- Full gate: `./do_checks.sh` (fmt check, clippy --all with warnings denied, samlinter, nextest, cargo-deny advisories)
- Fuzzing: the `fuzz/` workspace at the root, `cargo +nightly fuzz run <target>`; targets cover every untrusted-input parser (see `fuzz/README.md`).

### Policies

- All explicit version specs live in the root `Cargo.toml`; member crates use `workspace = true`.
- `client/` is its own cargo workspace with its own `Cargo.lock` and gate (`client/do_checks.sh`); the root lock stays network-denylist-clean.
- Panic strategy: `panic = "abort"` on dev/release; unwind only in the test profile.

### Reproducible builds

- Source of truth: `Cargo.lock` is committed; a release build is `cargo build --release --locked` from a tagged commit with a clean tree.
- Offline capability: `cargo vendor vendor/ && cargo fetch --locked` once per release; build with `.cargo/config.toml` pointing at the vendor tree, then delete the vendor config.
- Checksums: publish `sha256sum` of the release binary and the vendored tarball alongside the release, with the toolchain line, in the release notes.
- Dependency inventory: `cargo deny check bans` output plus `Cargo.lock` (spec section 22).
- Honest limits: bit-for-bit reproducibility across hosts is not yet achieved (build paths and toolchain builds differ); the procedure makes builds independently verifiable via lockfile, vendor tree, and checksums, and the release notes must state exactly what is and is not reproducible.

### Packaging the UI

- Script: `build-tools/package-ui.sh` (needs bash, python3, and trunk on the dev machine; no container -- the wasm is prebuilt into the package).
- It runs `trunk build --release` from `client/anvil-ui` (trunk compiles the wasm-bindgen bin for `wasm32-unknown-unknown`; same invocation as the client gate's wasm half), then assembles `build-tools/out/anvil-ui-<version>-<date>/` containing: `dist/` (the built site), `serve.py` (a self-contained copy of the COOP/COEP static server, `demo/e2e/spa-server.py` without the e2e mock explorer; default port 8000, overridable as argv), `README.txt`, and a `SHA256SUMS` of the package contents.
- It zips the folder with `python3 -m zipfile` (no `zip` binary) and prints the zip path plus the zip's sha256. Missing trunk or a failed build fails loudly with a nonzero exit.
- Running a package: any OS with Python 3 -- unzip, `python3 serve.py`, open `http://127.0.0.1:8000`. The server supplies the cross-origin isolation headers the wasm requires; opening `index.html` from `file://` does not work (same reason `demo/e2e/spa-server.py` exists).

## Test

### Layers

- Unit tests per module (`tests.rs` siblings): pure logic, in-memory, hermetic. Randomized via rstest + a ChaCha20 RNG seeded non-deterministically per test, `#[trace]` printing the seed on failure.
- Crate integration tests: each crate's public surface, offline.
- Fuzz targets over every untrusted-input parser (raw tx, PSBT, script, address, pubkey/xkey, hex, varint, witness); minimized regressions persist as fixtures.
- No test-skip mechanisms. Fixed-value AND randomized variants for anything with a value space. Captured fixture files are immutable; changes go through an organized recapture process.

### Fixture sources of truth

- Ported Coinbin vectors (MIT, (c) 2014 OutCast3k, attribution kept in the fixture files): WIF/base58/bech32 round trips, hash160->address, network version bytes, full legacy unsigned+signed txs (mainnet + testnet), CLTV redeem-script timelocks, and the RFC-6979 deterministic-K vectors.
- Bitcoin Core published vectors and fixtures regenerated from regtest nodes (exact core version recorded per fixture).
- BIP test vectors (143, 173, 174, 340, 341, 350) from the bitcoin/bips repository; the BIP 341/342 wallet vectors; the 166 Knots SIGHASH_UNIFIED vectors at tag `v29.4.1.knots20260508`; the published bip-0085 vectors.
- `demo/fixtures/` pins Coinbin's own outputs: 34 JSON cases across 11 capability directories, captured by executing the vendored Coinbin library (pinned commit `cda4559`) under node. Provenance, license text, and per-directory re-capture commands: `demo/fixtures/README.md`. Re-run: `node demo/fixtures/run.js` (exits nonzero on drift).

### Gates

- `cargo fmt --check`; `cargo clippy --all` with warnings denied (via `./do_checks.sh`); `cargo nextest run --all`; `cargo deny check advisories` (yanked = deny).
- Client workspace: `client/do_checks.sh` (fmt, clippy, samlinter, the native test battery, `trunk build --release`).
- Sparrow interop (the nine-step external-wallet round trip as a fixture-based stand-in): `cargo nextest run -p anvil-psbt workflow`. Sparrow itself has not been exercised; the workflow records the executed/documented boundary per step.

### The Coinbin side-by-side harness (`demo/harness/`)

- Run: `./demo/harness/run.sh`. It builds the real binary (`cargo build --locked -p anvil-cli`) and runs `compare.js` (node, zero npm dependencies, no network): Coinbin's own vendored library, re-executed LIVE per case and byte-checked against the committed fixture (drift check), against the real `anvil` binary on the SAME fixture inputs, capability by capability, plus `anvil --help` introspection and Anvil-only-capability smokes.
- Verdict classes: MATCH, DOCUMENTED-DEVIATION (valid only with a registry entry in `compare.js`), ANVIL-ONLY, COINBIN-ONLY, MISMATCH (undocumented disagreement: a harness FAILURE), COINBIN-DRIFT. Signing comparisons happen at the verify layer (both sides RFC 6979 deterministic + low-S); recorded in the report, not hidden.
- Exit 0 iff zero undocumented mismatches and zero drift. Deterministic and byte-stable across re-runs; reports land as `demo/harness/report.md` + `report.json`.

### The regtest harness (`demo/regtest/`)

- Run: `./demo/regtest/run-regtest.sh [ARTIFACTS-PARENT]`. It builds the real binary, starts ONE fresh Bitcoin Core regtest container via podman's user socket (unique name per run; the image must be pre-pulled -- the script reports and stops, it never pulls), waits by PROBING getblockchaininfo (a connect proves nothing on the rootless port proxy), mines 101 blocks to a TEST-ONLY key's regtest address, and drives the end-to-end scenario with the real `anvil` binary. Artifacts land in `artifacts-<runid>/` (gitignored).
- Companion test: `ANVIL_REGTEST_HARNESS=1 cargo nextest run -p anvil-rpc regtest_harness --timeout 600` re-asserts the core results from the artifacts. The env var is set by the caller only; the script never sets it (never run by default -- the offline principle).
- Offline boundary: the only network touched is the local container on loopback; the dry-run broadcast dials nothing, `--yes` sends exactly once, no retries.
- What it proves that offline tests cannot: mempool acceptance at the exact predicted fee, real BIP 125 replacement verdicts in both directions, replay verdicts against mempool truth, the OP_RETURN mark riding the same mempool, UTXO confirmation movement, typed fee refusals.
- Honest boundary: regtest is NOT mainnet and NOT the XBT chain. The XBT restrictive-side LIVE rejection run stays open (optional; `INVARIANTS.md`). The test key is TEST-ONLY; the node is a throwaway loopback container removed on exit.

### Browser e2e (`demo/e2e/`)

- Run: `demo/e2e/run-e2e.sh` serves `anvil-ui/dist/` and drives the app in a containerized headless Chromium over CDP (the harness never launches a host browser). Artifacts (screenshots + driver log) land in `demo/e2e/artifacts/<RUN_ID>/` (gitignored).
- GOTCHA: after any `demo/e2e/driver/src/drive.rs` edit, rebuild the driver EXPLICITLY (`cargo build --manifest-path demo/e2e/driver/Cargo.toml`) or the run exercises stale driving code.
- Concurrent e2e runs collide on the shared podman container name; run them in a quiet window.

## CLI

`anvil` (the `anvil-cli` binary) is the command-line surface; the UI's feature set is a subset of it (DESIGN.md). Run `anvil --help` for the full reference -- the help output is the authoritative command reference. Every command reads hex from an argument or from standard input with `-`.

Command tree, one line each:

- `anvil tx decode <HEX|->` -- decode facts plus the byte-level structural view (`--structure`); the fee view over `--prevout TXID:VOUT:SATS` values (exact or `unknown (N missing)`, never fabricated).
- `anvil tx validate <HEX|->` -- layered validity: parse, structure, signature material. Never consensus or mempool claims.
- `anvil tx diff <A|-> <B|->` -- field-level diff of two transactions.
- `anvil tx dust <TX|->` -- standardness dust verdict per output (facts; every verdict exits 0).
- `anvil tx edit <OP>` -- one explicit edit per invocation: add/remove/replace/reorder inputs+outputs, set version/locktime/sequence. Edits never reorder implicitly; signature invalidations are reported on stderr.
- `anvil tx replay-mark <TX|->` -- append the zero-value OP_RETURN replay mark; exactly one payload source (`--default-mark | --payload-hex HEX | --message TEXT`), no silent default.
- `anvil tx to-psbt <TX|->` -- raw unsigned tx -> PSBT (BIP 174 creator semantics: no UTXO data recorded).
- `anvil tx rbf-check <CANDIDATE|->` -- BIP 125 replacement analysis; allowed AND rejected exit 0 (analysis, not validation).
- `anvil tx cpfp <CHILD|->` -- package effective fee rate plus the exact lift to `--target N`.
- `anvil tx replay-check <A|-> <B|->` -- replay exposure of two transactions (structural facts: `same-tx`, `distinct`, `replayable-pair`, `marked`).
- `anvil script assemble|disassemble|inspect` -- the script lab (`--mode non-minimal` included).
- `anvil address decode|compare|encode` -- all address kinds: p2pkh, p2sh, p2sh-script, p2wpkh, p2sh-p2wpkh, p2wsh, p2tr.
- `anvil key decompress|inspect|derive` -- key material via stdin `-` ONLY (exit 2 otherwise). `key derive`'s stdout is SECRET BY DESIGN (CLI composition): local-only, never pipe to logs or telemetry.
- `anvil psbt inspect|combine|finalize|extract|edit|sign` -- the PSBT workbench; base64 or hex, auto-detected (`--encoding` overrides).
- `anvil sighash explain` -- what a signature over one input commits to; `--sig SIGHEX --pubkey KEY` adds the verify verdict (signature-layer only).
- `anvil sign message` -- Core's legacy `signmessage` format (BIP 322 is a separate protocol, not implemented).
- `anvil node probe <HOST> <PORT>` -- one explicit P2P v1 handshake, typed verdict; nothing dials on its own.
- `anvil rpc check|utxos|fee|broadcast` -- user-configured Bitcoin Core RPC. Broadcast is THE ONE send path: the dry run dials nothing, `--yes` sends exactly once. Credentials ride a JSON config file + stdin/cookie auth, never argv, never echoed.
- `anvil network electrum-fetch --server HOST[:PORT] [--tls|--no-tls] [--cert FILE|--no-verify] <TXID>...` -- the native Electrum wire (no helper process). TLS is the default (50002; 50001 plaintext). Certificate policy: TOFU -- the first connect records the server certificate's SHA-256 fingerprint in `~/.anvil/known-electrum-hosts`, every later connect requires the same fingerprint, and a mismatch REFUSES LOUDLY (rotation or impersonation). `--cert FILE` pins explicitly; `--no-verify` is encrypted but unauthenticated, and the report says so. Reply integrity: every returned hex is decoded and its computed txid checked against the requested one.

Key material and exit codes:

- Key material never touches argv: argv leaks via shell history and `/proc` cmdline, so every key slot accepts `-` and refuses every other value with a usage error (2). (Clap quirk: when a value IS passed by argv by mistake, the generic usage error quotes it back; the command never runs -- see `INVARIANTS.md`.)
- Exit codes: `0` success (including analysis verdicts, dust and validity facts); `2` usage; `3` input/parse/validation failure or a typed refusal; `4` I/O and transport.
- Default output is human; `--format json` prints the report structs unchanged.

Three worked examples:

```sh
# 1. The BTC/XBT replay mark (the motivating anti-replay workflow). Two chains
#    share UTXOs and address formats; the mark (84-byte script > the 83-byte
#    OP_RETURN cap) is consensus-invalid on XBT, valid on Bitcoin.
anvil psbt inspect <UNSIGNED-BASE64> --profile mainnet          # local
anvil psbt edit replay-mark --psbt <UNSIGNED-BASE64> --default-mark > marked.base64
#    stderr carries the JSON report; the 81-byte default warns
#    NonstandardOpReturnPayload (above the 80-byte standard relay limit).
# (wallet + hardware) import marked.base64, sign with the ordinary device,
# export the signed PSBT -- ordinary signatures over an ordinary shape.
anvil psbt finalize <SIGNED-BASE64> > finalized.base64
anvil psbt extract "$(cat finalized.base64)" > marked-tx.hex
anvil tx replay-check <ORIGINAL-TX-HEX> "$(cat marked-tx.hex)" --profile mainnet
#    expected verdict: marked (the canonical mark counted once);
#    replayable-pair means the mark is missing.
```

```sh
# 2. The external-signing round trip (Sparrow-style export -> shape -> sign -> finalize).
anvil psbt inspect <UNSIGNED-BASE64> --profile mainnet   # inputs, outputs, fee, missing-for-signing
anvil psbt edit set-value 0 90000 --psbt <BASE64>        # shape it, then hand it to the wallet
anvil psbt finalize <SIGNED-BASE64> > finalized.base64
anvil psbt extract <FINALIZED-BASE64> > signed-tx.hex
anvil tx validate "$(cat signed-tx.hex)" --profile mainnet
```

```sh
# 3. The broadcast boundary (the only send path in the product).
anvil rpc broadcast <TX|-> --config node.json --profile mainnet          # dry run: computed offline, ZERO bytes sent
anvil rpc broadcast <TX|-> --config node.json --profile mainnet --yes    # ONE sendrawtransaction
```

## License

- MIT. Coinbin test vectors are MIT, (c) 2014 OutCast3k, used with attribution; the vendored Coinbin library's license text ships at `demo/fixtures/coinbin/LICENSE`.
