# Dependency review

- Status: Phase 1 set LANDED (locked in Cargo.lock), last written 2026-12-20T17:25Z. Each future dependency still lands through this review.
- Policy: spec section 5. Every entry documents provenance, purpose, and risk. `Cargo.lock` is generated and will be committed with the initial commit; locked builds required.
- Versions verified against crates.io on 2026-12-20.

## 1. Landed dependencies (Phase 1)

| Crate | Version | Provenance | Purpose | Notes |
|---|---|---|---|---|
| `bitcoin` | 0.32.103 (stable track) | rust-bitcoin organization, CC0-1.0 | Transaction/Script/Amount/BIP32 types, consensus serialization | serde feature enabled for CLI JSON. Pulls: `secp256k1 0.29.x`, `bech32 0.11.x`, `bitcoin_hashes 0.14.x`, `bitcoin-units`, `hex-conservative`. The 0.33 series is beta; stay on 0.32.x until stable. (Version note: the lockfile carries 0.32.103; the 0.32 line's Psbt is v0-only — BIP 370 v2 is implemented natively in anvil-psbt, no new dependency.) |
| `secp256k1` | 0.29.x (pulled by bitcoin) | rust-bitcoin org; FFI to Bitcoin Core's C libsecp256k1 | ECDSA/Schnorr verification, key types | C library is the reference implementation used by Bitcoin Core; built from source via `cc`. |
| `strum` | 0.28 | Peternator (MIT) | Derives for enum<->name, EnumIter per RULES.md | |
| `thiserror` | 2.x | dtolnay (Apache-2.0/MIT) | Library error enums | |
| `anyhow` | 1.x | dtolnay | CLI top-level error context only | Binary crate only. |
| `clap` | 4.6, default features off (std/help/usage/error-context/suggestions/derive) | clap-rs (Apache-2.0/MIT) | CLI argument parsing | |
| `serde` + `serde_json` | 1.x | dtolnay | JSON output of report structs | Output reports are Serialize-only; no untyped `Value` at boundaries. |
| `rand` | 0.10 | rust-random (Apache-2.0/MIT) | Backs the internal `randomness` crate | |
| `rstest` | 0.29 (dev) | Michele Sevegnani | Table-driven + randomized tests | Dev-dependency. |
| `randomness` (internal) | path | this repo | Sanctioned RNG seam per RULES.md | OS-entropy true RNG, deterministic test RNG. |

## 2. Candidate dependencies (per phase, each reviewed before landing)

| Crate | Phase | Purpose | Notes |
|---|---|---|---|
| miniscript (`rust-miniscript`) | 5 | Descriptor parsing/inspection | Separate review; same rust-bitcoin org. |
| HTTP client (undecided: `ureq` vs raw std) | 4 | Bitcoin Core RPC | Minimize surface; TLS not needed for loopback. Full review in Phase 4. |
| UI stack (undecided) | 3 | Local GUI | Its own security review per spec section 17; chromiumoxide-in-podman e2e technique available (see HANDOFF.md). |

## 3. Rejected / not planned

- Any blockchain API client (coinb.in, blockcypher, blockchair, chain.so): spec section 16 forbids third-party APIs.
- `openssl` / `ring`: unnecessary; libsecp256k1 + `bitcoin_hashes` cover the primitive set.
- Any crate implementing Bitcoin script/tx logic from scratch (we would duplicate rust-bitcoin).
- Procedural-macro-heavy stacks beyond the four above.

## 3a. Evaluated and deferred (T5)

Evaluations written per the dependency law (evaluate before anything lands); NONE of these was added.

| Crate | Evaluated for | Verdict | Rationale |
|---|---|---|---|
| `bitcoinconsensus` (libbitcoinconsensus via the maintained Rust binding) | Script debugger consensus verdicts (spec section 11) | Deferred | It would give a C-linked consensus `VerifyScript` verdict, but NOT a step-level trace; the two are complementary. The trace module implements the interpreter model against the assembler's types with the deviation boundary documented in KNOWN_LIMITATIONS.md. Adding it later is additive (one typed verdict source), so nothing here blocks it. NOT added: no C-library build dependency is taken without explicit approval. |
| `bip39` crate | BIP 39 mnemonic evaluation (Phase 5) | Deferred | Brings its own wordlist + PBKDF2 via `sha2`/`hmac` stacks; the transitive crypto surface duplicates `bitcoin_hashes` and needs its own review. Without it, BIP 39 stays unavailable (PARITY_MATRIX row). |
| `miniscript` (`rust-miniscript`) | Output descriptors + miniscript analysis (Phase 5) | Deferred | Already listed in section 2 as a Phase 5 candidate; T5's evaluation confirms there is no lighter dependency that implements the descriptor CHECKSUM and policy semantics correctly. Stays a candidate requiring review; not landed. |

## 4. Review process

- Before landing each dependency: record name/version/source/license/purpose/features/transitive tree/unsafe-usage/build scripts in this file.
- `cargo deny` gates (advisories deny, yanked deny) modeled on the same author's nexus-trader `deny.toml`; a `do_checks.sh` runs fmt/clippy/nextest/deny.
- `cargo audit` output reviewed per release; findings block releases, not development.
- Offline builds: `cargo fetch` + `--locked` + vendor directory once the set is approved (spec section 5).

## 5. Unsafe code inventory

- Target: zero `unsafe` in our crates (RULES.md).
- Known transitive unsafe: `libsecp256k1` FFI inside `secp256k1` crate (upstream, C, audited by Bitcoin Core contributors). Documented, not added by us.
