# Build

- Status: Phase 2 workspace (seven crates), last written 2026-12-20T19:25Z.

## Requirements

- Rust stable (verified with rustc 1.100.1 / cargo 1.100.1; aarch64-unknown-linux-gnu host in use).
- `cargo-nextest` for tests (verified 0.9.154).
- `cargo-deny` for the advisories gate (verified 0.22.3).
- `samlinter` method linter (gate step; config at the workspace root).
- `cargo-fuzz` 0.13.2 plus the `nightly` toolchain for fuzz targets (see `fuzz/README.md`).

## Commands

- Build: `cargo build --locked`
- Format: `cargo fmt`
- Lint/check gate: `./do_checks.sh` (fmt check, clippy --all warnings-denied, samlinter per samlinter.toml, nextest, cargo-deny advisories)
- Method linter: `samlinter` (adopted from the same author's nexus-trader workspace; config `samlinter.toml` at the root; exemptions live at the violation site via `cfg_attr(samlinter, expect(...))`)
- Tests: `cargo nextest run --all` (regtest/container tests env-var gated, see docs/TEST_PLAN.md)

## Policies

- All explicit version specs live in the root `Cargo.toml`; member crates use `workspace = true`.
- Panic strategy: `panic = "abort"` on dev/release (see Current state for the test-profile note).

## Reproducible builds

- Toolchain: the version is documented here rather than pinned by a toolchain file (toolchain files are banned at this workspace); release builders must record the exact rustc version and host triple used.
- Source of truth: `Cargo.lock` is committed; a release build is `cargo build --release --locked` from a tagged commit with a clean tree.
- Offline build capability: `cargo vendor vendor/ && cargo fetch --locked` once per release; vendor the directory, build with `.cargo/config.toml` pointing at it, then delete the vendor config.
- Checksums: publish `sha256sum` of the release binary and the vendored tarball alongside the release; record them in the release notes with the toolchain line.
- Dependency inventory: `cargo deny check bans` output plus `Cargo.lock` constitute the inventory for a release (spec section 22).
- Honest limits: bit-for-bit reproducibility across hosts is not yet achieved (build paths and toolchain builds differ); the procedure makes builds independently verifiable via lockfile, vendor tree, and checksums, and the release notes must state exactly what is and is not reproducible.

## Current state

- Virtual-root workspace, seven members: randomness, anvil-chain, anvil-script, anvil-core, anvil-keys, anvil-psbt, anvil-cli (binary `anvil`).
- Panic strategy: `panic = "abort"` on dev/release; unwind only in the test profile (the test-profile override was removed because cargo ignores it there).
- Run: `cargo run -p anvil-cli -- --help`; see the anvil-cli README for the command surface.
- Fuzzing: `fuzz/` workspace at the root, `cargo +nightly fuzz run <target>`; targets cover every untrusted-input parser (see `fuzz/README.md`).
