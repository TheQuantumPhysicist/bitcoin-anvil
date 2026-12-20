#!/bin/bash

# Quality gate for the bitcoin-anvil workspace: fmt, clippy, samlinter, tests, advisories.
# Mirrors the nexus-trader gate; fails loudly naming the failed gate.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

trap 'rc=$?; echo "" >&2; echo "do_checks.sh: GATE FAILED (exit $rc) -> ${BASH_COMMAND:-}" >&2; exit $rc' ERR

cd "$SCRIPT_DIR"

CARGO_BIN="${CARGO_BIN:-cargo}"

"$CARGO_BIN" fmt --check -- --config newline_style=Unix
echo "fmt: OK"

"$CARGO_BIN" clippy --all --all-targets -- -D warnings
echo "clippy: OK"

# samlinter is the project's method linter (direct_rng, rest_pattern, item_order,
# item_spacing, matches_macro, module_shape, patch_version, forbidden words, ...),
# configured in samlinter.toml at the workspace root; installed via `cargo install samlinter`.
# Run directly: a failure trips the ERR trap like every other gate.
"${SAMLINTER:-samlinter}"
echo "samlinter: OK"

"$CARGO_BIN" nextest run --all
echo "tests: OK"

# Advisories gate: fail on known RustSec advisories and yanked crates.
# Surface-only today for bans (duplicate versions warn); license/source checks deferred.
if command -v cargo-deny >/dev/null 2>&1; then
    "$CARGO_BIN" deny --locked check advisories
    echo "deny: OK"
else
    echo "deny: SKIPPED (cargo-deny not installed; install with: cargo binstall cargo-deny)"
fi
