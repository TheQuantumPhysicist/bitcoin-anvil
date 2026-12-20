#!/bin/sh
# Runs the Coinbin-vs-Anvil side-by-side comparison and writes the reports.
#
#   ./demo/harness/run.sh
#
# Steps:
# 1. Builds the real anvil binary with `cargo build --locked -p anvil-cli`
#    (no network: the lockfile is committed).
# 2. Runs compare.js under node: it re-executes Coinbin's own vendored
#    library (demo/fixtures/coinbin/) on the committed fixture inputs,
#    byte-checks each result against the committed fixture, runs the anvil
#    binary on the same inputs, and classifies every case.
# 3. Writes demo/harness/report.md (the verdict table) and report.json
#    (machine-readable, full evidence attached).
#
# Exit code: 0 iff zero undocumented mismatches and zero fixture drift.
# Deterministic: no timestamps, fixed inputs, byte-stable reports.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

NODE_BIN=/home/samer/pi-env/runtime/node/bin/node
if [ ! -x "$NODE_BIN" ]; then
    NODE_BIN=$(command -v node)
fi

export PATH="$HOME/.cargo/bin:$PATH"
cd "$ROOT"

cargo build --locked -p anvil-cli

exec "$NODE_BIN" "$HERE/compare.js" --bin "$ROOT/target/debug/anvil" --out "$HERE"
