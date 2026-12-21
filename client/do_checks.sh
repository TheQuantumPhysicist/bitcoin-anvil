#!/bin/bash

# Quality gate for the client workspace: the wasm UI stack (export
# layer + UI crate), plus the wasm32 target build trunk ships. Mirrors
# the root do_checks.sh style; fails loudly naming the failed gate.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

trap 'rc=$?; echo "" >&2; echo "do_checks.sh: GATE FAILED (exit $rc) -> ${BASH_COMMAND:-}" >&2; exit $rc' ERR

cd "$SCRIPT_DIR"

CARGO_BIN="${CARGO_BIN:-cargo}"
TRUNK_BIN="${TRUNK_BIN:-trunk}"

# Scope selects which half of the gate to run (same contract as the
# root gate): all | native | wasm.
SCOPE="${1:-all}"
case "$SCOPE" in
  all | native | wasm) ;;
  *)
    echo "usage: $(basename "$0") [all|native|wasm]" >&2
    exit 2
    ;;
esac

# Native half: fmt, pedantic clippy at -D warnings, the export layer's
# test battery over the committed fixtures, and the comment linter.
# `-p anvil-wasm -p anvil-ui` rather than `--all`: the engine crates
# arrive as path dependencies, and `--all` follows that closure into
# the root workspace's sources — those belong to the root gate, not
# this one.
if [ "$SCOPE" = "all" ] || [ "$SCOPE" = "native" ]; then
  "$CARGO_BIN" fmt -p anvil-wasm -p anvil-ui -- --check --config newline_style=Unix
  echo "fmt: OK"

  # Same clippy baseline as the root gate: pedantic crate-wide, -D
  # warnings. forbid(unsafe_code) holds crate-wide (no FFI exception
  # exists in the wasm stack).
  "$CARGO_BIN" clippy -p anvil-wasm -p anvil-ui --all-targets -- -D warnings
  echo "clippy: OK"

  "${SAMLINTER:-samlinter}"
  echo "samlinter: OK"

  "$CARGO_BIN" nextest run -p anvil-wasm -p anvil-ui 2>/dev/null \
    || "$CARGO_BIN" test -p anvil-wasm -p anvil-ui
  echo "tests: OK"
fi

# Wasm half: the release Trunk build must succeed for
# wasm32-unknown-unknown (panic=abort; what the browser actually runs).
if [ "$SCOPE" = "all" ] || [ "$SCOPE" = "wasm" ]; then
  command -v "$TRUNK_BIN" >/dev/null 2>&1 || {
    echo "do_checks.sh: trunk not found on PATH (cargo install trunk)." >&2
    exit 1
  }
  pushd anvil-ui
  "$TRUNK_BIN" build --release
  popd
  echo "trunk build: OK"
fi
