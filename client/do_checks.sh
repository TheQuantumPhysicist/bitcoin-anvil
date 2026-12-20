#!/bin/bash

# Quality gate for the client workspace: the Flutter bridge crate's Rust
# checks, plus (when the Flutter SDK and app crate exist) the app's
# analyze/test/codegen-freshness chain. Mirrors the root do_checks.sh
# style; fails loudly naming the failed gate.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

trap 'rc=$?; echo "" >&2; echo "do_checks.sh: GATE FAILED (exit $rc) -> ${BASH_COMMAND:-}" >&2; exit $rc' ERR

cd "$SCRIPT_DIR"

CARGO_BIN="${CARGO_BIN:-cargo}"

# Scope selects which half of the gate to run (same contract as the root
# gate): all | rust | flutter.
SCOPE="${1:-all}"
case "$SCOPE" in
  all | rust | flutter) ;;
  *)
    echo "usage: $(basename "$0") [all|rust|flutter]" >&2
    exit 2
    ;;
esac

# Rust half: the bridge crate (the workspace's only member today).
# `-p anvil-ui-bridge` rather than `--all`: the bridge's engine crates
# arrive as path dependencies, and `--all` follows that closure into the
# root workspace's sources — those belong to the root gate, not this
# one.
if [ "$SCOPE" = "all" ] || [ "$SCOPE" = "rust" ]; then
  "$CARGO_BIN" fmt -p anvil-ui-bridge -- --config newline_style=Unix
  echo "fmt: OK"

  # Same clippy baseline as the root gate: pedantic crate-wide, -D
  # warnings, plus the restriction lints on production targets. The
  # crate-level `unsafe_code = "allow"` override exists ONLY for the
  # generated frb dispatcher (src/frb_generated.rs); api/ forbids unsafe.
  "$CARGO_BIN" clippy -p anvil-ui-bridge --all-targets -- -D warnings
  echo "clippy: OK"

  "${SAMLINTER:-samlinter}"
  echo "samlinter: OK"

  "$CARGO_BIN" nextest run -p anvil-ui-bridge
  echo "tests: OK"
fi

# Flutter half: the thin Dart app. Blocked on this host today (no
# official linux-arm64 Flutter SDK release exists; see
# build-tools/install-flutter/README.md). The gate fails loud naming the
# blocker rather than passing silently; it runs unmodified wherever a
# supported SDK is installed (set ANVIL_FLUTTER_INSTALL_DIR or install
# via build-tools/install-flutter/install-flutter.sh).
if [ "$SCOPE" = "all" ] || [ "$SCOPE" = "flutter" ]; then
  FLUTTER_SDK_DEFAULT="${ANVIL_FLUTTER_INSTALL_DIR:-$HOME/.cache/anvil/flutter-sdk}"
  FLUTTER="$FLUTTER_SDK_DEFAULT/bin/flutter"
  DART="$FLUTTER_SDK_DEFAULT/bin/dart"
  if [ ! -x "$FLUTTER" ]; then
    echo "do_checks.sh: Flutter SDK not found at $FLUTTER_SDK_DEFAULT; the" >&2
    echo "  pinned SDK cannot be installed on this host (no official" >&2
    echo "  linux-arm64 release). See build-tools/install-flutter/README.md." >&2
    echo "  On a host with a supported SDK, install via" >&2
    echo "  build-tools/install-flutter/install-flutter.sh and re-run." >&2
    exit 1
  fi

  if [ ! -f anvil-ui/pubspec.yaml ]; then
    echo "do_checks.sh: the app crate anvil-ui/ does not exist yet; the" >&2
    echo "  flutter half resumes when the SDK lands (see client/README.md)." >&2
    exit 1
  fi

  FLUTTER_HOME="$SCRIPT_DIR/target/.home"
  mkdir -p "$FLUTTER_HOME"

  command -v flutter_rust_bridge_codegen >/dev/null 2>&1 || {
    echo "do_checks.sh: flutter_rust_bridge_codegen is not installed. It must" >&2
    echo "  match the runtime pin (see client/README.md):" >&2
    echo "  npm install -g flutter_rust_bridge_codegen@<pin>" >&2
    exit 1
  }

  pushd anvil-ui
  HOME="$FLUTTER_HOME" "$FLUTTER" pub get
  HOME="$FLUTTER_HOME" "$DART" format --output=none --set-exit-if-changed .
  HOME="$FLUTTER_HOME" "$FLUTTER" analyze
  HOME="$FLUTTER_HOME" "$FLUTTER" test
  popd

  # Codegen freshness: regenerate BOTH sides of the frb pair and compare
  # against a snapshot of the committed outputs (filesystem diff, not
  # git). A stale committed output fails the gate and is restored, so
  # the gate never mutates the tree. Only ever regenerate both sides
  # together; a one-sided regen breaks the id and hash pairing (see
  # anvil-ui-bridge/README.md).
  SNAPSHOT=$(mktemp -d)
  cp -r anvil-ui/lib/bridge "$SNAPSHOT/bridge"
  cp anvil-ui-bridge/src/frb_generated.rs "$SNAPSHOT/frb_generated.rs"
  pushd anvil-ui
  HOME="$FLUTTER_HOME" flutter_rust_bridge_codegen generate
  popd
  if ! diff -ru "$SNAPSHOT/bridge" anvil-ui/lib/bridge \
    || ! cmp -s "$SNAPSHOT/frb_generated.rs" anvil-ui-bridge/src/frb_generated.rs; then
    rm -rf anvil-ui/lib/bridge
    cp -r "$SNAPSHOT/bridge" anvil-ui/lib/bridge
    cp "$SNAPSHOT/frb_generated.rs" anvil-ui-bridge/src/frb_generated.rs
    rm -rf "$SNAPSHOT"
    echo "do_checks.sh: generated bridge outputs are stale; run" >&2
    echo "  flutter_rust_bridge_codegen generate from anvil-ui/ and commit" >&2
    echo "  BOTH sides together (Dart bindings + Rust glue)." >&2
    exit 1
  fi
  rm -rf "$SNAPSHOT"
  echo "flutter: OK"
fi
