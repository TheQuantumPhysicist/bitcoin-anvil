#!/bin/bash
# The anvil-ui e2e runner: chromium image (once) -> pod (CDP + SPA
# published to the host loopback, ports OS-assigned) -> SPA server ->
# chromium container carrying the mounted driver, run in the FOREGROUND
# so its exit code is the driver's. Chrome binds CDP to the container
# loopback only (modern Chrome refuses non-loopback DevTools binding),
# so the driver runs INSIDE the chromium container over pod loopback --
# the FerroFolio technique, pod edition.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$SCRIPT_DIR/../.." && pwd)
POD=(podman --url unix:///run/user/501/podman/podman.sock)
POD_NAME=anvil-e2e
CDP_CONTAINER_PORT=9222
SPA_CONTAINER_PORT=8080

RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
ARTIFACTS="$SCRIPT_DIR/artifacts/$RUN_ID"
mkdir -p "$ARTIFACTS"

BUILD_WEB="${ANVIL_E2E_BUILD_WEB:-$REPO_DIR/client/anvil-ui/dist}"
DRIVER_BIN="$SCRIPT_DIR/driver/target/debug/anvil-e2e-driver"

fail() { echo "run-e2e.sh: $*" >&2; exit 1; }

read_port() {
  # `podman port` prints lines like `127.0.0.1:44371`; take the last
  # colon-separated field (the port).
  "${POD[@]}" port "$1" "$2/tcp" | head -n 1 | awk -F: '{print $NF}' | tr -d '[:space:]'
}

cleanup() { "${POD[@]}" pod rm -f "$POD_NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# The built app must exist (trunk build --release produces it).
[ -f "$BUILD_WEB/index.html" ] || fail "no built app at $BUILD_WEB (run: cd client/anvil-ui && trunk build --release)"

# The driver binary (host-native aarch64): built UNCONDITIONALLY (a
# no-op rebuild is cheap; a stale driver silently ran old legs and
# cost two wasted full runs).
cargo build --manifest-path "$SCRIPT_DIR/driver/Cargo.toml"
[ -x "$DRIVER_BIN" ] || fail "driver binary missing at $DRIVER_BIN"

# Chromium image, built once.
"${POD[@]}" image exists anvil-e2e-chromium >/dev/null 2>&1 || \
  "${POD[@]}" build -t anvil-e2e-chromium "$SCRIPT_DIR/chromium/"

# The pod: both endpoints published to the host loopback for the
# operator (ports OS-assigned and read back below).
"${POD[@]}" pod create --name "$POD_NAME" \
  -p "127.0.0.1::$CDP_CONTAINER_PORT" \
  -p "127.0.0.1::$SPA_CONTAINER_PORT"

# The SPA server: a plain static file server over the mounted build,
# with the cross-origin isolation headers the wasm bridge's worker
# pool requires (see spa-server.py) and the mock Esplora the fill
# legs' fetch pass drives.
"${POD[@]}" run -d --pod "$POD_NAME" --name anvil-e2e-spa \
  -v "$BUILD_WEB:/srv:ro" \
  -v "$SCRIPT_DIR/spa-server.py:/spa-server.py:ro" \
  docker.io/library/python:3.12-slim \
  python3 /spa-server.py "$SPA_CONTAINER_PORT" /srv

# Wait for the SPA endpoint (the loopback-published proxy accepts TCP
# before the backend listens; poll real content instead).
spa_ready=0
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$(read_port anvil-e2e-spa $SPA_CONTAINER_PORT 2>/dev/null || echo 0)/index.html" >/dev/null 2>&1; then
    spa_ready=1
    break
  fi
  sleep 1
done
[ "$spa_ready" = 1 ] || fail "SPA endpoint never came up"

# Chromium + the mounted driver, foreground: the entrypoint launches
# headless Chromium on the container loopback, waits for the CDP
# endpoint, then runs the driver; its exit code is ours.
"${POD[@]}" run --rm --pod "$POD_NAME" --name anvil-e2e-chromium \
  -e CDP_PORT="$CDP_CONTAINER_PORT" \
  -e SPA_URL="http://127.0.0.1:${SPA_CONTAINER_PORT}/" \
  -e ARTIFACTS_DIR=/artifacts \
  -e FIXTURE_TX=/fixtures/tx-decode/signed-mainnet.json \
  -e FIXTURE_QR=/fixtures-qr/seed-qr-words-12.png \
  -e FIXTURE_QR_CONTROL=/fixtures-qr/no-qr-control.png \
  -v "$REPO_DIR/demo/fixtures:/fixtures:ro" \
  -v "$REPO_DIR/demo/e2e/fixtures:/fixtures-qr:ro" \
  -v "$SCRIPT_DIR/driver/target/debug:/driver:ro" \
  -v "$SCRIPT_DIR/chromium/entrypoint.sh:/entrypoint.sh:ro" \
  -v "$ARTIFACTS:/artifacts" \
  anvil-e2e-chromium
read_port() {
  # `podman port` prints lines like `127.0.0.1:44371`; take the last
  # colon-separated field (the port).
  "${POD[@]}" port "$1" "$2/tcp" | head -n 1 | awk -F: '{print $NF}' | tr -d '[:space:]'
}
