#!/bin/bash
# The anvil-ui e2e runner. The STACK is defined in compose.yaml (the
# mock API, the httpd site image, the chromium driver container --
# separate containers on the compose network: the driver reaches the
# site at the httpd service name, httpd reaches the mock the same
# way). This script only
# orchestrates: the driver build, the image builds, the readiness
# poll, then the chromium service's run -- its exit code is the
# driver's. Chrome binds CDP to the container loopback only (modern
# Chrome refuses non-loopback DevTools binding), so the driver runs
# INSIDE the chromium container -- the FerroFolio technique, pod
# edition.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$SCRIPT_DIR/../.." && pwd)

# podman-compose shells out to plain `podman`; the env var carries
# the socket-based connection the repo's podman setup requires.
export CONTAINER_HOST="unix:///run/user/501/podman/podman.sock"

COMPOSE=(podman compose -f "$SCRIPT_DIR/compose.yaml")
CHROMIUM_IMAGE=anvil-e2e-chromium

# The host port for the site (default 5555; override when taken).
SPA_HOST_PORT="${ANVIL_E2E_SPA_PORT:-5555}"
export ANVIL_E2E_SPA_PORT="$SPA_HOST_PORT"

RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
ARTIFACTS="$SCRIPT_DIR/artifacts/$RUN_ID"
mkdir -p "$ARTIFACTS"
export ANVIL_E2E_ARTIFACTS="$ARTIFACTS"

BUILD_WEB="${ANVIL_E2E_BUILD_WEB:-$REPO_DIR/client/anvil-ui/dist}"
DRIVER_BIN="$SCRIPT_DIR/driver/target/debug/anvil-e2e-driver"

fail() { echo "run-e2e.sh: $*" >&2; exit 1; }

cleanup() { "${COMPOSE[@]}" down >/dev/null 2>&1 || true; }
trap cleanup EXIT

# The built app must exist (trunk build --release produces it).
[ -f "$BUILD_WEB/index.html" ] || fail "no built app at $BUILD_WEB (run: cd client/anvil-ui && trunk build --release)"

# The driver binary (host-native aarch64): built UNCONDITIONALLY (a
# no-op rebuild is cheap; a stale driver silently ran old legs and
# cost two wasted full runs).
cargo build --manifest-path "$SCRIPT_DIR/driver/Cargo.toml"
[ -x "$DRIVER_BIN" ] || fail "driver binary missing at $DRIVER_BIN"

# The single-file standalone (the double-click copy): built on the
# host from the same dist/ the image packs, so the file:// leg runs
# the artifact a user actually downloads. compose mounts this path.
mkdir -p "$SCRIPT_DIR/out"
python3 "$REPO_DIR/build-tools/make-standalone.py" "$BUILD_WEB" "$SCRIPT_DIR/out/anvil.html" \
  || fail "the standalone build failed"

# Chromium image, built once.
podman image exists "$CHROMIUM_IMAGE" >/dev/null 2>&1 || \
  podman build -t "$CHROMIUM_IMAGE" "$SCRIPT_DIR/chromium/"

# The stack's image: built with podman directly (the compose build
# path has proven flaky with the target key); the image name matches
# the compose service's, so `compose up` picks it up. The dist COPY
# layer is checksum-cached, so an unchanged tree is a no-op rebuild.
podman build --target e2e -t anvil-e2e-httpd \
  -f "$REPO_DIR/container/Containerfile" "$REPO_DIR"

# The mock + the site, up in the pod.
"${COMPOSE[@]}" up -d mock httpd

# Wait for the SPA endpoint AND the mock behind it (poll real
# content through the published port: the page is up AND the proxy
# reaches the mock).
spa_ready=0
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$SPA_HOST_PORT/index.html" >/dev/null 2>&1 \
     && curl -fsS "http://127.0.0.1:$SPA_HOST_PORT/mock-esplora/_count" >/dev/null 2>&1; then
    spa_ready=1
    break
  fi
  sleep 1
done
[ "$spa_ready" = 1 ] || fail "SPA endpoint or its mock never came up on 127.0.0.1:$SPA_HOST_PORT"

echo "[spa] the served app (with the Download tab): http://127.0.0.1:$SPA_HOST_PORT/"

# The chromium service in the foreground: the entrypoint launches
# headless Chromium on the container loopback, waits for the CDP
# endpoint, then runs the driver; its exit code is ours.
rc=0
"${COMPOSE[@]}" run --rm chromium || rc=$?

# Evidence for a failed run: both services' logs beside the driver's
# artifacts, then propagate the driver's exit code.
if [ "$rc" -ne 0 ]; then
  for svc in mock httpd; do
    "${COMPOSE[@]}" logs "$svc" > "$ARTIFACTS/$svc.log" 2>&1 || true
  done
fi
exit "$rc"
