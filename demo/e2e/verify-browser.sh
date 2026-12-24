#!/bin/bash
# The agent-facing live browser: one long-running pod (SPA server +
# chromium, the same image/mounts/flags run-e2e.sh uses) plus one-shot
# `tool` actions through the mounted driver, so an agent drives the
# real UI from bash with the tab's state persisting across calls.
#
# Deliberate split from run-e2e.sh: the e2e run builds its own pod
# (anvil-e2e) with OS-assigned ports and tears it down on exit; the
# live stack lives in pod anvil-e2e-live on fixed port 5555 and never
# touches the e2e run's stack. `start` is idempotent: an up-and-
# healthy live stack is reused, anything stale is replaced.
#
# The CDP endpoint stays on the chromium container's loopback (Chrome
# binds DevTools to loopback only), so tool actions run INSIDE the
# container via `podman exec`, over the mounted driver binary — the
# FerroFolio technique, one action per process.
#
# usage: verify-browser.sh start | stop | <tool action ...>
#   (actions: open/click/fill/select/text/eval/shot/reset — see
#    demo/e2e/VERIFY-BROWSER.md)
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$SCRIPT_DIR/../.." && pwd)
POD=(podman --url unix:///run/user/501/podman/podman.sock)
LIVE_POD=anvil-e2e-live
SPA_NAME=anvil-e2e-live-spa
CHROMIUM_NAME=anvil-e2e-live-chromium
HOST_SPA_PORT=5555
SPA_CONTAINER_PORT=5555
CDP_CONTAINER_PORT=9222

BUILD_WEB="${ANVIL_E2E_BUILD_WEB:-$REPO_DIR/client/anvil-ui/dist}"
DRIVER_BIN="$SCRIPT_DIR/driver/target/debug/anvil-e2e-driver"
ARTIFACTS="$SCRIPT_DIR/artifacts/interactive"
# The driver is mounted read-only at /driver-interactive (NOT /driver:
# an entrypoint seeing /driver/anvil-e2e-driver execs the full e2e
# drive; here chromium serves CDP and stays up, and each tool action
# execs the binary explicitly).
DRIVER_MOUNT=/driver-interactive

fail() { echo "verify-browser.sh: $*" >&2; exit 1; }

usage() {
  echo "usage: verify-browser.sh start | stop | <tool action ...>  (open/click/fill/select/text/eval/shot/reset — see demo/e2e/VERIFY-BROWSER.md)"
}

# Health is functional, not nominal: the SPA serves content through
# the published port AND the CDP endpoint answers on the container
# loopback. A stack that fails either check is replaced by `start`.
live_healthy() {
  curl -fsS "http://127.0.0.1:${HOST_SPA_PORT}/index.html" >/dev/null 2>&1 || return 1
  "${POD[@]}" exec "$CHROMIUM_NAME" curl -fsS "http://127.0.0.1:${CDP_CONTAINER_PORT}/json/version" >/dev/null 2>&1
}

start() {
  [ -f "$BUILD_WEB/index.html" ] || fail "no built app at $BUILD_WEB (run: cd client/anvil-ui && trunk build --release)"
  [ -x "$DRIVER_BIN" ] || cargo build --manifest-path "$SCRIPT_DIR/driver/Cargo.toml"
  [ -x "$DRIVER_BIN" ] || fail "driver binary missing at $DRIVER_BIN"
  "${POD[@]}" image exists anvil-e2e-chromium >/dev/null 2>&1 || \
    "${POD[@]}" build -t anvil-e2e-chromium "$SCRIPT_DIR/chromium/" >/dev/null
  mkdir -p "$ARTIFACTS"

  if live_healthy; then
    echo "verify-browser: live stack already up (reused)"
    return 0
  fi

  # Deliberate replace: whatever partial state of ours exists goes.
  "${POD[@]}" rm -f "$SPA_NAME" "$CHROMIUM_NAME" >/dev/null 2>&1 || true
  "${POD[@]}" pod rm -f "$LIVE_POD" >/dev/null 2>&1 || true

  # The pod: the SPA published to the host loopback on the FIXED port
  # 5555 — the same address works from the host and from inside the
  # pod (pod loopback), so the app's origin is 127.0.0.1:5555 for
  # both.
  "${POD[@]}" pod create --name "$LIVE_POD" \
    -p "127.0.0.1:${HOST_SPA_PORT}:${SPA_CONTAINER_PORT}" >/dev/null

  # The SPA server: identical mounts/flags to run-e2e.sh's, long-running.
  "${POD[@]}" run -d --pod "$LIVE_POD" --name "$SPA_NAME" \
    -v "$BUILD_WEB:/srv:ro" \
    -v "$SCRIPT_DIR/spa-server.py:/spa-server.py:ro" \
    docker.io/library/python:3.12-slim \
    python3 /spa-server.py "$SPA_CONTAINER_PORT" /srv >/dev/null

  # Chromium: long-running (no binary at /driver, so the entrypoint
  # serves CDP on the container loopback and stays up); the driver is
  # mounted read-only for `podman exec` calls, the artifacts volume
  # receives the `shot` action's files.
  "${POD[@]}" run -d --pod "$LIVE_POD" --name "$CHROMIUM_NAME" \
    -e CDP_PORT="$CDP_CONTAINER_PORT" \
    -e SPA_URL="http://127.0.0.1:${SPA_CONTAINER_PORT}/" \
    -e ARTIFACTS_DIR=/artifacts/interactive \
    -e FIXTURE_TX=/fixtures/tx-decode/signed-mainnet.json \
    -v "$REPO_DIR/demo/fixtures:/fixtures:ro" \
    -v "$SCRIPT_DIR/driver/target/debug:$DRIVER_MOUNT:ro" \
    -v "$ARTIFACTS:/artifacts/interactive" \
    anvil-e2e-chromium >/dev/null

  # Readiness: poll real content (the published proxy accepts TCP
  # before the backend listens), then the CDP endpoint from inside.
  spa_up=0
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:${HOST_SPA_PORT}/index.html" >/dev/null 2>&1; then
      spa_up=1; break
    fi
    sleep 1
  done
  [ "$spa_up" = 1 ] || { "${POD[@]}" pod rm -f "$LIVE_POD" >/dev/null 2>&1 || true; fail "SPA endpoint never came up on :${HOST_SPA_PORT}"; }
  cdp_up=0
  for _ in $(seq 1 60); do
    if "${POD[@]}" exec "$CHROMIUM_NAME" curl -fsS "http://127.0.0.1:${CDP_CONTAINER_PORT}/json/version" >/dev/null 2>&1; then
      cdp_up=1; break
    fi
    sleep 1
  done
  [ "$cdp_up" = 1 ] || { "${POD[@]}" pod rm -f "$LIVE_POD" >/dev/null 2>&1 || true; fail "CDP endpoint never came up on the chromium container's loopback :${CDP_CONTAINER_PORT}"; }
  echo "verify-browser: up — SPA http://127.0.0.1:${HOST_SPA_PORT}/ (host and pod), CDP on the chromium container's loopback only, artifacts in demo/e2e/artifacts/interactive/"
}

stop() {
  "${POD[@]}" pod rm -f "$LIVE_POD" >/dev/null 2>&1 || true
  echo "verify-browser: live stack stopped"
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  "") usage >&2; exit 2 ;;
  # Any other argument: a `tool` action, forwarded to the driver
  # inside the chromium container (one shot, its exit code is ours).
  *) exec "${POD[@]}" exec "$CHROMIUM_NAME" "$DRIVER_MOUNT/anvil-e2e-driver" tool "$@" ;;
esac
