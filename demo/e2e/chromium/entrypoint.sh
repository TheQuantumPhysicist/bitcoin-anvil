#!/bin/bash
# Entrypoint for the anvil-ui e2e chromium container, the FerroFolio
# way: Chromium comes from this image, the CDP endpoint stays on the
# container loopback (Chrome binds DevTools to loopback only; a
# published port can never reach it), and the DRIVER runs in this same
# container over loopback when it is mounted at /driver.
#
# Without a mounted driver the container just serves the CDP endpoint.
set -euo pipefail

CDP_PORT="${CDP_PORT:-9222}"

# - --no-sandbox: the rootless container grants no user-namespace sandbox.
# - --disable-dev-shm-usage: the container's default /dev/shm is tiny and
#   crashes the renderer; back shared memory with /tmp instead.
# - --remote-allow-origins=*: Chrome >=111 rejects a DevTools WebSocket
#   whose Origin it does not recognize, and the driver dials a rewritten
#   authority.
CHROMIUM_ARGS=(
  --headless=new
  --no-sandbox
  --disable-gpu
  --disable-dev-shm-usage
  '--remote-allow-origins=*'
  --remote-debugging-address=127.0.0.1
  --remote-debugging-port="$CDP_PORT"
  about:blank
)

# A compose-network origin (http://httpd:8080) is NOT a secure
# context: the browser's loopback exception names only
# localhost/127.x/[::1], and the page's UA-CH, camera, and clipboard
# APIs die without one. Chromium's dev flag marks the exact origin
# secure; the loopback origins (the default SPA_URL) need nothing.
case "${SPA_URL:-}" in
  http://localhost:*|http://127.0.0.1:*|http://\[::1\]:*) ;;
  http://*) CHROMIUM_ARGS+=("--unsafely-treat-insecure-origin-as-secure=$SPA_URL") ;;
esac

if [ ! -x /driver/anvil-e2e-driver ]; then
  exec chromium "${CHROMIUM_ARGS[@]}"
fi

# Driver mode: chromium in the background, endpoint readiness gate, then
# the driver's exit code is this container's exit code.
chromium "${CHROMIUM_ARGS[@]}" &
chromium_pid=$!
trap 'kill "$chromium_pid" 2>/dev/null || true' EXIT

ready=0
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${CDP_PORT}/json/version" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "chromium-entrypoint: CDP endpoint never came up on :${CDP_PORT}" >&2
  exit 1
fi

exec /driver/anvil-e2e-driver \
  --cdp-url "http://127.0.0.1:${CDP_PORT}" \
  --spa-url "${SPA_URL:-http://127.0.0.1:8080/}" \
  --artifacts-dir "${ARTIFACTS_DIR:-/artifacts}" \
  --fixture-tx "${FIXTURE_TX:-/fixtures/signed-mainnet.json}" \
  --fixture-qr "${FIXTURE_QR:-/fixtures-qr/seed-qr-words-12.png}" \
  --fixture-qr-control "${FIXTURE_QR_CONTROL:-/fixtures-qr/no-qr-control.png}"
