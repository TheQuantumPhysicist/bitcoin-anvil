# demo/e2e: browser-driven end-to-end proof of the anvil-ui web build

Drives the built anvil-ui web app (static HTML + Rust wasm, D-1-1) in a
real Chromium that runs INSIDE a podman container, per the FerroFolio
technique: the driver never launches a browser; it connects over CDP to
the published loopback port.

## Layout

- `chromium/`: the headless-Chromium image (Debian's `chromium`
  package). Its CDP endpoint binds the container network and the pod
  publishes it to the host loopback only.
- `driver/`: the chromiumoxide harness (own cargo workspace): load,
  the ten-page desktop and mobile screenshot sweeps, decode, dust,
  wallet open, broadcast honesty, row symmetry, stale-result
  invalidation, and the PSBT stage chain; a screenshot per surface
  into `artifacts/<run-id>/`.
- `artifacts/<run-id>/`: run evidence (screenshots + `run.log`), not
  tracked; the regtest harness's `artifacts-<runid>/` precedent.

## Run

```
./run-e2e.sh
```

The script: builds the chromium image (once), creates the pod (CDP + SPA
ports published to host loopback, host ports OS-assigned), serves the
built app, waits for both endpoints, runs the driver, tears the pod
down. Exit 0 = every surface's verdict rendered (one `[ok]` line per
surface in the log).

## Rebuilding the app

The app is the trunk build of `client/anvil-ui` (`trunk build --release`
from that directory); the e2e consumes its `dist/` output, served with
the cross-origin isolation headers the wasm bridge's worker pool
requires (the e2e image's patched httpd.conf).
