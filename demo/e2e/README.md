# demo/e2e: browser-driven end-to-end proof of the anvil-ui web build

Drives the built Flutter web app (bridge included, wasm) in a real
Chromium that runs INSIDE a podman container, per the FerroFolio
technique: the driver never launches a browser; it connects over CDP to
the published loopback port.

## Layout

- `chromium/`: the headless-Chromium image (Debian's `chromium`
  package). Its CDP endpoint binds the container network and the pod
  publishes it to the host loopback only.
- `driver/`: the chromiumoxide harness (own cargo workspace): load,
  decode, dust, compare, probe; a screenshot per surface into
  `artifacts/<run-id>/`.
- `artifacts/<run-id>/`: run evidence (screenshots + `run.log`), not
  tracked; the regtest harness's `artifacts-<runid>/` precedent.
- `app-build/`: the `flutter build web` output copied out of the build
  container, served to Chromium; not tracked.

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

The app is built INSIDE the pinned amd64 toolchain container
(`client/build-tools/flutter-container/`); see that directory's README.
The e2e consumes `client/anvil-ui/build/web/` (or a copy under
`app-build/`).
