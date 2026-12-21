# anvil-e2e-driver

Drives the built anvil-ui web app end to end over the Chrome DevTools
Protocol (`chromiumoxide`). It is the dev-only harness of the demo/e2e
flow (own workspace, per the two-binary rule).

It NEVER launches a browser: it connects to the CDP endpoint of a
Chromium that runs inside a podman container (`demo/e2e/chromium/`),
reached over a host-loopback published port. The app is a plain DOM
document (static HTML + Rust wasm), so the driver speaks to it the way
a user does: set field values, dispatch real input events, click the
primary buttons, and assert on the rendered inspection reports' text,
the page state machines' actions, and the row groups' geometry.

## Run

After `run-e2e.sh` from `demo/e2e/` (it starts the containers and calls
this driver), or manually:

```
cargo run -p anvil-e2e-driver -- \
  --cdp-url http://127.0.0.1:<published-cdp-port> \
  --spa-url http://127.0.0.1:<published-spa-port>/ \
  --artifacts-dir ../artifacts/<run-id> \
  --fixture-tx ../../../fixtures/tx-decode/signed-mainnet.json
```

- `--cdp-url`: `ws://` used verbatim; `http(s)://` resolved through
  `/json/version` (the reported `webSocketDebuggerUrl` is rewritten to
  the endpoint's authority).
- `--fixture-tx`: committed decode fixture; only `input.tx_hex` is read.
- Artifacts: one screenshot per driven surface
  (`01-loaded.png`, the ten-page desktop sweep `02..11-desktop-*.png`,
  the driven legs `12..27-*.png`, the ten-page mobile sweep
  `02..11-mobile-*.png`, `28-mobile-row-remove.png`) plus the runner's
  stdout log.

Exit 0 with one `[ok]` line per surface = the e2e passed. Any failure
exits non-zero printing the failing step and the captured app text.
