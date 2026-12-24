# VERIFY-BROWSER: driving the live anvil-ui from bash

For agents: one long-running headless Chromium + SPA server, driven one
action per command. The browser tab (state, history, localStorage)
persists across commands; each command is a fresh process that attaches
to the same tab.

```
demo/e2e/verify-browser.sh start                      # bring the stack up (idempotent)
demo/e2e/verify-browser.sh open http://127.0.0.1:5555/
demo/e2e/verify-browser.sh click '#nav-create-tx'
demo/e2e/verify-browser.sh fill '#tx-load-hex' '<tx hex>'
demo/e2e/verify-browser.sh shot evidence              # -> demo/e2e/artifacts/interactive/evidence.png
demo/e2e/verify-browser.sh stop                       # tear it down
```

Anything that is not `start`/`stop` is forwarded to
`podman exec anvil-e2e-live-chromium anvil-e2e-driver tool ...` inside
the chromium container (CDP stays on the container loopback; the app is
served at http://127.0.0.1:5555 from both the host and inside the pod).

## Actions

| action | example |
|---|---|
| `open URL` | `verify-browser.sh open http://127.0.0.1:5555/` |
| `click SEL` | `verify-browser.sh click '#tx-load-button'` |
| `fill SEL V` | `verify-browser.sh fill '#tx-load-hex' '0200…'` (sets value + fires bubbling `input`+`change`) |
| `select SEL V` | `verify-browser.sh select '#chain-profile' Testnet3` (matches option value OR visible text) |
| `text` | `verify-browser.sh text` (page's visible text) |
| `eval JS` | `verify-browser.sh eval 'document.getElementById("tx-load-note").textContent'` (JSON-quoted result) |
| `shot NAME` | `verify-browser.sh shot evidence` (full-page png into the artifacts dir; `.png` appended, path printed) |
| `reset` | `verify-browser.sh reset` (clears localStorage + reloads — a clean start) |

Selectors are CSS (`#id` works everywhere). Every action that touches
an element retries bounded while the wasm boots.

## Boot patience

**The wasm boots async: after `open`, wait until `text` shows
"Open Wallet"** (e.g. loop `verify-browser.sh text | grep -q "Open
Wallet"` up to ~2 min on the first boot; later boots are seconds).
Pages render statically; behavior and persisted state appear as the
wasm comes up.

## Where things live

- Header: `#chain-profile` (values `Mainnet`, `Testnet3`, `Testnet4`,
  `Signet`, `Regtest`, `Xbt`). Note: switching the profile clears the
  working draft by design.
- Nav: `#nav-open-wallet`, `#nav-new-address`, `#nav-multisig`,
  `#nav-create-tx`, `#nav-verify`, `#nav-sign`, `#nav-broadcast`,
  `#nav-analysis`, `#nav-trace`, `#nav-psbt`, `#nav-saved-data`.
- Each page's primary button is `#<page>-action`, its result panel
  `#<page>-result` (e.g. `#verify-action` / `#verify-result`).
- Create/Edit Transaction (nav `#nav-create-tx`):
  - Load leg: `#tx-load-hex` (textarea) + `#tx-load-button`; the
    loader's note is `#tx-load-note`.
  - Fill bar: `#tx-fill-bar` (the expandable bar under the Inputs
    heading; a native button with `aria-expanded`/`aria-controls`
    naming `#tx-fill-panel`; message `#tx-fill-bar-message`, count
    `#tx-fill-bar-count`, glyph `#tx-fill-bar-glyph`). With no
    transaction loaded the informational twin `#tx-fill-bar-static`
    shows instead ("No transaction loaded", non-interactive). The
    bar opens `#tx-fill-panel`; paste path is `#tx-fill-parents` +
    `#tx-fill-button`, fetch path `#tx-fill-endpoint` +
    `#tx-fetch-button`; the outcome lands in `#tx-fill-verdict`.
  - Rows: inputs render into `#tx-input-rows`, outputs into
    `#tx-output-rows` as `.row-grid` divs (no ids; use `eval` with
    `document.querySelectorAll('#tx-input-rows .row-grid')[i]` and the
    row's `input`/`select` controls in DOM order). `#tx-add-input` /
    `#tx-add-output` append rows; `#tx-version` / `#tx-locktime` sit
    below.
- IDs are stable; when in doubt read
  `client/anvil-ui/index.html` — every control ships in the markup.

## Fixtures

The driver's committed hex constants (drive.rs `PARENT` / `CHILD`)
are the honest pair for the fill leg: load CHILD, paste PARENT, and the
verdict reads "1 input updated this time. 1 of 2 inputs complete."
(PARENT's input spends an all-ones outpoint, so pasting PARENT onto
PARENT correctly reports "Nothing matched".)

## Artifacts

`shot` writes into the shared volume mapped to
`demo/e2e/artifacts/interactive/` on the host (the printed path
`/artifacts/interactive/<name>.png` is the container's view of it).

## Stack notes

- `start` reuses a healthy stack; anything stale/partial is replaced.
  It never touches run-e2e.sh's own pod (`anvil-e2e`, OS-assigned
  ports), and vice versa.
- `stop` removes the live pod; the next `start` rebuilds it in
  seconds. The SPA content must already be built at
  `client/anvil-ui/dist` (`trunk build --release`); the driver binary
  builds on demand.
