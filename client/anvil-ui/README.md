# anvil-ui

The static web UI: ten HTML capability pages whose parsing, money math,
and verdicts all run in the `anvil-wasm` Rust engine export (DESIGN.md
D-1-1/D-1-2); the browser never evaluates product logic in JavaScript.

Build (produces `dist/`, served by any static file server, e.g.
`../../demo/e2e/spa-server.py`):

    trunk build --release

Open `dist/index.html` through that server; no network, no backend.

The page copy is the ten design cards; the DOM wiring lives in
`src/pages/`, the report renderer in `src/report_view.rs`, the engine
seam in `../anvil-wasm`.
