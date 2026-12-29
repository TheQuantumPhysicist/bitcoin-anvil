# anvil-ui

The static web UI: ten HTML capability pages whose parsing, money math,
and verdicts all run in the `anvil-wasm` Rust engine export (DESIGN.md
D-1-1/D-1-2); the browser never evaluates product logic in JavaScript.

Build (produces `dist/`, served by any static file server, e.g.
the `container/Containerfile` httpd image):

    trunk build --release

Open `dist/index.html` through that server; no network, no backend.

The page copy is the ten design cards; the DOM wiring lives in
`src/pages/`, the report renderer in `src/report_view.rs`, the engine
seam in `../anvil-wasm`.

D-1-4's CLI-first map, exceptions recorded (the full wasm-door parity
ledger lives with the project's tracking notes): the Broadcast page's
mempool.space lane (`mempool_broadcast_typed` /
`mempool_tip_probe_typed`) ships without a CLI counterpart -- the
user's explicit order; the endpoint is always user-named, and only an
HTTP 400 reads as the instance's own refusal. Every other page
capability calls the same engine path the CLI command uses.
