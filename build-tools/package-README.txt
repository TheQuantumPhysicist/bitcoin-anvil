Anvil UI - Bitcoin Anvil's wasm web app
=======================================

What this is

  A prebuilt, offline copy of the Anvil UI: the static site in dist/
  (index.html plus the wasm engine) and serve.py, a tiny static file
  server. No backend, no install.

Run it

  1. Open a terminal in this folder.
  2. python3 serve.py
     (default port 8000; pass another as an argument, e.g.
     python3 serve.py 9000)
  3. Open http://127.0.0.1:8000 in your browser.

Why a server is required

  The page's wasm needs the Cross-Origin-Opener-Policy and
  Cross-Origin-Embedder-Policy headers: the engine shares memory with
  web workers, which the browser only permits on cross-origin-isolated
  pages. serve.py sends those headers. Opening index.html directly
  from file:// will NOT work.

Honesty statement

  Everything computes locally in your browser. The app makes no
  network requests on its own; the only fetches are explorer lookups
  you trigger explicitly by clicking Fetch on the Create/Edit page.

Security note

  An old browser cache serves an old app. If you opened a previous
  Anvil UI build on the same origin, hard-refresh (Ctrl+Shift+R) or
  clear that origin's cache. Trust the bundle you built: SHA256SUMS
  lists the contents of this package.
