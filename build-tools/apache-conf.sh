#!/bin/sh
# Patches the stock httpd.conf for Anvil, in place: the unprivileged
# port, the wasm type, and the two isolation headers the wasm engine
# requires (SharedArrayBuffer only exists when the page is
# crossOriginIsolated). ONE derivation, used by both the Containerfile
# and package-ui.sh so the copy's config can never drift.
#   usage: apache-conf.sh /path/to/httpd.conf
set -eu

CONF="$1"
sed -i 's/^Listen 80$/Listen 8080/' "$CONF"

cat >> "$CONF" <<'EOF'

# --- Anvil additions -------------------------------------------------
# The wasm streaming compile needs the exact type; the engine's
# worker pool needs crossOriginIsolated (COOP + COEP).
AddType application/wasm .wasm
Header always set Cross-Origin-Opener-Policy "same-origin"
Header always set Cross-Origin-Embedder-Policy "require-corp"
EOF
