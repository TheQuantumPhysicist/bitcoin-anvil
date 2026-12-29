# Build tools

Small helpers around the built UI. Nothing here is part of the wasm
app; each tool is standalone (shell or Python 3 stdlib only).

## make-standalone.py

Builds the single-file distribution: reads a trunk `dist/`, inlines
the stylesheet, the wasm-bindgen loader (rewritten to a classic
script with no imports or top-level await), and the wasm itself as
one base64 literal, then verifies the result carries no external
references. The output boots from a plain double-click on a file
origin, which is what the site's "Download this tool" tab serves.

## apache-conf.sh

Patches the stock httpd.conf for Anvil (the port, the wasm MIME
type, the two isolation headers). ONE derivation shared by every
runtime image so the containers' config can never drift.
