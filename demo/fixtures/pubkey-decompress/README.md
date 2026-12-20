Captured Coinbin behavior fixtures: pubkey-decompress.

Re-capture (node v26.15.1): PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/capture.js --write --only pubkey-decompress
Drift check (all capabilities): PATH="/home/samer/pi-env/runtime/node/bin:$PATH" node demo/fixtures/run.js

Substrate: ../coinbin/ verbatim from Coinbin commit cda4559 (MIT).
Expected values are Coinbin's own outputs, captured as-is; see ../README.md.
