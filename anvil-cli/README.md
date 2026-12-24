# anvil-cli

`anvil` is the command-line face of Bitcoin Anvil: decode, inspect, build,
edit, sign, and (deliberately, with gates) broadcast Bitcoin transactions and
PSBTs offline, on the same engine seam the browser UI uses.

It is the batch/automation counterpart of the wasm UI; the browser performs
its own network actions, so this binary adds only the Electrum fetch, the
node RPC, and the regtest/e2e harness entry points.

Run: `cargo run --bin anvil -- --help` (no configuration files; network
commands take their node address and credentials as flags or stdin).

Output: human-readable verdicts on stdout, machine JSON under `--json`,
exit code 0 on success, 4 on refused work, 3 on transport failure.
