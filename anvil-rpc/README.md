# anvil-rpc

Optional Bitcoin Core RPC client for Bitcoin Anvil: one typed JSON-RPC call
per explicit user action, over a hand-rolled HTTP/1.1 transport on std TCP.
The `anvil` CLI (anvil-cli) exposes it as `anvil rpc check|utxos|fee|broadcast`.

Library-only: there is no binary here.

## What it does

- `Client::call(method, params)` opens one TCP connection, sends one
  JSON-RPC request (Core's "1.0" dialect, positional params, fixed id), and
  parses the reply into a typed result. No connection pooling, no retries,
  no background traffic of any kind.
- Typed methods (methods.rs): `getblockchaininfo`, `getrawtransaction`
  (verbose), `gettxout`, `getmempoolentry`, `estimatesmartfee`,
  `sendrawtransaction` -- the last one is THE broadcasting path of the whole
  product and is reachable only from the CLI's `--yes`-gated command.
- `expected_chain_name(profile)` is the profile-vs-node sanity anchor: the
  chain name Core reports (`main`, `test`, `testnet4`, `signet`, `regtest`)
  against the selected profile.

## What it never does

- It never connects on its own: every call is explicit user action (spec
  section 16).
- It never retries: a failed call surfaces its typed error. A silent retry
  would re-send a broadcast the user confirmed exactly once.
- It never speaks TLS: the assumption is the user's own node over loopback
  or a user-controlled private transport (VPN/Tor). A remote plaintext RPC
  would put credentials on the wire; tunneling is the user's decision.
- It never echoes auth material: no Display on the credential types, a
  redacted Debug, no credential field in any error variant.
- It never constructs a float from a money value: Core's decimal amount
  tokens are borrowed verbatim (`serde_json::RawValue`) and parsed into
  integer satoshis with integer arithmetic. Amount-shaped fields never use
  derived `Deserialize` (bitcoin's own `Amount` deserializes as a float).

## Transport boundary (documented on purpose)

- HTTP/1.1, Content-Length framing ONLY. A chunked reply is a typed refusal
  (`TransportError::ChunkedUnsupported`): Bitcoin Core answers with
  Content-Length, so chunked means the peer is not the configured node.
- Response caps: head 64 KiB, declared body 64 MiB -- a hostile node cannot
  drive an unbounded allocation (threat model, adversarial input).
- One shared deadline (the config's `timeout_seconds`, default 10) bounds
  connect and the whole exchange, counted from the call.
- Non-auth statuses are honored for their JSON-RPC error bodies (Core maps
  RPC errors onto 400/404/500); a non-200 status without a parseable error
  body is a typed `HttpStatus`.
- HTTP statuses 401/403 are the typed auth refusal; the message names the
  status and never the credentials.

## Auth

- Cookie file (Core's default): the config names the path of the node's
  `<datadir>/<chain>/.cookie`; the client reads it per request, so a node
  restart's cookie rotation is followed. Malformed cookie content is
  refused without echoing it.
- User/pass: the CALLER supplies the pair -- the CLI reads two lines from
  standard input (user name, then password; a password may contain colons).
  There is no argv or environment form anywhere in the stack: argv leaks
  via shell history and /proc cmdline (spec section 18).

## Config file (JSON)

```json
{
  "host": "127.0.0.1",
  "port": 18443,
  "timeout_seconds": 10,
  "auth": { "mode": "cookie-file", "path": "/home/user/.bitcoin/regtest/.cookie" }
}
```

- `port` omitted: the profile's Core default RPC port (8332 mainnet, 18332
  testnet3, 48332 testnet4, 38332 signet, 18443 regtest).
- `timeout_seconds` omitted: 10.
- `auth` alternatives: `{"mode": "cookie-file", "path": "..."}` or
  `{"mode": "user-pass-stdin"}`. No credential value ever appears in the
  file. Unknown keys are refused.

## Public API surface (for the CLI wiring)

```rust
Client::new(host, port, auth, timeout) -> Client
client.call::<P, T>(method, params) -> Result<Option<T>, RpcError>
anvil_rpc::get_blockchain_info(&client) -> Result<BlockchainInfo, RpcError>
anvil_rpc::get_raw_transaction_verbose(&client, txid) -> Result<RawTransactionVerbose, RpcError>
anvil_rpc::get_tx_out(&client, txid, vout) -> Result<Option<TxOutInfo>, RpcError>
anvil_rpc::get_mempool_entry(&client, txid) -> Result<MempoolEntry, RpcError>
anvil_rpc::estimate_smart_fee(&client, conf_target) -> Result<SmartFeeEstimate, RpcError>
anvil_rpc::send_raw_transaction(&client, raw_tx_hex) -> Result<Txid, RpcError>
anvil_rpc::expected_chain_name(profile) -> &'static str
Auth::CookieFile(path) | Auth::Credentials(UsernamePassword::new(user, pass))
Config::from_json_str(text) -> Result<Config, ConfigError>  // + effective_port(profile), timeout()
```

- `RpcError`: Transport(TransportError) / Cookie(CookieError) / Auth{status}
  / Rpc{code, message} (the node's JSON-RPC refusal) / Parse(ParseError)
  (strict-parse failures). Suggested CLI exit codes: transport socket
  I/O and deadline = 4; everything else (framing violations, statuses,
  cookie files, auth rejections, RPC refusals, parse failures) = 3.
- `send_raw_transaction` returns the node-echoed txid parsed as a typed
  `Txid` (64 hex chars: the complete shape of a txid, nothing more is
  parseable); a null success result is refused.
- `MempoolEntry.bip125_replaceable` is `Option<Replaceable>`: Core 32
  removed `bip125-replaceable` from `getmempoolentry` replies; absence
  is analyzed, never guessed (RBF signaling comes from the transaction's
  own sequence values, not the mempool entry).
- Strictness line: the JSON-RPC envelope denies unknown fields (fixed
  protocol shape); Core result objects tolerate unknown fields (Core adds
  fields in minor releases) with every consumed field strictly typed. A
  success envelope with a null result is `None` where the method allows it
  and a typed `UnexpectedNullResult` where it does not.

## Tests

- `cargo nextest run -p anvil-rpc` (unit + scripted-mock tests, hermetic).
- Live bitcoind test, gated: `ANVIL_RPC_LIVE_BITCOIND=1 cargo nextest run
  -p anvil-rpc live_bitcoind --success-output final`. It starts
  `docker.io/bitcoin/bitcoin:latest` in podman on regtest with a mounted
  data dir, calls getblockchaininfo through the cookie file, asserts the
  chain name matches the regtest profile, and asserts the typed refusal of
  a garbage sendrawtransaction.
- Regtest harness test, gated: `ANVIL_REGTEST_HARNESS=1 cargo nextest run
  -p anvil-rpc regtest_harness --timeout 600`. It executes
  `demo/regtest/run-regtest.sh` (the T4 harness driver; the script builds
  the binary, runs the container, and captures artifacts) and re-asserts
  the scenario's core results from those artifacts. The full scenario and
  its honest boundaries are documented in `demo/regtest/README.md` and
  docs/TEST_PLAN.md section 9.

The host podman CLI fails at "creating events dirs: /run/user/501/libpod/
tmp/events permission denied". The working invocation routes every podman
command through the user's system-service socket, which bypasses the local
runtime dir entirely:

```sh
podman --url unix:///run/user/501/podman/podman.sock run -d \
  --name anvil-rpc-live-bitcoind -v /tmp/rpc-data:/data -p 127.0.0.1::18443 \
  docker.io/bitcoin/bitcoin:latest \
  bitcoind -regtest -datadir=/data -listen=1 -listenonion=0 -printtoconsole
podman --url unix:///run/user/501/podman/podman.sock port anvil-rpc-live-bitcoind 18443
```

The image needs a one-time pull (docker.io/bitcoin/bitcoin). The port is
assigned by podman (`-p 127.0.0.1::18443`, empty host port) and read back
with `podman port`; readiness is checked by CALLING getblockchaininfo,
because the rootless port proxy accepts TCP before the container's backend
is listening and then resets those connections mid-call.

Dependencies: anvil-chain (profile + default port), bitcoin (Amount, Txid,
base64 for Basic auth), serde/serde_json (raw_value for the exact decimal
tokens), strum (phase display), thiserror; dev: rstest, randomness. The
HTTP client is hand-rolled std TCP: no network crate exists in the lock
(the root no-network regression test enforces this).
