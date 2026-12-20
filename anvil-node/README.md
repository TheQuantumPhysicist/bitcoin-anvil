# anvil-node

Node reachability probe for Bitcoin Anvil: one explicit TCP connection to
one caller-named Bitcoin node, one P2P protocol v1 handshake, one report,
then a clean close. This is the "checking network identity" operation of the
product spec (section 16).

Library-only: there is no binary here. The `anvil` CLI (anvil-cli) gains the
`node probe <HOST:PORT> --profile NAME [--timeout SECS]` command in its own
change, over the public API below.

## What the probe does

- Resolves `host:port`, opens one TCP connection, and runs the P2P v1
  handshake: our `version` (protocol 70016, zero services, OS-entropy nonce,
  user agent `/anvil-node:<version>/`, start height 0, relay false), the
  peer's `version`, our `verack`, the peer's `verack`.
- Then it drains briefly (500 ms / 16 frames) for optional post-handshake
  messages: `wtxidrelay` (BIP 339), `sendaddrv2`, `ping` (answered with
  `pong`).
- Reports: reachable yes/no, connect latency, negotiated protocol version,
  peer user agent, services bitmask decoded to named flags, peer start
  height, relay flag, and the network magic of the requested chain profile.

## What the probe never does

- It never sends anything beyond the handshake set: our `version`, our
  `verack`, and `pong` replies to pings.
- It never announces, requests, fetches, or broadcasts transactions.
- It never connects on its own: the only network action is the `probe`
  call, made on explicit user action. The probe connects wherever the user
  points it (regtest probing is exactly how we test).
- It never interprets unknown message payloads: unknown command frames are
  read under the length cap and skipped; their bytes are data, never code.
- It never sends secrets: nothing secret exists on this path.

## Public API surface (for the CLI wiring)

```rust
anvil_node::probe(host: &str, port: u16, profile: ChainProfile, timeout: Duration)
    -> Result<ProbeReport, ProbeError>
```

- `ProbeReport` { host, port, magic, outcome }, where `outcome` is
  `ProbeOutcome::Unreachable(UnreachableCause)` (HostUnresolved / TimedOut /
  Io) or `ProbeOutcome::Handshaked(SessionReport)`.
- `SessionReport` { connect_latency, peer: PeerInfo, wtxidrelay,
  sendaddrv2, ping_received }; `PeerInfo` { protocol_version, services,
  user_agent, start_height, relay }, with `services_named()` (decoded flag
  names) and `user_agent_display()` (control characters escaped before any
  terminal renders them).
- Errors (`ProbeError`): `Wire(WireError)` for malformed peer data (magic
  mismatch, bad command name, over-cap payload length, checksum mismatch,
  noncanonical compact size, over-cap/non-UTF-8 user agent, trailing
  bytes), `Io`, `Timeout` (phase-named), `PeerClosed`, `Protocol`
  (verack-before-version, duplicate version, frame flood). Suggested CLI
  exit codes, consistent with anvil-cli: 0 for both verdicts, 3 for
  `ProbeError`, 2 for usage (clap), 4 for local stdout I/O.
- `timeout` is one shared deadline for connect and every read/write,
  counted from the call. Name resolution happens first and is not bounded
  by it (std name resolution has no timeout); pass an IP literal for an
  exact budget.

## Handshake diagram

```
probe()                     peer (bitcoind)
  |---- version ------------->|  (70016, services 0, nonce, UA, height 0, relay false)
  |<--- version --------------|
  |---- verack --------------->|
  |<--- verack ----------------|  handshake complete
  |<--- wtxidrelay ------------|  \
  |<--- sendaddrv2 ------------|   drain window (500 ms / 16 frames)
  |<--- ping ------------------|   each ping answered with pong
  |---- pong ----------------->|  /
  |  close (drop)              |
```

Wire rules: 24-byte header (magic, 12-byte command, u32 length, 4-byte
checksum); checksum = first four bytes of double-SHA256; payload length cap
4,000,000 bytes (Core's MAX_PROTOCOL_MESSAGE_LENGTH), checked before
allocation; user agent cap 256 bytes (Core's MAX_SUBVERSION_LENGTH);
compact sizes must be canonical (the workspace's one varint seam, reused
from anvil-core); magic bytes come from the chain profile (anvil-chain).

## BIP 324 (P2P v2 encrypted transport)

Not implemented. The probe speaks P2P v1 plaintext only. A v2-only peer
that refuses a plaintext transport will simply time out (a typed
`ProbeError::Timeout` naming the phase), never a crash or a false "node is
down" verdict beyond what the timeout honestly is. P2P v2 support is a
future evaluation; nothing here precludes it.

## Tests

- `cargo nextest run -p anvil-node` (unit + scripted-peer tests, hermetic).
- Live bitcoind test, gated: `ANVIL_NODE_LIVE_BITCOIND=1 cargo nextest run
  -p anvil-node live_bitcoind --success-output final`. It starts
  `docker.io/bitcoin/bitcoin:latest` in podman on regtest, probes it, and
  asserts the user agent starts with `/Satoshi` and the height is >= 0.

The host podman CLI fails at "creating events dirs: /run/user/501/libpod/
tmp/events permission denied". The working invocation routes every podman
command through the user's system-service socket, which bypasses the local
runtime dir entirely:

Reachability note for other ports: this works for the P2P port because
`-listen=1` binds `0.0.0.0` inside the container. bitcoind's RPC port
binds loopback only, so a podman port mapping of 18443 stays unreachable
from the host (the proxy accepts TCP, then resets) unless the container
also gets `-rpcbind=0.0.0.0:18443 -rpcallowip=0.0.0.0/0`; the regtest
harness (`demo/regtest/run-regtest.sh`) runs exactly that variant.

```sh
podman --url unix:///run/user/501/podman/podman.sock run -d \
  --name anvil-node-live-bitcoind -p 127.0.0.1::18444 \
  docker.io/bitcoin/bitcoin:latest \
  bitcoind -regtest -listen=1 -listenonion=0 -printtoconsole
podman --url unix:///run/user/501/podman/podman.sock port anvil-node-live-bitcoind 18444
```

The image needs a one-time pull (docker.io/bitcoin/bitcoin). The port is
assigned by podman (`-p 127.0.0.1::18444`, empty host port) and read back
with `podman port`; readiness is checked by probing, because the rootless
port proxy accepts TCP before the container's backend is listening and then
resets those connections mid-handshake.

Dependencies: anvil-chain (profile + magic), anvil-core (raw cursor +
canonical varint), bitcoin (double-SHA256 checksums), thiserror, strum;
runtime randomness for the OS-entropy nonce; dev rstest.
