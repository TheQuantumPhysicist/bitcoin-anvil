# regtest integration harness

The T4 regtest harness: drives one fresh Bitcoin Core regtest node in a
podman container through the end-to-end scenario with the real `anvil`
binary, capturing every step as artifacts. What it proves and where it
stops is specified in docs/TEST_PLAN.md (section 9); the replay evidence
it produced is recorded in docs/CHAIN_PROFILES.md.

## Run

```sh
./demo/regtest/run-regtest.sh            # artifacts -> demo/regtest/artifacts-<runid>/
./demo/regtest/run-regtest.sh /tmp/dir   # artifacts -> /tmp/dir/artifacts-<runid>/
```

- Requires: podman reachable at the user socket
  (`ANVIL_REGTEST_PODMAN_URL` overrides the default
  `unix:///run/user/501/podman/podman.sock`), and the bitcoind image
  `docker.io/bitcoin/bitcoin:latest` already pulled. The script NEVER
  pulls the image: if it is missing it reports and stops (exit 2).
- Builds the binary first (`cargo build --locked -p anvil-cli`).
- No sudo, no external network: the only network touched is the local
  container on loopback.
- Exit 0: every assertion held. Exit 1: an assertion failed (the artifact
  dir names the failing step). Artifacts stay on disk either way.

## Scenario (one run)

1. Fresh container (unique name), RPC port read back from podman,
   readiness by PROBING getblockchaininfo (never a bare TCP connect).
2. 101 blocks mined to the pinned TEST-ONLY key's regtest address
   (derived in-run via `anvil key inspect`; the key is on stdin, and is
   sha256("bitcoin-anvil regtest harness TEST-ONLY key v1"), never real
   funds).
3. `anvil rpc utxos` sees the mined UTXO (exact 50 BTC subsidy).
4. TX_A built via `anvil tx edit` (add-output, add-input, RBF-signaling
   sequence), signed through Core's wallet-less signer, dry-run broadcast
   shows the FULL summary offline, `--yes` sends it, the node's mempool
   holds it at the exact fee.
5. TX_B: SAME input, different fee. `anvil tx rbf-check` predicts
   allowed/rejected in both directions BEFORE the node acts; the node's
   real replacement (TX_B evicts TX_A) matches the prediction.
6. `anvil tx replay-check` on the conflicting pair: replayable_pair.
7. Mine; `anvil rpc utxos` shows the confirmation count move 1 -> 2.
8. The mark round: an unmarked spend and a marked spend (80-byte
   OP_RETURN payload) ride the SAME mempool and confirm in ONE block.
9. The canonical 81-byte mark (`--default-mark`): accepted and confirmed
   by the pinned node (Core 32.1's relaxed OP_RETURN policy; subversion
   recorded per run). The recipe's NonstandardOpReturnPayload warning
   must be read against the node version, not against history.
10. `anvil rpc fee`: the typed Insufficient refusal on a statistic-free
    node (the sane answer).

## Artifacts

`artifacts-<runid>/`: `run.log` (step exit codes + assertion trail),
`manifest.json` (runid, image, node subversion), one `.out`/`.err` pair
per `anvil` step (human stdout, JSON stderr), one raw `.json` per node
RPC reply. The dir is gitignored (`demo/regtest/artifacts-*`).

## Known boundaries (read before trusting a green run)

- regtest is NOT mainnet: nothing here proves mainnet fees, policy, or
  the XBT chain's rules. See docs/TEST_PLAN.md section 9's honest
  boundary.
- `anvil rpc broadcast --yes` exits 3 on a SUCCESSFUL send (the typed
  client parses Core's txid reply as null). The harness asserts the
  node's mempool truth instead; the defect is reported upstream.
