#!/usr/bin/env bash
# The regtest integration harness driver (docs/TEST_PLAN.md, section 8).
#
# Proves what the offline library tests cannot: real XBT-family chain
# behavior against a real Bitcoin Core node in a podman container.
# - starts ONE fresh regtest bitcoind (unique container name per run)
# - waits by PROBING getblockchaininfo, never by a bare TCP connect (the
#   rootless port proxy accepts TCP before the backend listens)
# - drives the end-to-end scenario with the real `anvil` binary
# - captures every step as artifacts under artifacts-<runid>/
#
# Offline contract: the ONLY network touched is the local podman container
# on loopback. The bitcoind image must already be pulled; if it is not,
# this script reports and stops rather than pulling silently.
#
# Usage: demo/regtest/run-regtest.sh [ARTIFACTS-PARENT-DIR]
# Env:
#   ANVIL_REGTEST_PODMAN_URL  podman system-service socket
#                             (default unix:///run/user/501/podman/podman.sock)
# Exit: 0 all assertions held; 1 an assertion failed; 2 the environment
#       (image, podman socket) is missing; artifacts stay on disk either way.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

PODMAN_URL="${ANVIL_REGTEST_PODMAN_URL:-unix:///run/user/501/podman/podman.sock}"
IMAGE="docker.io/bitcoin/bitcoin:latest"
NAME="anvil-regtest-harness-$(date -u +%Y%m%dT%H%M%SZ)-$$"
READY_BUDGET=120
RPC_CONTAINER_PORT=18443

# The pinned TEST-ONLY regtest key. Derived deterministically from
# sha256("bitcoin-anvil regtest harness TEST-ONLY key v1") as a regtest WIF
# (version byte 0xef, compressed). It never holds real funds and never
# leaves this machine; its regtest P2WPKH address is derived below via
# `anvil key inspect` (public material only, key on stdin, never argv).
TEST_WIF='cU7GSTnED4ApPP2TsjAbZDPXxavGQNqAhRxxPxH2kCgi11kfT4UJ'
RBF_SEQUENCE=4294967293   # 0xfffffffd: signals BIP 125 replaceability
EMPTY_TX_HEX='010000000001000000000000'
# The minimal serialization anvil-core parses into a 0-input 0-output
# transaction (version 1, empty input/output counters, zero locktime).
# Derived once by editing a 1-input/1-output template down to empty;
# add-output/add-input build the real transaction up from this base.

# The mark payload of the propagation round: exactly 80 bytes (the
# historical MAX_OP_RETURN_RELAY push-data limit of Bitcoin Core policy;
# Core 29+ relaxed it). ASCII tag zero-padded to a fixed length.
MARK_PAYLOAD_HEX=$(python3 -c "t=b'bitcoin-anvil regtest harness mark payload v1'; print((t + bytes(80))[:80].hex())")

podman() { command podman --url "$PODMAN_URL" "$@"; }

# --- environment checks (fail BEFORE touching anything) ---------------------

if ! command -v cargo >/dev/null 2>&1; then
    if [ -x "$HOME/.cargo/bin/cargo" ]; then
        PATH="$HOME/.cargo/bin:$PATH"
        export PATH
    fi
fi

if ! podman info >/dev/null 2>&1; then
    echo "FATAL: podman is not reachable at $PODMAN_URL" >&2
    exit 2
fi
if ! podman images --format '{{.Repository}}:{{.Tag}}' | grep -qx "$IMAGE"; then
    echo "FATAL: $IMAGE is not present locally; pull it manually first." >&2
    echo "       This harness never pulls images on its own (offline contract)." >&2
    exit 2
fi

# --- artifacts / run state ---------------------------------------------------

RUNID=$(date -u +%Y%m%dT%H%M%SZ)
ART_PARENT="${1:-$SCRIPT_DIR}"
ART_DIR="$ART_PARENT/artifacts-$RUNID"
mkdir -p "$ART_DIR"

RUN_TMP=$(mktemp -d /tmp/anvil-regtest-run.XXXXXX)
COOKIE_FILE="$RUN_TMP/node.cookie"
RPC_CONFIG="$RUN_TMP/rpc.json"
touch "$COOKIE_FILE" "$RPC_CONFIG"
chmod 600 "$COOKIE_FILE" "$RPC_CONFIG"

cleanup() {
    podman rm -f "$NAME" >/dev/null 2>&1 || true
    rm -rf "$RUN_TMP"
}
trap cleanup EXIT

: > "$ART_DIR/run.log"
log() { printf '%s\n' "$*" >> "$ART_DIR/run.log"; }

# run_step NAME cmd... : runs one harness step, capturing stdout/stderr as
# artifacts and the exit code in run.log (the command line is logged by
# NAME only; operands can carry key material). Never aborts on the
# command's own failure; the callers assert on the captured evidence.
run_step() {
    local name=$1
    shift
    local rc=0
    "$@" > "$ART_DIR/$name.out" 2> "$ART_DIR/$name.err" || rc=$?
    log "step $name: exit=$rc (command: $1)"
    return $rc
}

# node_rpc_raw STEP METHOD 'PARAMS-JSON' : one administrative node RPC call
# (mining, signing, mempool truth), reply kept verbatim as STEP.json.
# Credentials reach curl through a config on stdin (process substitution),
# never through argv.
node_rpc_raw() {
    local step=$1 method=$2 params=$3
    curl -s --max-time 10 -K <(printf 'user = "%s"\n' "$(cat "$COOKIE_FILE")") \
        -H 'content-type: text/plain;' \
        --data "{\"jsonrpc\":\"1.0\",\"id\":\"harness\",\"method\":\"$method\",\"params\":$params}" \
        "http://127.0.0.1:$RPC_PORT/" \
        > "$ART_DIR/$step.json" 2> "$ART_DIR/$step.curl.err"
    log "node rpc $step: $method"
}

# node_rpc wraps node_rpc_raw and refuses error replies.
node_rpc() {
    local step=$1 method=$2 params=$3
    node_rpc_raw "$step" "$method" "$params"
    if ! jq -e '.error == null' "$ART_DIR/$step.json" >/dev/null; then
        echo "FAIL: node RPC $method returned an error (step $step):" >&2
        cat "$ART_DIR/$step.json" >&2
        exit 1
    fi
}

# assert_jq FILE FILTER EXPECTED LABEL
assert_jq() {
    local file=$1 filter=$2 expected=$3 label=$4
    local got
    got=$(jq -re "$filter" "$file" 2>/dev/null) || {
        echo "FAIL [$label]: jq [$filter] could not read $file" >&2
        exit 1
    }
    if [ "$got" != "$expected" ]; then
        echo "FAIL [$label]: expected [$expected], got [$got]" >&2
        echo "       file: $file" >&2
        exit 1
    fi
    log "assert ok [$label]: $filter == $expected"
}

echo "regtest harness run $RUNID"
echo "  artifacts: $ART_DIR"

# --- phase 0: build the real binary -----------------------------------------

log "building anvil (cargo build --locked -p anvil-cli)"
cargo build --locked -p anvil-cli 2> "$ART_DIR/cargo-build.err"
ANVIL_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/anvil"
[ -x "$ANVIL_BIN" ] || { echo "FATAL: built binary not found at $ANVIL_BIN" >&2; exit 2; }

# --- phase 1: container, port, cookie, readiness -----------------------------

podman rm -f "$NAME" >/dev/null 2>&1 || true
run_step container-start podman run -d --name "$NAME" \
    -p "127.0.0.1::$RPC_CONTAINER_PORT" "$IMAGE" \
    bitcoind -regtest -listen=1 -listenonion=0 -printtoconsole \
    -rpcbind="0.0.0.0:$RPC_CONTAINER_PORT" -rpcallowip=0.0.0.0/0
grep -q '^[0-9a-f]\{64\}$' "$ART_DIR/container-start.out" \
    || { echo "FATAL: container did not start; see $ART_DIR/container-start.err" >&2; exit 2; }

# The podman-assigned host port, read back (never hand-picked).
RPC_PORT=""
for _ in $(seq 1 60); do
    RPC_PORT=$(podman port "$NAME" "$RPC_CONTAINER_PORT" 2>/dev/null | head -1 | sed 's/.*://' || true)
    [ -n "$RPC_PORT" ] && break
    sleep 1
done
[ -n "$RPC_PORT" ] || { echo "FATAL: container never reported its RPC port mapping" >&2; exit 2; }
log "mapped RPC port: $RPC_PORT"

# The cookie path is read from the container's own log (the image runs
# bitcoind as user `bitcoin`; the log line names the generated cookie).
COOKIE_PATH=""
for _ in $(seq 1 60); do
    COOKIE_PATH=$(podman logs "$NAME" 2>/dev/null \
        | grep -o 'Generated RPC authentication cookie .*' | awk '{print $5}' | tail -1 || true)
    [ -n "$COOKIE_PATH" ] && break
    sleep 1
done
[ -n "$COOKIE_PATH" ] || { echo "FATAL: cookie path never appeared in the container log" >&2; exit 2; }
podman exec "$NAME" cat "$COOKIE_PATH" > "$COOKIE_FILE"
[ -s "$COOKIE_FILE" ] || { echo "FATAL: cookie file is empty" >&2; exit 2; }

# Readiness BY PROBING: the rootless port proxy accepts TCP before the
# backend listens, so a connect proves nothing. Poll the typed RPC.
READY=no
for _ in $(seq 1 "$READY_BUDGET"); do
    if curl -sf --max-time 2 -K <(printf 'user = "%s"\n' "$(cat "$COOKIE_FILE")") \
        -H 'content-type: text/plain;' \
        --data '{"jsonrpc":"1.0","id":"probe","method":"getblockchaininfo","params":[]}' \
        "http://127.0.0.1:$RPC_PORT/" > "$RUN_TMP/probe.json" 2>/dev/null \
        && jq -e '.result.chain == "regtest"' "$RUN_TMP/probe.json" >/dev/null 2>&1; then
        READY=yes
        break
    fi
    sleep 1
done
[ "$READY" = yes ] || { echo "FATAL: node never answered getblockchaininfo" >&2; exit 2; }
cp "$RUN_TMP/probe.json" "$ART_DIR/node-ready.json"

# The RPC config the `anvil` invocations read (cookie PATH, never the secret).
printf '{"host": "127.0.0.1", "port": %s, "timeout_seconds": 10, "auth": {"mode": "cookie-file", "path": "%s"}}\n' \
    "$RPC_PORT" "$COOKIE_FILE" > "$RPC_CONFIG"

# --- phase 2: node sanity + deterministic funding -----------------------------

run_step rpc-check "$ANVIL_BIN" rpc check --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/rpc-check.err" '.chains_match' true "node chain matches the regtest profile"
assert_jq "$ART_DIR/rpc-check.err" '.chain_reported' regtest "node chain name"

# TEST_ADDR comes from the pinned key through the project's own WIF law
# (the same base58/bech32 vectors Coinbin's port pins).
printf '%s' "$TEST_WIF" | "$ANVIL_BIN" key inspect - --profile regtest --format json \
    > "$ART_DIR/key-inspect.out" 2> "$ART_DIR/key-inspect.err"
TEST_ADDR=$(jq -re '.addresses.p2wpkh' "$ART_DIR/key-inspect.out")
log "test address (derived): $TEST_ADDR"

node_rpc mine-101 generatetoaddress "[101, \"$TEST_ADDR\"]"
assert_jq "$ART_DIR/mine-101.json" '.result | length' 101 "101 blocks mined"

node_rpc node-info getnetworkinfo '[]'
NODE_SUBVER=$(jq -re '.result.subversion' "$ART_DIR/node-info.json")
log "node subversion: $NODE_SUBVER"

# Coinbase txid of a mined block: the only tx of the block.
coinbase_txid() {
    local height=$1
    local hash
    node_rpc "block-hash-$height" getblockhash "[$height]"
    hash=$(jq -re '.result' "$ART_DIR/block-hash-$height.json")
    node_rpc "block-$height" getblock "[\"$hash\", 1]"
    jq -re '.result.tx[0]' "$ART_DIR/block-$height.json"
}

CB1=$(coinbase_txid 1)
CB2=$(coinbase_txid 2)
CB3=$(coinbase_txid 3)
CB4=$(coinbase_txid 4)
log "coinbase txids: block1=$CB1 block2=$CB2 block3=$CB3 block4=$CB4"

# The anvil seam sees the mined UTXO: exact subsidy, mature, P2WPKH.
run_step utxos-initial "$ANVIL_BIN" rpc utxos "$CB1:0" --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/utxos-initial.err" '.utxos[0].state.status' unspent "initial UTXO unspent"
assert_jq "$ART_DIR/utxos-initial.err" '.utxos[0].state.amount_sats' 5000000000 "initial UTXO is the 50 BTC regtest subsidy"
assert_jq "$ART_DIR/utxos-initial.err" '.utxos[0].state.script_type' P2wpkh "initial UTXO script type"
CB_SPK=$(jq -re '.utxos[0].state.script_pubkey_hex' "$ART_DIR/utxos-initial.err")

# --- phase 3: scenario 1, spend the UTXO through the anvil seams --------------
# TX_A spends CB1:0 back to TEST_ADDR with fee 100000 sat (49.999 out).

build_tx() {
    local value_sats=$1 prev_txid=$2 label=$3
    local with_output with_input
    run_step "build-$label-addout" "$ANVIL_BIN" tx edit add-output \
        --tx "$EMPTY_TX_HEX" --profile regtest "$TEST_ADDR" "$value_sats" || return 1
    with_output=$(cat "$ART_DIR/build-$label-addout.out")
    run_step "build-$label-addin" "$ANVIL_BIN" tx edit add-input \
        --tx "$with_output" "$prev_txid" 0 "" "$RBF_SEQUENCE" || return 1
    with_input=$(cat "$ART_DIR/build-$label-addin.out")
    [ -n "$with_input" ] || { echo "FAIL [build-$label]: empty edit output" >&2; return 1; }
    printf '%s' "$with_input"
}

# sign_tx SIGNED-ART PREV-TXID : signs one unsigned tx with the pinned key
# through Core's wallet-less signer; the key reaches the node inside the
# RPC body, never argv, never a log line. Every prevout here is a 50 BTC
# coinbase paying TEST_ADDR, so one scriptPubKey and one amount cover all.
sign_tx() {
    local unsigned=$1 prev_txid=$2 step=$3
    local params signed
    params=$(jq -n --arg tx "$unsigned" --arg wif "$TEST_WIF" --arg txid "$prev_txid" \
        --arg spk "$CB_SPK" \
        '[$tx, [$wif], [{txid: $txid, vout: 0, scriptPubKey: $spk, amount: "50.00000000"}]]')
    node_rpc "$step" signrawtransactionwithkey "$params"
    if ! jq -e '.result.complete == true' "$ART_DIR/$step.json" >/dev/null; then
        echo "FAIL [$step]: node did not sign completely" >&2
        exit 1
    fi
    signed=$(jq -re '.result.hex' "$ART_DIR/$step.json")
    printf '%s' "$signed"
}

TX_A_UNSIGNED=$(build_tx 4999900000 "$CB1" "txa")
TX_A_SIGNED=$(sign_tx "$TX_A_UNSIGNED" "$CB1" "sign-txa")
TX_A_TXID=$("$ANVIL_BIN" tx decode "$TX_A_SIGNED" --profile regtest --format json | jq -re '.txid')
log "TX_A txid: $TX_A_TXID"

# Dry run: the FULL summary, computed offline, no byte sent.
run_step broadcast-dry "$ANVIL_BIN" rpc broadcast "$TX_A_SIGNED" --profile regtest \
    --config "$RPC_CONFIG" --prevout "$CB1:0:5000000000" || true
assert_jq "$ART_DIR/broadcast-dry.err" '.outcome.outcome' dry_run "dry run sends nothing"
assert_jq "$ART_DIR/broadcast-dry.err" '.fee.exact.fee_sats' 100000 "dry run exact fee"
assert_jq "$ART_DIR/broadcast-dry.err" '.inputs[0].rbf' true "dry run shows the RBF signal"

# Real send. KNOWN SHIPPED DEFECT (reported, not fixable within this
# change's ownership): the typed client parses sendrawtransaction's reply
# as null while Core returns the txid string, so a SUCCESSFUL broadcast
# exits 3 with a strict-parse refusal after the tx was accepted. The
# node's mempool truth below is the oracle.
run_step broadcast-yes-txa "$ANVIL_BIN" rpc broadcast "$TX_A_SIGNED" --profile regtest \
    --config "$RPC_CONFIG" --prevout "$CB1:0:5000000000" --yes || true

node_rpc mempool-txa getmempoolentry "[\"$TX_A_TXID\"]"
# The node's own decimal token for exactly 100000 sat (jq normalizes the
# reply number; the exact-sats figure is pinned in the dry run above).
assert_jq "$ART_DIR/mempool-txa.json" '.result.fees.base' 0.00100000 "node mempool holds TX_A at the exact fee"
assert_jq "$ART_DIR/mempool-txa.json" '.result.vsize' 110 "node mempool vsize"

# --- phase 4: scenario 2, the replay proofs -----------------------------------
# TX_B: SAME input, different output/fee (fee 30000 sat). The local
# rbf-check predicts the node's replacement behavior BEFORE the node acts.

TX_B_UNSIGNED=$(build_tx 4999700000 "$CB1" "txb")
TX_B_SIGNED=$(sign_tx "$TX_B_UNSIGNED" "$CB1" "sign-txb")
TX_B_TXID=$("$ANVIL_BIN" tx decode "$TX_B_SIGNED" --profile regtest --format json | jq -re '.txid')
log "TX_B txid: $TX_B_TXID"

run_step rbf-check-b-replaces-a "$ANVIL_BIN" tx rbf-check "$TX_B_SIGNED" \
    --replaced "$TX_A_SIGNED" --profile regtest --confirmed "$CB1:0" \
    --prevout "$CB1:0:5000000000" --format json || true
assert_jq "$ART_DIR/rbf-check-b-replaces-a.out" '.verdict.verdict' allowed "rbf-check allows the higher-fee replacement"

run_step rbf-check-a-replaces-b "$ANVIL_BIN" tx rbf-check "$TX_A_SIGNED" \
    --replaced "$TX_B_SIGNED" --profile regtest --confirmed "$CB1:0" \
    --prevout "$CB1:0:5000000000" --format json || true
assert_jq "$ART_DIR/rbf-check-a-replaces-b.out" '.verdict.verdict' rejected "rbf-check rejects the lower-fee replacement"
assert_jq "$ART_DIR/rbf-check-a-replaces-b.out" \
    '.verdict.failures | map(.rule) | sort | join(",")' 'absolute_fee,fee_rate' "both fee rules fire"

# The node's REAL replacement: broadcasting TX_B evicts TX_A (BIP 125),
# exactly what the local verdict predicted.
run_step broadcast-yes-txb "$ANVIL_BIN" rpc broadcast "$TX_B_SIGNED" --profile regtest \
    --config "$RPC_CONFIG" --prevout "$CB1:0:5000000000" --yes || true

node_rpc_raw mempool-after-replace-txa getmempoolentry "[\"$TX_A_TXID\"]"
assert_jq "$ART_DIR/mempool-after-replace-txa.json" '.error.code' -5 "TX_A evicted from the node's mempool"
node_rpc mempool-after-replace-txb getmempoolentry "[\"$TX_B_TXID\"]"
assert_jq "$ART_DIR/mempool-after-replace-txb.json" '.result.fees.base' 0.00300000 "node mempool holds TX_B at the exact fee"

# The two conflicting txs are a replayable pair: same outpoints, no mark.
run_step replay-check-a-b "$ANVIL_BIN" tx replay-check "$TX_A_SIGNED" "$TX_B_SIGNED" \
    --profile regtest --format json || true
assert_jq "$ART_DIR/replay-check-a-b.out" '.verdict.verdict' replayable_pair "conflicting pair is structurally replayable"
assert_jq "$ART_DIR/replay-check-a-b.out" '.shared_outpoints[0]' "$CB1:0" "the shared outpoint is the mined one"

# --- phase 5: confirmation-count move -----------------------------------------

node_rpc mine-confirm generatetoaddress "[1, \"$TEST_ADDR\"]"
run_step utxos-txb-conf-1 "$ANVIL_BIN" rpc utxos "$TX_B_TXID:0" --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/utxos-txb-conf-1.err" '.utxos[0].state.confirmations' 1 "TX_B output confirmed"
run_step utxos-spent-outpoint "$ANVIL_BIN" rpc utxos "$CB1:0" --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/utxos-spent-outpoint.err" '.utxos[0].state.status' absent "spent outpoint reports absent"
node_rpc mine-confirm-2 generatetoaddress "[1, \"$TEST_ADDR\"]"
run_step utxos-txb-conf-2 "$ANVIL_BIN" rpc utxos "$TX_B_TXID:0" --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/utxos-txb-conf-2.err" '.utxos[0].state.confirmations' 2 "confirmation count moved 1 -> 2"

# --- phase 6: the OP_RETURN mark propagates on the SAME chain ------------------
# Round 2: an UNMARKED spend of CB2 and a MARKED spend of CB3 (independent
# inputs, no conflict), so BOTH are held by the same mempool and BOTH
# confirm in one block on this chain. The marked twin's structural pair is
# (TX_A3, TX_M): the same CB3 outpoint, with and without the mark. The
# mark: 80-byte payload (the historical standard-relay limit; Core 29+
# relaxed it).

TX_A2_UNSIGNED=$(build_tx 4999900000 "$CB2" "txa2")
TX_A2_SIGNED=$(sign_tx "$TX_A2_UNSIGNED" "$CB2" "sign-txa2")
TX_A2_TXID=$("$ANVIL_BIN" tx decode "$TX_A2_SIGNED" --profile regtest --format json | jq -re '.txid')

TX_A3_UNSIGNED=$(build_tx 4999900000 "$CB3" "txa3")
run_step round2-mark "$ANVIL_BIN" tx replay-mark "$TX_A3_UNSIGNED" --profile regtest \
    --payload-hex "$MARK_PAYLOAD_HEX" || true
TX_A3M_UNSIGNED=$(cat "$ART_DIR/round2-mark.out")
TX_M_SIGNED=$(sign_tx "$TX_A3M_UNSIGNED" "$CB3" "sign-txm")
TX_M_TXID=$("$ANVIL_BIN" tx decode "$TX_M_SIGNED" --profile regtest --format json | jq -re '.txid')
log "round2: TX_A2=$TX_A2_TXID TX_M=$TX_M_TXID (mark source TX_A3)"

run_step round2-replay-check "$ANVIL_BIN" tx replay-check "$TX_A3_UNSIGNED" "$TX_M_SIGNED" \
    --profile regtest --format json || true
assert_jq "$ART_DIR/round2-replay-check.out" '.verdict.verdict' marked "replay-check sees the mark"
assert_jq "$ART_DIR/round2-replay-check.out" '.verdict.coverage.other_marks' 1 "the custom-payload mark counts once"

run_step broadcast-yes-txa2 "$ANVIL_BIN" rpc broadcast "$TX_A2_SIGNED" --profile regtest \
    --config "$RPC_CONFIG" --prevout "$CB2:0:5000000000" --yes || true
run_step broadcast-yes-txm "$ANVIL_BIN" rpc broadcast "$TX_M_SIGNED" --profile regtest \
    --config "$RPC_CONFIG" --prevout "$CB3:0:5000000000" --yes || true
# TX_A3 itself is never broadcast: only its marked twin is. The replay
# pair is structural; the propagation proof needs the two INDEPENDENT
# spends (TX_A2 unmarked, TX_M marked) to ride one chain together.

node_rpc round2-mempool getrawmempool '[]'
assert_jq "$ART_DIR/round2-mempool.json" "(.result | index(\"$TX_A2_TXID\")) != null" true "unmarked tx in the mempool"
assert_jq "$ART_DIR/round2-mempool.json" "(.result | index(\"$TX_M_TXID\")) != null" true "marked tx in the SAME mempool"

node_rpc round2-mine generatetoaddress "[1, \"$TEST_ADDR\"]"
run_step round2-utxos-unmarked "$ANVIL_BIN" rpc utxos "$TX_A2_TXID:0" --profile regtest --config "$RPC_CONFIG" || true
run_step round2-utxos-marked "$ANVIL_BIN" rpc utxos "$TX_M_TXID:0" --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/round2-utxos-unmarked.err" '.utxos[0].state.confirmations' 1 "unmarked spend confirmed"
assert_jq "$ART_DIR/round2-utxos-marked.err" '.utxos[0].state.confirmations' 1 "marked spend confirmed on the SAME chain"

# Round 3: the CANONICAL 81-byte mark (the recipe's --default-mark). The
# pinned node (subversion recorded above) applies Core 29+'s relaxed OP_RETURN
# policy and accepts and confirms it; the artifact pins the OBSERVED policy so
# the recipe's NonstandardOpReturnPayload warning is read against the node
# version, not against history.
TX_A4_UNSIGNED=$(build_tx 4999900000 "$CB4" "txa4")
run_step round3-mark "$ANVIL_BIN" tx replay-mark "$TX_A4_UNSIGNED" --profile regtest --default-mark || true
jq -e '.warnings[0] == "NonstandardOpReturnPayload"' "$ART_DIR/round3-mark.err" >/dev/null \
    || { echo "FAIL [round3-mark]: the canonical mark did not warn" >&2; exit 1; }
TX_A4M_UNSIGNED=$(cat "$ART_DIR/round3-mark.out")
TX_A4M_SIGNED=$(sign_tx "$TX_A4M_UNSIGNED" "$CB4" "sign-txa4m")
TX_M81_TXID=$("$ANVIL_BIN" tx decode "$TX_A4M_SIGNED" --profile regtest --format json | jq -re '.txid')

run_step round3-replay-check "$ANVIL_BIN" tx replay-check "$TX_A4_UNSIGNED" "$TX_A4M_SIGNED" \
    --profile regtest --format json || true
assert_jq "$ART_DIR/round3-replay-check.out" '.verdict.verdict' marked "canonical mark verdict"
assert_jq "$ART_DIR/round3-replay-check.out" '.verdict.coverage.canonical_marks' 1 "the canonical mark counts once"

run_step broadcast-yes-canonical "$ANVIL_BIN" rpc broadcast "$TX_A3M_SIGNED" --profile regtest \
    --config "$RPC_CONFIG" --prevout "$CB3:0:5000000000" --yes || true
node_rpc round3-mine generatetoaddress "[1, \"$TEST_ADDR\"]"
run_step round3-utxos "$ANVIL_BIN" rpc utxos "$TX_M81_TXID:0" --profile regtest --config "$RPC_CONFIG" || true
assert_jq "$ART_DIR/round3-utxos.err" '.utxos[0].state.confirmations' 1 "canonical-marked tx confirmed (node policy as observed)"

# --- phase 7: fee report sanity ------------------------------------------------
# A node mined in seconds has no fee statistics; the typed Insufficient
# refusal (exit 3) is the sane, honest answer. The artifact pins it.
run_step rpc-fee "$ANVIL_BIN" rpc fee --profile regtest --config "$RPC_CONFIG" --target 1 || true
if grep -q 'insufficient fee data' "$ART_DIR/rpc-fee.err"; then
    log "rpc-fee: typed Insufficient refusal as expected on a statistic-free node"
else
    jq -e '.sat_per_kvbyte >= 0' "$ART_DIR/rpc-fee.err" >/dev/null \
        || { echo "FAIL [rpc-fee]: neither a typed refusal nor a sane rate" >&2; exit 1; }
    log "rpc-fee: node supplied a fee rate"
fi

# --- manifest -------------------------------------------------------------------

cat > "$ART_DIR/manifest.json" <<EOF
{
  "runid": "$RUNID",
  "image": "$IMAGE",
  "node_subversion": "$NODE_SUBVER",
  "test_wif_comment": "TEST-ONLY regtest key; sha256('bitcoin-anvil regtest harness TEST-ONLY key v1'); never real funds",
  "layout": "each step: <step>.out (stdout) / <step>.err (stderr) for anvil calls; <step>.json (raw node reply) for node RPCs; run.log records step exit codes and assertions"
}
EOF

echo "HARNESS OK: every assertion held"
echo "  artifacts: $ART_DIR"
