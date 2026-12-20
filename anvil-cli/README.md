# anvil

The command-line binary of Bitcoin Anvil: an offline workbench for
decoding, validating, diffing, and editing raw Bitcoin transactions, inspecting
scripts, addresses, and keys, inspecting/combining/finalizing PSBTs, signing
PSBT inputs and messages, deriving extended keys, and explaining signature
hashes. Spec section 18 defines the surface.

- Offline by construction for every command except the explicit `rpc *` and
  `node probe` calls; no telemetry, no auto-broadcast (the broadcast's dry
  run sends nothing and dials nothing).
- Key inspection is one-directional: secret material is converted FROM only and
  never printed; the output carries public material and a presence flag.
- Signing (optional software capability, spec section 14) goes through
  `anvil-sign` over the reviewed secp256k1 engine; deterministic nonces only,
  no key generation, no network.
- `key derive` is the one command whose stdout carries secret key material BY
  DESIGN (deriving keys for CLI composition): never pipe its output to logs,
  telemetry, or shared files; it is a local-only operation.
- Secrets are never accepted as command-line arguments: pass key material with
  `-` (standard input) -- argv exposes secrets via shell history and /proc
  cmdline, so every key slot refuses every value but `-`.
- Money is integer satoshis everywhere; JSON serializes the report structs of
  the library crates unchanged.

## Run

```sh
cargo run -p anvil -- --help
```

Every command reads hex from an argument or from standard input with `-`.

```sh
# Decode a transaction (facts only; decode is not validation)
anvil tx decode <HEX> [--profile mainnet] [--format json|human] [--structure] \
    [--prevout TXID:VOUT:SATS ...]

# Layered validity: parse, structure, signature material (exit 3 on error layer)
anvil tx validate <HEX> --profile mainnet [--prevout TXID:VOUT:SATS ...]

# Field-level diff of two transactions
anvil tx diff <HEX_A> <HEX_B>

# Standardness dust verdicts for every output (Core's default relay policy:
# a dust output is consensus-valid but not relayed); verdicts are facts,
# every one exits 0
anvil tx dust <TX|-> --profile <NAME> [--format json|human]

# One explicit edit per invocation; edits never reorder implicitly
anvil tx edit add-input <TXID> <VOUT> <SCRIPTSIG-HEX> <SEQUENCE> --tx <HEX>
anvil tx edit add-output <ADDRESS-OR-SCRIPT-HEX> <VALUE-SATS> --profile <NAME> --tx <HEX>
anvil tx edit add-script-output <SCRIPT-HEX> <VALUE-SATS> --tx <HEX>
anvil tx edit add-multisig-output --required <M> --pubkey <HEX> [--pubkey <HEX>...] <VALUE-SATS> --tx <HEX>
anvil tx edit add-op-return <HEX_DATA> [--value SATS] --tx <HEX>
anvil tx edit remove-input <IDX> --tx <HEX>
anvil tx edit remove-output <IDX> --tx <HEX>
anvil tx edit replace-input <IDX> <TXID> <VOUT> <SCRIPTSIG-HEX> <SEQUENCE> --tx <HEX>
anvil tx edit replace-output <IDX> <SCRIPT-HEX> <VALUE-SATS> --tx <HEX>
anvil tx edit reorder-inputs <i1> <i2> ... --tx <HEX>   # a permutation of ALL indices
anvil tx edit reorder-outputs <i1> <i2> ... --tx <HEX>
anvil tx edit set-version <N> --tx <HEX>
anvil tx edit set-locktime <N> --tx <HEX>
anvil tx edit set-sequence <IDX> <N> --tx <HEX>

# Replay-mark convenience path: append the zero-value OP_RETURN mark
anvil tx replay-mark <TX|-> --profile <NAME> \
    (--default-mark | --payload-hex <HEX> | --message <TEXT>) \
    [--prevout TXID:VOUT:SATS ...]

# Raw unsigned transaction -> PSBT (BIP 174 creator: no UTXO data recorded)
anvil tx to-psbt <TX|-> --profile <NAME>

# BIP 125 replacement check: the candidate against the transactions it
# replaces; every verdict (allowed AND rejected) exits 0 -- it is analysis
anvil tx rbf-check <CANDIDATE_TX|-> --profile <NAME> [--replaced TX...] \
    [--incremental-relay N] [--prevout TXID:VOUT:SATS ...] \
    [--confirmed TXID:VOUT ...] [--format json|human]

# CPFP package fee analysis: the child's fee lifts the parents' rate
anvil tx cpfp <CHILD_TX|-> --parent TX... --target N --profile <NAME> \
    [--prevout TXID:VOUT:SATS ...] [--format json|human]

# Replay exposure of two transactions (structural facts only)
anvil tx replay-check <TX_A|-> <TX_B|-> --profile <NAME> \
    [--against-profile NAME] [--format json|human]

# Script laboratory
anvil script assemble "OP_RETURN 0xdeadbeef" [--mode minimal|non-minimal]
anvil script disassemble <SCRIPT-HEX>
anvil script inspect <SCRIPT-HEX>

# Addresses and keys
anvil address decode <ADDR> --profile mainnet
anvil address compare <ADDR_A|-> <ADDR_B|-> --profile mainnet [--format json|human]
anvil address encode p2pkh <HASH160> --profile mainnet
anvil address encode p2sh <HASH160> | p2sh-script <HEX> | p2wpkh <PUBKEY> \
    | p2sh-p2wpkh <PUBKEY> | p2wsh <SCRIPT-HEX> | p2tr <PUBKEY> --profile mainnet
anvil key decompress <PUBKEY|->   # the 65-byte uncompressed form of a
    # standalone public key (public material: argv is safe; `-` reads stdin)
anvil key inspect - --profile mainnet   # key material read from stdin (the
    # only accepted form: no argv form for key material, spec section 18)
anvil key derive - --path <BIP32-PATH>   # xprv read from stdin; child xprv +
    # fingerprints on stdout
    # NOTE: stdout carries the secret child xprv by design (CLI composition);
    # local-only, never pipe to logs/telemetry.

# Keys: ALWAYS enter through stdin (`-` as the LAST argument); there is no
# argv form for key material anywhere -- argv leaks via shell history and
# /proc cmdline (spec section 18).
anvil psbt sign <BASE64|HEX|-> --profile mainnet --input <IDX> [--input <IDX>...] \
    [--path <BIP32-PATH>] -   # key (WIF or xprv) on stdin; signed PSBT on
                              # stdout, per-input JSON summary on stderr
anvil sign message <MESSAGE> --profile mainnet -   # key (WIF or xprv) on stdin;
    # prints the Core-format base64 signature + the signing address

# PSBT workbench (BIP 174): base64 or hex input, `-` reads standard input
anvil psbt inspect <BASE64|HEX|-> --profile mainnet [--encoding base64|hex]
    [--format json|human]
anvil psbt combine <A> <B> [C...] [--encoding base64|hex]
anvil psbt finalize <BASE64|HEX|-> [--encoding base64|hex]
anvil psbt extract <BASE64|HEX|-> [--encoding base64|hex]
anvil psbt edit add-input <TXID> <VOUT> <SEQUENCE> --psbt <BASE64|HEX|->
anvil psbt edit add-output <ADDRESS-OR-SCRIPT-HEX> <VALUE-SATS> --profile <NAME>
    --psbt <BASE64|HEX|->
anvil psbt edit add-script-output <SCRIPT-HEX> <VALUE-SATS> --psbt <BASE64|HEX|->
anvil psbt edit add-multisig-output --required <M> --pubkey <HEX> [...] <VALUE-SATS>
    --psbt <BASE64|HEX|->
anvil psbt edit remove-input <IDX> --psbt <BASE64|HEX|->
anvil psbt edit remove-output <IDX> --psbt <BASE64|HEX|->
anvil psbt edit replace-input <IDX> <TXID> <VOUT> <SEQUENCE> --psbt <BASE64|HEX|->
anvil psbt edit replace-output <IDX> <SCRIPT-HEX> <VALUE-SATS> --psbt <BASE64|HEX|->
anvil psbt edit set-value <IDX> <SATS> --psbt <BASE64|HEX|->
anvil psbt edit set-script-pubkey <IDX> <SCRIPT-HEX> --psbt <BASE64|HEX|->
anvil psbt edit set-redeem-script <IDX> <SCRIPT-HEX> --psbt <BASE64|HEX|->
anvil psbt edit set-witness-script <IDX> <SCRIPT-HEX> --psbt <BASE64|HEX|->
anvil psbt edit set-sequence <IDX> <N> --psbt <BASE64|HEX|->
anvil psbt edit set-locktime <N> --psbt <BASE64|HEX|->
anvil psbt edit add-op-return <HEX_DATA> [--value SATS] --psbt <BASE64|HEX|->
anvil psbt edit replay-mark (--default-mark | --payload-hex <HEX> | --message <TEXT>)
    --psbt <BASE64|HEX|->
anvil psbt sign <BASE64|HEX|-> --profile mainnet --input 0 -   # key on stdin

# Signature-hash laboratory: what a signature commits to (spec section 12)
anvil sighash explain <TX-HEX|-> --input <IDX> --sighash-type <NAME>
    [--prevout TXID:VOUT:SATS:SCRIPT-HEX ...] [--sig SIGHEX --pubkey KEY]

# Node reachability probe: one explicit connection, one P2P v1 handshake
# (spec section 16: checking network identity)
anvil node probe <HOST> <PORT> --profile <NAME> [--timeout SECS]

# Node RPC (optional, explicit, user-configured Bitcoin Core only):
anvil rpc check --config <FILE> --profile <NAME>
anvil rpc utxos <TXID:VOUT> [--TXID:VOUT...] --profile <NAME> --config <FILE>
anvil rpc fee --profile <NAME> --config <FILE> [--target N]
anvil rpc broadcast <TX|-> --profile <NAME> --config <FILE>
    [--prevout TXID:VOUT:SATS ...] [--yes]
```

## Required config

None for the offline commands: no environment variables, no config files,
no network.

The `anvil rpc` commands take a JSON config FILE (see the `anvil rpc`
section): host, optional port and timeout, and the auth MODE. Credentials
never appear in the file: cookie-file path, or the user/pass read from
standard input at run time.

## Expected output

- Default format is human: one fact per line, money only as integer satoshis.
- `--format json` prints the command's report struct as pretty JSON
  (`anvil-core`/`anvil-psbt` reports verbatim; CLI-owned DTOs in `reports.rs`).
- `tx edit` prints the edited transaction hex to stdout and, when signatures
  tracked from the input's signature material were invalidated, the JSON
  invalidation report to stderr.
- With `--prevout TXID:VOUT:SATS` values covering every input, `tx decode` and
  `tx validate` report the exact fee and its sat/vbyte rate (floor rounding);
  with incomplete coverage they report `fee: unknown (N missing)` and never
  fabricate a number. A supplied value above the consensus money cap, a
  malformed spec, or conflicting values for one outpoint is a data error (3).
- `tx edit add-output` requires `--profile <NAME>`: an address target is
  checked against it, and a wrong-network address is a data error (3) naming
  both the requested and the valid profiles.
- `tx edit remove-input` may produce a structurally-parseable but
  consensus-invalid 0-input transaction; `tx validate` reports it. Decode is
  never presented as validation (spec section 7).
- `tx edit add-script-output <SCRIPT-HEX>` puts the exact hex bytes on the
  output as its scriptPubKey: no address decoding, arbitrary scripts, the
  user's size and value.
- `tx dust` runs the engine's standardness dust check per output (Core's
  default relay policy): one row per output with the exact value in integer
  satoshis and the verdict `not_dust`, or `dust` naming the minimum non-dust
  value. A dust output is consensus-valid but not relayed; the verdicts are
  facts and every one exits 0. The check is profile-independent:
  `--profile` is report context only, never guessed from the bytes.
- `tx edit replace-input <IDX> ...` / `replace-output <IDX> ...` swap the
  input/output at an existing index in place (the same argument shapes as
  add-input / add-script-output; an index out of range is a data error, 3).
  Every tracked signature is invalidated (the input/output set changed);
  the report goes to stderr like every other edit op.
- `address compare` decodes both addresses under the explicit profile and
  reports each side's kind plus the verdict: `same_recipient` (the shared
  payload bytes, hex), `same_kind_different_payload`, or `different_kind`.
  A side that fails to decode is a data error (3) naming the side; the
  profile is never guessed from the strings (spec section 20). Two
  encodings of the SAME 20 bytes under different kinds (a P2PKH and a
  P2WPKH address) are different recipients: the payload kinds differ.
- `tx edit add-multisig-output` assembles the bare multisig scriptPubKey
  `OP_<m> <keys...> OP_<n> OP_CHECKMULTISIG` (minimal encodings). Degenerate
  shapes are refused explicitly: m in 1..=n, n at most 20 (the
  CHECKMULTISIG consensus limit; there is no smaller silent cap), every key
  parsed as a real public key. A key count above the 3-key standardness
  limit is consensus-valid but non-standard to relay: accepted with the
  `NonstandardBareMultisigKeys` warning, never refused.
- `tx edit add-op-return <HEX_DATA>` appends a zero-value OP_RETURN output:
  the same semantics as the `psbt edit` op (unrecoverable-value warning for
  `--value`, 80-byte standardness warning, refusal past the 255-byte single
  push). Both layers share one construction seam, so the encodings and the
  warnings cannot drift apart.
- `tx replay-mark` / `psbt edit replay-mark` append the zero-value OP_RETURN
  mark and require exactly one payload source (`--payload-hex HEX`,
  `--message TEXT`, or `--default-mark` for the documented 81-byte
  domain-separation payload); there is no silent default. `tx replay-mark`
  prints the marked hex on stdout and the JSON report on stderr: payload
  size, vsize before/after, and the fee view (exact fee plus the floor rate
  before/after when `--prevout TXID:VOUT:SATS` values cover every input -- a
  zero-value mark never changes the fee in satoshis, only the rate), or
  `unknown (N missing)`; never a fabricated number.
- `tx to-psbt` converts a raw unsigned transaction into a PSBT (BIP 174's
  creator role, through anvil-psbt): PSBT base64 on stdout, JSON report on
  stderr. The constructor records only what the transaction itself knows --
  outpoints and sequences; every input's UTXO data is reported as unknown,
  and an input still carrying a scriptSig or witness data is a data error
  (3). Segwit/taproot inputs cannot be signed until an updater supplies the
  UTXO data; `psbt inspect`'s missing-for-signing report names it.
- `tx rbf-check` runs the BIP 125 replacement rules (anvil-analysis) over
  raw transactions and renders the typed verdict: `allowed`, or `rejected`
  with EVERY failed rule and its evidence (signaling, conflicts, the
  100-conflict bound, absolute fee, fee-plus-bandwidth rate, new unconfirmed
  inputs). Prevout values (`--prevout TXID:VOUT:SATS`, repeatable) must
  cover every input of the candidate AND of every replaced transaction:
  without full coverage the fee rules are UNDECIDABLE and the verdict says
  so (`fee_undecidable`, the missing outpoints named) -- no fee is ever
  fabricated. `--confirmed TXID:VOUT` (repeatable) carries the caller's
  confirmation knowledge: an outpoint no replaced transaction spends and
  this list does not name counts as a new unconfirmed input (missing
  knowledge rejects, never allows). `--incremental-relay N` is the
  bandwidth rule's whole sat/vbyte rate (default 1, Core's default). Every
  verdict exits 0: allowed and rejected are ANALYSIS results; only
  malformed input exits 3.
- `tx cpfp` pools the child's and parents' fees and sizes into the
  package's effective fee rate (exact satoshis over vbytes, floor rounding
  named) and the exact lift requirement for `--target N` (whole sat/vbyte):
  `already_at_target`, or the exact additional satoshis the sponsor side
  must add. Prevout coverage rules are the same as `tx rbf-check`: without
  full coverage the verdict is `fee_unknown` with the missing outpoints,
  never a fabricated rate. Exit 0 for every verdict.
- `tx replay-check` compares two transactions as a replay pair (structural
  facts only, anvil-analysis): `same-tx` (identical bytes), `distinct`
  (no shared outpoint), `replayable-pair` (shared outpoints, no mark), or
  `marked` (the candidate carries zero-value OP_RETURN marks, counted
  canonical vs other). The report lists the shared outpoints and the
  output relation (identical / appended with each appended output
  classified / changed). `--profile` names the first transaction's chain,
  `--against-profile` the candidate's; the default is Mainnet, the Bitcoin
  counterpart of every current profile, and the chosen pair is echoed in
  the report -- never guessed silently. Verdicts are STRUCTURAL: whether
  the mark actually invalidates a transaction on the restrictive chain is
  not verified locally (the pinned-node analysis, spec section 15). Every
  verdict exits 0; malformed input exits 3.
- `node probe` dials one node (explicit user action, nothing dials on its
  own), runs one P2P v1 handshake, and prints the human report on stdout
  (verdict, protocol version, user agent, named services, start height,
  relay/wtxidrelay/sendaddrv2, connect latency) with the full report as
  JSON on stderr. An unreachable node is a VERDICT (exit 0, the cause
  named); a connected peer that sent malformed data or violated the
  handshake is a data error (3); a transport failure (socket I/O or the
  shared deadline expiring mid-handshake) is an I/O error (4). `--profile`
  is required and never guessed; `--timeout SECS` (default 10) is one
  shared budget for the connect attempt and the whole handshake, counted
  from the call; name resolution happens first and is not bounded by it
  (pass an IP literal to keep the budget exact). The user agent renders
  terminal-safe (a hostile peer's control characters are escaped).
- Profile names parse case-insensitively (`mainnet`, `MAINNET`, ...).

### anvil rpc (optional node RPC)

All four commands are EXPLICIT user actions over a user-configured Bitcoin
Core node (spec section 16); nothing dials on its own, and nothing retries.
The config file is JSON: `{"host": "127.0.0.1", "port": 18443,
"timeout_seconds": 10, "auth": {...}}` -- `port` defaults to the profile's
Core RPC port, `timeout_seconds` to 10; `auth` is
`{"mode": "cookie-file", "path": "..."}` (Core's default cookie) or
`{"mode": "user-pass-stdin"}` (two lines on standard input: user name,
then password). No credential value ever appears in the file, on argv, or
in any output; cookie content is never echoed.

- `anvil rpc check --config F --profile N`: one getblockchaininfo and the
  profile-vs-chain sanity verdict: the node's reported chain (`main`,
  `test`, `testnet4`, `signet`, `regtest`) must match the profile. Human
  report on stdout, JSON on stderr; a match exits 0. A MISMATCH exits 3
  with the report still printed, both chain names in both channels --
  identical address formats never imply identical networks (spec 15).
- `anvil rpc utxos <TXID:VOUT>... --config F --profile N`: one gettxout
  per outpoint. Unspent rows carry the amount in EXACT integer satoshis
  (the node's decimal token parsed with integer arithmetic; no float
  exists on the path), the locally classified script type, the script hex,
  and confirmations. A null answer is the typed `absent` row (spent, or
  unknown to the node). Malformed outpoints fail locally (exit 3) before
  any byte is sent. This report is the UTXO source for psbt/tx workflows.
- `anvil rpc fee --config F --profile N [--target N]`: one
  estimatesmartfee (default target 6, CONSERVATIVE mode). The report
  carries the exact sat/kvB rate and its floor sat/vB rate (integer
  division). An insufficient estimate is a data refusal (exit 3) quoting
  the node's errors; no rate is ever fabricated.
- `anvil rpc broadcast <TX|-> --config F --profile N [--prevout
  TXID:VOUT:SATS ...] [--yes]`: THE explicit broadcast. WITHOUT `--yes`
  it is a dry run: the full summary (network, locally computed txid, the
  exact raw transaction hex, inputs with outpoints/sequences/RBF, outputs
  with values/script types/addresses, total in/out, the fee view over the
  supplied prevout values, the per-input signature-material status, and
  dust warnings) is computed ENTIRELY offline -- the client is never
  constructed, NO byte reaches any socket (asserted server-side in the
  regression suite), exit 0. With `--yes`, the same report is built and
  then ONE sendrawtransaction runs; the outcome names the sent txid.
  There is no other broadcasting path in the product, and no
  auto-broadcast anywhere.
- Exit codes for rpc: 0 success; 3 config-file parse failures, chain
  mismatch, auth rejections, the node's RPC refusals, strict-parse
  failures of node replies, and malformed inputs; 4 transport failures
  (socket I/O, deadline) and unreadable config files.

### PSBT

- PSBT arguments accept base64 (the BIP 174 interchange encoding) or hex;
  the encoding is auto-detected (hex is tried first: a base64 PSBT always
  begins with the fixed prefix `cHNidP8`, which is never valid hex). An
  explicit `--encoding base64|hex` overrides the detection.
- `psbt inspect` renders anvil-psbt's full-field report -- global map, every
  input and output field including unknown/proprietary raw fields, and the
  per-input missing-for-signing/finalization report. Addresses render for the
  explicit `--profile` (a PSBT carries no network data; the profile is never
  guessed). The fee view rides the same seam as `tx decode`: exact fee plus
  floor sat/vbyte rate when every input's value is known from the PSBT's own
  witness/non-witness UTXO data, `fee: unknown (N missing)` otherwise; a
  number is never fabricated (spec section 8).
- `psbt combine` merges per BIP 174 and prints the merged PSBT base64.
  Different unsigned transactions, misaligned maps, and overlapping fields
  with different values are data errors (3) naming the typed conflict; data
  is never silently picked from one side.
- `psbt finalize` finalizes the supported input types (P2PKH, P2SH, P2WPKH,
  P2SH-P2WPKH, P2WSH, taproot key path) and prints the finalized PSBT base64.
  Unsupported types, missing signatures, and v2 PSBTs are data errors (3)
  naming every blocked input -- unsupported types never pass through as
  success.
- `psbt extract` prints the finalized transaction hex. It goes through the
  same finalization seam, so a not-finalizable PSBT is the typed error above,
  not the engine's generic extraction failure.
- `psbt edit` prints the edited PSBT base64; when the edit invalidated
  signature metadata (partial signatures, final fields, taproot signatures)
  or raised a warning, the JSON report goes to stderr -- the same channel
  `tx edit` uses.
- `psbt edit remove-input` / `remove-output` drop the transaction
  entry AND its map together and re-validate map alignment; a removal that
  discards an input carrying signature metadata (its own included) reports
  the invalidation with index, metadata kind, and reason.
- `psbt edit replace-input <IDX> ...` / `replace-output <IDX> ...` swap the
  entry at an existing index in place (the same shapes as add-input /
  add-script-output): the transaction layer through anvil-core's
  position-preserving replace, the replaced entry's map reset to the empty
  default (the old map's UTXO and signature data belong to the replaced
  outpoint). The destroyed signature metadata is reported exactly like the
  remove ops, as ONE report for the composed op; an index out of range is a
  data error (3).
- `psbt edit set-script-pubkey <IDX> <SCRIPT-HEX>` swaps the output's
  scriptPubKey and keeps its value (invalidates every input's metadata: the
  output set changed). `set-redeem-script` / `set-witness-script <IDX>
  <SCRIPT-HEX>` write the P2SH/P2WSH input map's script and invalidate ONLY
  that input's metadata, named as the field edit.
- `psbt edit add-input` takes no scriptSig: a PSBT's unsigned transaction
  carries no scriptSigs, so the new input's scriptSig is always empty.
- `psbt edit add-output` requires `--profile <NAME>`: an address target is
  checked against it, and a wrong-network address is a data error (3) naming
  both the requested and the valid profiles (spec section 20).
- `psbt edit add-op-return <HEX_DATA>` appends a zero-value OP_RETURN output.
  `--value SATS` overrides the value: an OP_RETURN output is unspendable, so
  a nonzero value is unrecoverable -- the edit reports a warning on stderr
  and proceeds; it does not refuse (spec section 9).
- PSBT edits preserve the input maps: witness/non-witness UTXO data (the
  amounts the fee seam reads) survives every edit by construction.

### Sighash

- `sighash explain` renders anvil-core's explanation of what a signature over
  one input commits to: the engine-computed digest, the algorithm (legacy /
  segwit v0 / taproot), the decomposed sighash type, and per-field coverage
  (inputs, outputs, sequences, version, locktime) (spec section 12).
- `--sighash-type NAME` parses case- and separator-insensitively: `ALL`,
  `DEFAULT`, `NONE`, `SINGLE`, `ALL|ANYONECANPAY` (also `all_anyone_can_pay`).
- `--prevout TXID:VOUT:SATS:SCRIPT-HEX` (repeatable) supplies the output an
  input spends: value AND scriptPubKey. The script is part of the spec
  because the digest commits to it -- a bare amount cannot produce an honest
  digest (this is wider than the fee-style 3-field `--prevout` of
  `tx decode`). Segwit v0 needs the explained input's prevout; taproot needs
  every input's prevout (or just the signing input's under ANYONECANPAY).
- `--sig SIGHEX --pubkey KEY` adds the verification verdict to the report.
  The verdict is signature-layer only: `valid`/`invalid (...)` say nothing
  about consensus or policy (spec section 7). A signature that cannot be
  parsed renders `not verifiable (...)` -- an explicit not-checked state,
  never a failure claim.
- A taproot digest whose prevout data was not supplied renders the explicit
  state `digest: not computed` with the reason and what to supply; no digest
  is computed from partial data. Other request errors (bad index, invalid
  type, SINGLE beyond the outputs, missing segwit prevouts) are data errors
  (3). An `invalid` verdict exits 3 while still printing the report.

### PSBT workflow example (export -> sign externally -> import -> finalize)

The PSBT in this flow starts life in an external wallet (Sparrow exports an
unsigned PSBT for a spend it is funding). The CLI then shapes, inspects,
finalizes, and validates it:

```sh
# 1. Inspect the wallet-exported unsigned PSBT: inputs, outputs, fee view,
#    what each input still misses for signing and finalization
anvil psbt inspect <UNSIGNED-BASE64> --profile mainnet

# 2. Shape it: values, locktime, an OP_RETURN memo (burn-value warning applies
#    to --value; zero is the default)
anvil psbt edit set-value 0 90000 --psbt <UNSIGNED-BASE64>
anvil psbt edit set-locktime 0 --psbt <BASE64>
anvil psbt edit add-op-return 486f446c --psbt <BASE64>

# 3. Export the shaped PSBT as base64 and open it in Sparrow to sign
anvil psbt edit add-input <TXID> <VOUT> 0xffffffff --psbt <BASE64> > proposal.base64
#    ... sign in Sparrow, then import the signed result back:

# 4. Inspect what the wallet returned (signatures, final fields, fee)
anvil psbt inspect <SIGNED-BASE64> --profile mainnet

# 5. Finalize and extract the transaction
anvil psbt finalize <SIGNED-BASE64> > finalized.base64
anvil psbt extract <SIGNED-BASE64> > signed-tx.hex

# 6. Validate the extracted transaction like any raw transaction
anvil tx validate "$(cat signed-tx.hex)" --profile mainnet
```

The extracted transaction can also be re-checked with the sighash lab:
`anvil sighash explain "$(cat signed-tx.hex)" --input 0 --sighash-type ALL
--sig <SIGHEX> --pubkey <KEY>` re-derives the digest and verifies the
signature against it.

## Signing

- Key material enters through standard input only: every key argument slot
  (key inspect, key derive, psbt sign, sign message) accepts `-` and refuses
  every other value with a usage error (2). There is no argv form for key
  material anywhere -- argv leaks via shell history and /proc cmdline
  (spec section 18). Key encodings: WIF, private-key hex, or xprv; the
  encoding's version bytes are checked against `--profile` (a wrong-network
  key is a data error, 3).
- `psbt sign` signs each requested `--input` through anvil-sign (ECDSA,
  RFC 6979 deterministic nonces) and prints the signed PSBT in the BIP 174
  interchange format (base64) on stdout; the per-input summary (input type in
  the inspector's vocabulary, whether a signature was added, warnings) goes
  to stderr as JSON. The input's pinned sighash type is honored (unpinned
  inputs sign with SIGHASH ALL). Every recorded signature is verified against
  the recomputed digest before it counts: a fresh signature that does not
  verify is refused, never reported as added, and an already-present partial
  signature for the signing key is kept (never overwritten; deterministic
  signing would reproduce it) with the typed warning `existing_signature_kept`
  -- or `kept_signature_not_verifying` when the kept entry does not verify
  against the current digest (stale or foreign data; reported, never
  presented as spendable). Unsupported inputs (taproot,
  P2WSH, multisig, unknown shapes) are typed data errors (3) naming every
  blocked input and its class, matching the finalizer's refusal vocabulary --
  taproot script-path inputs are refused this way, never signed.
- `--path <BIP32-PATH>` derives the signing key from the xprv first (anvil
  psbt sign only); a WIF carries no path and is refused when one is given.
- `sign message` signs with Core's legacy `signmessage` format (recoverable
  ECDSA, base64) and prints the signing address: the P2PKH address of the
  key's public form in the encoding's compression convention, which Core's
  `verifymessage` accepts. BIP 322 is not implemented (a separate protocol;
  the legacy format ships).
- `key derive` prints the child xprv, its fingerprint, and the parent
  fingerprint. Its stdout is SECRET BY DESIGN (the command exists to produce
  key material for CLI composition); local-only, never to logs/telemetry.
  The child carries the input's network version bytes; derivation is
  network-agnostic (BIP 32 only, no BIP 39/84 account logic).

## Recipe: preventing BTC/XBT replay with an OP_RETURN mark

The motivating workflow of the chain-profiles doc (spec section 15),
first-class on this surface. Two chains share the UTXO set and the address
formats, so a signature valid on one is valid on the other: anyone who sees
your spend can rebroadcast it to the other chain. If the chains disagree on
a consensus rule that ONE deliberately crafted transaction violates, that
can no longer happen: the mark makes the transaction invalid on the
restrictive chain while it stays consensus-valid on Bitcoin. The motivating
form is a zero-value OP_RETURN carrying an 81-byte payload (the 84-byte
minimally pushed script). The full recipe with per-step honesty notes lives
in docs/CHAIN_PROFILES.md section 4; the shape:

```sh
# (wallet) export the unsigned spend as a PSBT -- needs the wallet
anvil psbt inspect <UNSIGNED-BASE64> --profile mainnet          # local
anvil psbt edit replay-mark --psbt <UNSIGNED-BASE64> \
    --default-mark > marked.base64                              # local
#    stderr: JSON report; the 81-byte default warns NonstandardOpReturnPayload
#    (consensus-valid on Bitcoin, above the 80-byte standard relay limit).
anvil psbt inspect "$(cat marked.base64)" --profile mainnet     # local
# (wallet + hardware) import marked.base64, sign with the ordinary device,
# export the signed PSBT -- the signatures are ordinary ones
anvil psbt finalize <SIGNED-BASE64> > finalized.base64          # local
anvil psbt extract "$(cat finalized.base64)" > marked-tx.hex    # local
anvil tx validate "$(cat marked-tx.hex)" --profile mainnet      # local
anvil tx decode "$(cat marked-tx.hex)" --profile mainnet        # the OP_RETURN row

# Final local verification: the original spend against the marked
# candidate. `marked` (canonical mark 1) is the expected verdict;
# `replayable-pair` means the mark is missing, `same-tx` that nothing was
# appended.
anvil tx replay-check <ORIGINAL-TX-HEX|-> "$(cat marked-tx.hex)" \
    --profile mainnet                                            # local
```

- The mark payload is ALWAYS explicit: `--default-mark` (the documented
  81-byte domain tag + zero padding), `--payload-hex HEX`, or
  `--message TEXT`; exactly one, no silent default.
- Raw-tx form: `anvil tx replay-mark <TX|-> --profile NAME [...]` marks a
  raw transaction the same way and reports the fee/size delta on stderr;
  `anvil tx to-psbt <MARKED-TX|-> --profile NAME` then produces the
  hardware-handoff PSBT directly (the constructed PSBT carries no UTXO
  data -- a raw transaction carries none -- so a signing wallet that
  requires the input UTXO data still needs it added, BIP 174's updater
  role, or supplied from the wallet's own view).
- Verification: `anvil tx replay-check <ORIGINAL-TX|-> <MARKED-TX|->
  --profile NAME` is the recipe's final local verification step -- a
  `marked` verdict with the canonical mark proves the pair still shares
  the outpoints AND carries the mark. It is a STRUCTURAL check: the
  chain-restriction effect stays unverified until the pinned-node analysis
  (docs/CHAIN_PROFILES.md).
- Honest limits: whether the 81-byte mark violates the XBT chain's
  restriction is NOT verified by the CLI (the replay analysis is the Phase 4
  deliverable against pinned reference nodes).

## Deferred

- File-based input/output (spec section 18): stdin `-` covers scripting
  today, including every PSBT command; `--in`/`--out` file flags remain
  deferred.
- BIP 322 message signatures and taproot script-path PSBT signing are not
  deferred, just outside the shipped surface: `psbt sign` refuses taproot
  (key-path and script-path) inputs with typed errors, and BIP 322 is a
  separate protocol from the legacy `signmessage` format that ships.

## Exit codes

- `0` success
- `2` usage error (clap: unknown flag, missing argument, malformed number)
- `3` input data failed to parse or validate, or a validation verdict failed
  (`tx validate` with an error layer still prints its report; a
  `sighash explain` verdict of `invalid` behaves the same; an `rpc` chain
  mismatch, auth rejection, node refusal, or strict-parse failure is here)
- `4` I/O failure (standard input or output, the rpc transport dying mid-call:
  socket I/O or the deadline, and unreadable `--config` files)

Analysis verdicts (`tx rbf-check`, `tx cpfp`, `tx replay-check`) are NOT
validation verdicts: allowed, rejected, and undecidable all exit 0, because
the command's job is stating the facts, not gating on them. Only malformed
input exits 3.

## Relation to other components

Thin edge over the library crates, which own all semantics: `anvil-chain`
(profiles), `anvil-core` (decode, structure, validity, fee, edit, diff,
sighash), `anvil-script` (asm, disasm, hashing), `anvil-keys` (address, wif,
pubkey, bip32), `anvil-psbt` (PSBT parse, inspect, edit, combine, finalize,
roundtrip), `anvil-node` (P2P reachability probe), `anvil-rpc` (typed Core
JSON-RPC client). This crate adds argument parsing, exit-code classification,
human rendering, and nothing else; it holds no protocol or crypto logic. The
future `anvil-ui` shares the same library surface.
