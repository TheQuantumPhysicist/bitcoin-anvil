# anvil

The command-line binary of Bitcoin Anvil: an offline workbench for
decoding, validating, diffing, and editing raw Bitcoin transactions, inspecting
scripts, addresses, and keys, inspecting/combining/finalizing PSBTs, and
explaining signature hashes. Spec section 18 defines the surface.

- Offline by construction: no network I/O, no telemetry, no auto-broadcast.
- Key inspection is one-directional: secret material is converted FROM only and
  never printed; the output carries public material and a presence flag.
- Secrets are never required as command-line arguments: pass key material with
  `-` (standard input) instead -- argv exposes secrets via shell history and
  /proc cmdline.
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

# One explicit edit per invocation; edits never reorder implicitly
anvil tx edit add-input <TXID> <VOUT> <SCRIPTSIG-HEX> <SEQUENCE> --tx <HEX>
anvil tx edit add-output <ADDRESS-OR-SCRIPT-HEX> <VALUE-SATS> --profile <NAME> --tx <HEX>
anvil tx edit remove-input <IDX> --tx <HEX>
anvil tx edit remove-output <IDX> --tx <HEX>
anvil tx edit reorder-inputs <i1> <i2> ... --tx <HEX>   # a permutation of ALL indices
anvil tx edit reorder-outputs <i1> <i2> ... --tx <HEX>
anvil tx edit set-version <N> --tx <HEX>
anvil tx edit set-locktime <N> --tx <HEX>
anvil tx edit set-sequence <IDX> <N> --tx <HEX>

# Script laboratory
anvil script assemble "OP_RETURN 0xdeadbeef" [--mode minimal|non-minimal]
anvil script disassemble <SCRIPT-HEX>
anvil script inspect <SCRIPT-HEX>

# Addresses and keys
anvil address decode <ADDR> --profile mainnet
anvil address encode p2pkh <HASH160> --profile mainnet
anvil address encode p2sh <HASH160> | p2sh-script <HEX> | p2wpkh <PUBKEY> \
    | p2sh-p2wpkh <PUBKEY> | p2wsh <SCRIPT-HEX> | p2tr <PUBKEY> --profile mainnet
anvil key inspect <WIF|PRIVKEY-HEX|XPUB/XPRV> --profile mainnet
anvil key inspect - --profile mainnet   # secret read from stdin (preferred)

# PSBT workbench (BIP 174): base64 or hex input, `-` reads standard input
anvil psbt inspect <BASE64|HEX|-> --profile mainnet [--encoding base64|hex]
    [--format json|human]
anvil psbt combine <A> <B> [C...] [--encoding base64|hex]
anvil psbt finalize <BASE64|HEX|-> [--encoding base64|hex]
anvil psbt extract <BASE64|HEX|-> [--encoding base64|hex]
anvil psbt edit add-input <TXID> <VOUT> <SEQUENCE> --psbt <BASE64|HEX|->
anvil psbt edit add-output <ADDRESS-OR-SCRIPT-HEX> <VALUE-SATS> --profile <NAME>
    --psbt <BASE64|HEX|->
anvil psbt edit set-value <IDX> <SATS> --psbt <BASE64|HEX|->
anvil psbt edit set-sequence <IDX> <N> --psbt <BASE64|HEX|->
anvil psbt edit set-locktime <N> --psbt <BASE64|HEX|->
anvil psbt edit add-op-return <HEX_DATA> [--value SATS] --psbt <BASE64|HEX|->

# Signature-hash laboratory: what a signature commits to (spec section 12)
anvil sighash explain <TX-HEX|-> --input <IDX> --sighash-type <NAME>
    [--prevout TXID:VOUT:SATS:SCRIPT-HEX ...] [--sig SIGHEX --pubkey KEY]
```

## Required config

None. No environment variables, no config files, no network.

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
- Profile names parse case-insensitively (`mainnet`, `MAINNET`, ...).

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

## Deferred

- File-based input/output (spec section 18): stdin `-` covers scripting
  today, including every PSBT command; `--in`/`--out` file flags remain
  deferred.

## Exit codes

- `0` success
- `2` usage error (clap: unknown flag, missing argument, malformed number)
- `3` input data failed to parse or validate, or a validation verdict failed
  (`tx validate` with an error layer still prints its report; a
  `sighash explain` verdict of `invalid` behaves the same)
- `4` I/O failure (standard input or output)

## Relation to other components

Thin edge over the library crates, which own all semantics: `anvil-chain`
(profiles), `anvil-core` (decode, structure, validity, fee, edit, diff,
sighash), `anvil-script` (asm, disasm, hashing), `anvil-keys` (address, wif,
pubkey, bip32), `anvil-psbt` (PSBT parse, inspect, edit, combine, finalize,
roundtrip). This crate adds argument parsing, exit-code classification, human
rendering, and nothing else; it holds no protocol or crypto logic. The future
`anvil-ui` shares the same library surface; RPC commands arrive with their
crate in a later phase.
