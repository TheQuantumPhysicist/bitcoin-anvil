# anvil

The command-line binary of Bitcoin Anvil: an offline workbench for
decoding, validating, diffing, and editing raw Bitcoin transactions, inspecting
scripts, addresses, and keys. Spec section 18 defines the surface.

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
```

## Required config

None. No environment variables, no config files, no network.

## Expected output

- Default format is human: one fact per line, money only as integer satoshis.
- `--format json` prints the command's report struct as pretty JSON
  (`anvil-core`/`anvil-keys` reports verbatim; CLI-owned DTOs in `reports.rs`).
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

## Deferred

- File-based input/output (spec section 18): stdin `-` covers scripting today;
  `--in`/`--out` file flags land with the PSBT commands that need file formats.

## Exit codes

- `0` success
- `2` usage error (clap: unknown flag, missing argument, malformed number)
- `3` input data failed to parse or validate, or a validation verdict failed
  (`tx validate` with an error layer still prints its report)
- `4` I/O failure (standard input or output)

## Relation to other components

Thin edge over the library crates, which own all semantics: `anvil-chain`
(profiles), `anvil-core` (decode, structure, validity, fee, edit, diff),
`anvil-script` (asm, disasm, hashing), `anvil-keys` (address, wif, pubkey,
bip32). This crate adds argument parsing, exit-code classification, human
rendering, and nothing else; it holds no protocol or crypto logic. The future
`anvil-ui` shares the same library surface; PSBT, sighash, and RPC commands
arrive with their crates in later phases.
