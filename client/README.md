# client/: the thin Flutter UI and its Rust bridge

Two pieces:

- `anvil-ui-bridge/`: a Rust crate exposing the offline engine
  (`anvil-core`, `anvil-psbt`, `anvil-script`, `anvil-keys`, `anvil-chain`)
  to Dart through `flutter_rust_bridge`. Pure adaptor functions: plain
  Rust in, `*Frb` mirror types out, exhaustive `From` impls between them.
- `anvil-ui/`: the Flutter app (5 tabs: decode, structure, validity,
  fee/diff, PSBT). **Blocked on this host**: no official linux-arm64
  Flutter SDK release exists (see
  `build-tools/install-flutter/README.md`), so the app crate and the
  generated bindings do not exist yet. The bridge crate is complete and
  gated without them.

The `client/` directory is its own cargo workspace with its own
`Cargo.lock`; the engine crates stay out of the root workspace's
dependency graph (the root's denylist tests must not see the bridge's
runtime deps).

## The thin-UI rule

All wallet logic lives in the engine crates; the Dart layer renders
engine facts and forwards intents. Concretely:

- every bridge function is **pure**: no session, no storage, no network,
  no threads (spec section 2's non-negotiables);
- money is integer satoshis end to end: never a float, never a string;
- the bridge **never sees secret material**: there is no `sign` api
  module this phase (sign commands stay CLI-only);
- empty states in the app are real data views, never stub-styled
  placeholders;
- a new engine field or enum variant fails the bridge's build (exhaustive
  `From` impls) until a human decides how it is mirrored.

## Layout

```
client/
├── Cargo.toml            own workspace; pins flutter_rust_bridge =2.13.0
├── Cargo.lock
├── do_checks.sh          the client gate (rust half + flutter half)
├── samlinter.toml        per-workspace linter config (mirrors the root's)
├── anvil-ui-bridge/      the Rust bridge crate
│   ├── build.rs          rustc-check-cfg for the codegen marker
│   └── src/
│       ├── lib.rs        module map + codegen TODO with the resume steps
│       └── api/          one module per tool family, tests beside each
│           ├── mod.rs    shared chain-profile mirror + widen/parse helpers
│           ├── tx/       decode, structure, validity, fee, dust, diff, edits
│           ├── psbt/     inspect, combine, finalizability, finalize, edits
│           ├── script/   assemble/disassemble with typed items
│           ├── sighash/  digest explanation + signature verification
│           ├── address/  decode/compare, all forms of one pubkey
│           ├── key/      WIF/xkey inspection (no secret ever crosses)
│           └── node/     probe request shape + report mirrors (the network
│                         call is the host layer's, not a bridge function)
└── build-tools/
    └── install-flutter/  pinned SDK installer + the linux-arm64 finding
```

## Bridge conventions

- `unsafe` is crate-level `allow` in `anvil-ui-bridge` ONLY so the
  generated `frb_generated.rs` dispatcher compiles; the hand-written
  `api/` modules are unsafe-free and stay that way. When codegen lands,
  the `frb_generated` module carries its own allow block (see `lib.rs`).
- `BridgeError:Rejected { detail }` is the only error: the phase is
  stateless, engine `Display` strings render verbatim in the UI.
- Engine types that cannot be named from here (not re-exported by an
  engine crate) travel as their `Debug` spelling with a `TODO(api)` to
  widen the engine's re-export later.
- Regenerate BOTH sides together (Dart bindings + Rust glue); a one-sided
  regen breaks the id/hash pairing.

## UI-to-CLI parity mapping

Every UI action maps to its CLI command (the CLI PARITY invariant: the UI
feature set is a subset of the CLI's, always). The table is read
bridge-side: one row per public api function in
`client/anvil-ui-bridge/src/api/`, naming the runnable CLI command it
corresponds to. Rows marked **PARITY-GAP** expose a capability NO CLI
command has yet: surfacing one in the app would break the invariant
until the CLI gains the op (flagged to the orchestrator; do not surface
them in the app). The mapping is checked at release.

| Bridge api fn | CLI command (runnable) |
|---|---|
| `api::init_app` | none (bridge lifecycle bootstrap, not a UI capability) |
| `api::chain_profiles` | the `--profile NAME` flag every command takes (the parser echoes the valid names) |
| `api/tx::tx_decode` | `anvil tx decode <TX|-> [--profile NAME] [--format json]` |
| `api/tx::tx_structure` | `anvil tx decode <TX|-> --structure` |
| `api/tx::tx_validity` | `anvil tx validate <TX|-> --profile NAME` |
| `api/tx::tx_fee` | `anvil tx decode <TX|-> --prevout TXID:VOUT:SATS...` (the fee view; `tx validate --prevout` too) |
| `api/tx::tx_dust` | `anvil tx dust <TX|-> --profile NAME [--format json|human]` |
| `api/tx::tx_diff` | `anvil tx diff <A|-> <B|->` |
| `api/tx::tx_edit_add_input` | `anvil tx edit add-input TXID VOUT SCRIPTSIG SEQ --tx ...` |
| `api/tx::tx_edit_remove_input` | `anvil tx edit remove-input IDX --tx ...` |
| `api/tx::tx_edit_replace_input` | `anvil tx edit replace-input IDX TXID VOUT SCRIPTSIG SEQ --tx ...` |
| `api/tx::tx_edit_reorder_input` | `anvil tx edit reorder-inputs ORDER... --tx ...` |
| `api/tx::tx_edit_add_output` | `anvil tx edit add-script-output SCRIPTHEX SATS --tx ...` (raw scriptPubKey hex on both sides; `add-output` also takes addresses) |
| `api/tx::tx_edit_remove_output` | `anvil tx edit remove-output IDX --tx ...` |
| `api/tx::tx_edit_replace_output` | `anvil tx edit replace-output IDX SCRIPTHEX SATS --tx ...` |
| `api/tx::tx_edit_reorder_output` | `anvil tx edit reorder-outputs ORDER... --tx ...` |
| `api/tx::tx_edit_set_version` | `anvil tx edit set-version V --tx ...` |
| `api/tx::tx_edit_set_locktime` | `anvil tx edit set-locktime LT --tx ...` |
| `api/tx::tx_edit_set_sequence` | `anvil tx edit set-sequence IDX SEQ --tx ...` |
| `api/psbt::psbt_inspect_base64` | `anvil psbt inspect <PSBT|-> --profile NAME --encoding base64` |
| `api/psbt::psbt_inspect_hex` | `anvil psbt inspect <PSBT|-> --profile NAME --encoding hex` |
| `api/psbt::psbt_combine` | `anvil psbt combine <A|-> <B> [MORE...]` |
| `api/psbt::psbt_finalizability` | `anvil psbt inspect` (the per-input missing-for-finalization report; `anvil psbt finalize` refuses typed) |
| `api/psbt::psbt_finalize` | `anvil psbt finalize <PSBT|->` (the verdict carries the extracted transaction) |
| `api/psbt::psbt_add_output` | `anvil psbt edit add-script-output SCRIPTHEX SATS --psbt ...` (also `add-output ADDR\|SCRIPT`) |
| `api/psbt::psbt_set_value` | `anvil psbt edit set-value IDX SATS --psbt ...` |
| `api/psbt::psbt_set_script_pubkey` | `anvil psbt edit set-script-pubkey IDX SCRIPTHEX --psbt ...` |
| `api/psbt::psbt_set_redeem_script` | `anvil psbt edit set-redeem-script IDX SCRIPTHEX --psbt ...` |
| `api/psbt::psbt_set_witness_script` | `anvil psbt edit set-witness-script IDX SCRIPTHEX --psbt ...` |
| `api/psbt::psbt_set_locktime` | `anvil psbt edit set-locktime LT --psbt ...` |
| `api/psbt::psbt_set_sequence` | `anvil psbt edit set-sequence IDX SEQ --psbt ...` |
| `api/psbt::psbt_add_op_return` | `anvil psbt edit add-op-return DATAHEX --psbt ...` |
| `api/script::script_assemble` | `anvil script assemble <TOKENS> [--mode non-minimal]` |
| `api/script::script_disassemble` | `anvil script disassemble <HEX>` |
| `api/sighash::sighash_explain` | `anvil sighash explain <TX|-> --input N [--sighash-type NAME] [--prevout TXID:VOUT:SATS:SCRIPT]` |
| `api/sighash::sighash_verify` | `anvil sighash explain ... --sig SIG --pubkey KEY` |
| `api/address::address_decode` | `anvil address decode <ADDR> --profile NAME` |
| `api/address::address_compare` | `anvil address compare <ADDR_A|-> <ADDR_B|-> --profile NAME [--format json|human]` |
| `api/address::address_from_pubkey` | `anvil key inspect - --profile NAME` (all five address kinds of one key) and per-form `anvil address encode p2wpkh\|p2sh-p2wpkh\|p2tr <PUBKEY> --profile NAME` |
| `api/key::key_wif_inspect` | `anvil key inspect - --profile NAME` (WIF input) |
| `api/key::key_xkey_inspect` | `anvil key inspect - --profile NAME` (xprv/xpub input) |
| `api/node` mirror shapes (`ProbeRequestFrb`, `ProbeReportFrb`, ...) | `anvil node probe <HOST> <PORT> --profile NAME [--timeout SECS]` (the network call is the host layer's, not a bridge fn) |
| **Bridge-gap**: signing | `anvil psbt sign ... -` and `anvil sign message ... -` exist on the CLI; there is NO `api/sign` module this phase (the rule above); deferred with the app crate (no arm64 Flutter SDK on this host, `build-tools/install-flutter/README.md`) |

CLI-only surface the bridge does not mirror this phase (no UI capability
exists for it, so no row above): `tx replay-mark`, `tx to-psbt`,
`tx rbf-check`, `tx cpfp`, `tx replay-check`, `psbt extract` as a
standalone op, `psbt edit add-multisig-output`, `script inspect`,
`key derive`, `key decompress`, and every `anvil rpc` command.

## Codegen runbook (resume on a supported host)

1. Install the pinned SDK: `./build-tools/install-flutter/install-flutter.sh`
   (Linux x64 / macOS; the linux-arm64 host cannot).
2. Install the matching codegen binary: `flutter_rust_bridge_codegen`
   version-pinned to the runtime crate (`=2.13.0` in `Cargo.toml`; the
   runtime and codegen must match or the generated ids drift).
3. Scaffold `anvil-ui/` (pubspec pins `flutter_rust_bridge: 2.13.0`), then
   from `anvil-ui/`: `flutter pub get && flutter_rust_bridge_codegen
   generate`. This writes `lib/bridge/**` and
   `../anvil-ui-bridge/src/frb_generated.rs`; uncomment the module block
   in `anvil-ui-bridge/src/lib.rs` and run `cargo fmt --all`.
4. `./do_checks.sh`: the flutter half (analyze, test, codegen
   freshness) activates automatically once the SDK and `anvil-ui/`
   exist.

## Gates

`./do_checks.sh [all|rust|flutter]`: default all:

- **rust** (runs today, everywhere): `cargo fmt --check`, `cargo clippy
  --all --all-targets -- -D warnings`, `samlinter`, `cargo nextest run
  --all`.
- **flutter** (blocked until the SDK exists on a supported host):
  `dart format --set-exit-if-changed`, `flutter analyze` (zero findings),
  `flutter test`, and a codegen-freshness check that regenerates both
  sides and diffs against the committed outputs (restoring them on
  mismatch, so the gate never mutates the tree).

## Deferred (tracked, not forgotten)

- Web/e2e targets: deferred with the app crate; the 5-tab vertical slice
  runs on desktop targets first.
- The probe: the bridge api module is LANDED (`api/node/`: request shape +
  exhaustive report mirrors); the UI probe section is deferred with the
  app crate (no arm64 Flutter SDK on this host), and the actual network
  call is documented as the bridge runtime/host layer's job -- the api
  layer stays free of blocking I/O like every other module.
