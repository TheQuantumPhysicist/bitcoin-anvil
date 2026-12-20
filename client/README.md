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
feature set is a subset of the CLI's, always). Rows land as the app's
sections are built; the mapping is checked at release.

| UI section | CLI command |
|---|---|
| probe section (host/port/profile in; reachability, node version, user agent, named services, height out) | `anvil node probe <HOST> <PORT> --profile NAME [--timeout SECS]` |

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
