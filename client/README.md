# client/: the static web UI and its Rust wasm engine seam

Two crates, no framework:

- `anvil-wasm/`: the export layer - every UI capability as one typed
  Rust door over the engine crates (`anvil-core`, `anvil-psbt`,
  `anvil-script`, `anvil-keys`, `anvil-chain`, `anvil-analysis`,
  `anvil-sign`). Plain Rust in, serde types out.
- `anvil-ui/`: the static page - ten HTML cards + `style.css` + one Rust
  wasm crate that wires the DOM (web-sys) and renders the engine's
  inspection reports. Built with Trunk into `anvil-ui/dist/`.

The `client/` directory is its own cargo workspace with its own
`Cargo.lock`; the engine crates stay out of the root workspace's
dependency graph (the root's denylist tests must not see the UI's
wasm deps).

## The thin-UI rule (DESIGN.md D-1-1/D-1-2)

All wallet logic lives in the engine crates; the wasm layer adapts, the
JavaScript glue (Trunk's generated loader) does nothing else.

- every door is **pure**: no session, no storage, no network, no threads
  (spec section 2's non-negotiables);
- money is integer satoshis end to end (D-1-5): never a float; the
  boundary serializes u64 as BigInt (serde-wasm-bindgen), so no value
  ever passes through an f64;
- secrets enter as opaque strings through password inputs (D-1-6), go
  straight to the engine's parse seams, and no secret ever LEAVES the
  wasm: every rendered report is public facts;
- empty states are real data views, never stub placeholders;
- a new engine field or enum variant fails the UI's build (exhaustive
  matches in the renderer and pages) until a human decides how it is
  shown.

## Serialization: serde-wasm-bindgen (chosen; JSON strings rejected)

Doors take typed args structs and return typed report structs across
the boundary with `serde_wasm_bindgen`. Why not JSON strings: a string
door would double-parse (serde_json inside, manual `JSON.parse` in
glue), lose type errors to one merged "invalid JSON" sentence, and
invite per-door ad-hoc parsing. serde-wasm-bindgen keeps the boundary
typed: one `args::<T>()`/`out(&T)` pair for all 55 doors, u64 as
BigInt (exact sats), and failures surface as the specific field that
did not deserialize.

## Layout

```
client/
├── Cargo.toml            own workspace (anvil-wasm, anvil-ui)
├── Cargo.lock
├── do_checks.sh          the client gate (native half + wasm half)
├── samlinter.toml        per-workspace linter config (mirrors the root's)
├── anvil-wasm/           the export layer
│   └── src/
│       ├── lib.rs        module map + design note
│       ├── doors.rs      the 55 #[wasm_bindgen] exports (the JS surface)
│       ├── report.rs     InspectionReport: the D-2-4/D-2-5 report shape
│       ├── error.rs      WasmError (one sentence, always renderable)
│       ├── support.rs    hex/tx parse + widen/narrow helpers
│       ├── profile.rs    the chain-profile selector's data
│       ├── tx.rs         decode/structure/validity/fee/dust/diff + 12 edits + build
│       ├── psbt.rs       inspect/combine/finalizability/finalize/extract + 8 edits
│       ├── script.rs     assemble/disassemble/trace
│       ├── sighash.rs    digest explanation + signature verification
│       ├── address.rs    decode/compare, all forms of one pubkey
│       ├── key.rs        WIF/xkey inspection (public material only)
│       ├── sign.rs       the signing doors (secret enters, nothing leaves)
│       ├── analysis.rs   rbf/cpfp/replay
│       ├── network.rs    rpc request shapes + honest web verdicts
│       └── build.rs      the tx builder + multisig address builder
└── anvil-ui/             the static page
    ├── index.html        the ten cards' markup (the card copy, exact)
    ├── style.css         the design system
    ├── Trunk.toml        the release build (wasm32-unknown-unknown)
    └── src/
        ├── lib.rs        boot: panic hook, nav, all ten pages
        ├── dom.rs        element/listen/focus helpers
        ├── nav.rs        the permanent nav + chain-profile invalidation
        ├── report_view.rs the one report renderer (heading→badge→rows→evidence→verdict)
        └── pages/        one state machine per card
```

## UI-to-CLI parity mapping

Every UI action maps to its CLI command (the CLI PARITY invariant, D-1-4:
the UI feature set is a subset of the CLI's, always). The table is read
wasm-side: one row per public `#[wasm_bindgen]` door in
`client/anvil-wasm/src/doors.rs`, naming the runnable CLI command it
corresponds to. Rows marked **PARITY-GAP** expose a capability NO CLI
command has yet; do not surface them in the UI until the CLI gains the
op. The mapping is checked at release.

| wasm door | CLI command (runnable) |
|---|---|
| `chain_profiles` | the `--profile NAME` flag every command takes (the parser echoes the valid names) |
| `tx_decode` | `anvil tx decode <TX\|-> [--profile NAME] [--format json]` |
| `tx_structure` | `anvil tx decode <TX\|-> --structure` |
| `tx_validity` | `anvil tx validate <TX\|-> --profile NAME` |
| `tx_fee` | `anvil tx decode <TX\|-> --prevout TXID:VOUT:SATS...` (the fee view; `tx validate --prevout` too) |
| `tx_dust` | `anvil tx dust <TX\|-> --profile NAME [--format json\|human]` |
| `tx_diff` | `anvil tx diff <A\|-> <B\|->` |
| `tx_replay_mark` | `anvil tx replay-mark <TX\|->` |
| `tx_edit_add_input` | `anvil tx edit add-input TXID VOUT SCRIPTSIG SEQ --tx ...` |
| `tx_edit_remove_input` | `anvil tx edit remove-input IDX --tx ...` |
| `tx_edit_replace_input` | `anvil tx edit replace-input IDX TXID VOUT SCRIPTSIG SEQ --tx ...` |
| `tx_edit_reorder_input` | `anvil tx edit reorder-inputs ORDER... --tx ...` |
| `tx_edit_add_output` | `anvil tx edit add-script-output SCRIPTHEX SATS --tx ...` (raw scriptPubKey hex on both sides; `add-output` also takes addresses) |
| `tx_edit_remove_output` | `anvil tx edit remove-output IDX --tx ...` |
| `tx_edit_replace_output` | `anvil tx edit replace-output IDX SCRIPTHEX SATS --tx ...` |
| `tx_edit_reorder_output` | `anvil tx edit reorder-outputs ORDER... --tx ...` |
| `tx_edit_set_version` | `anvil tx edit set-version V --tx ...` |
| `tx_edit_set_locktime` | `anvil tx edit set-locktime LT --tx ...` |
| `tx_edit_set_sequence` | `anvil tx edit set-sequence IDX SEQ --tx ...` |
| `psbt_inspect_base64` | `anvil psbt inspect <PSBT\|-> --profile NAME --encoding base64` |
| `psbt_inspect_hex` | `anvil psbt inspect <PSBT\|-> --profile NAME --encoding hex` |
| `psbt_combine` | `anvil psbt combine <A\|-> <B> [MORE...]` |
| `psbt_finalizability` | `anvil psbt inspect` (the per-input missing-for-finalization report; `anvil psbt finalize` refuses typed) |
| `psbt_finalize` | `anvil psbt finalize <PSBT\|->` (the verdict carries the extracted transaction) |
| `psbt_extract` | `anvil psbt extract <PSBT\|->` |
| `psbt_edit_add_output` | `anvil psbt edit add-script-output SCRIPTHEX SATS --psbt ...` (also `add-output ADDR\|SCRIPT`) |
| `psbt_edit_set_value` | `anvil psbt edit set-value IDX SATS --psbt ...` |
| `psbt_edit_set_script_pubkey` | `anvil psbt edit set-script-pubkey IDX SCRIPTHEX --psbt ...` |
| `psbt_edit_set_redeem_script` | `anvil psbt edit set-redeem-script IDX SCRIPTHEX --psbt ...` |
| `psbt_edit_set_witness_script` | `anvil psbt edit set-witness-script IDX SCRIPTHEX --psbt ...` |
| `psbt_edit_set_locktime` | `anvil psbt edit set-locktime LT --psbt ...` |
| `psbt_edit_set_sequence` | `anvil psbt edit set-sequence IDX SEQ --psbt ...` |
| `psbt_edit_add_op_return` | `anvil psbt edit add-op-return DATAHEX --psbt ...` |
| `script_assemble` | `anvil script assemble <TOKENS> [--mode non-minimal]` |
| `script_disassemble` | `anvil script disassemble <HEX>` |
| `script_trace` | `anvil script inspect <HEX\|->` (the execution trace) |
| `sighash_explain` | `anvil sighash explain <TX\|-> --input N [--sighash-type NAME] [--prevout TXID:VOUT:SATS:SCRIPT]` |
| `sighash_verify` | `anvil sighash explain ... --sig SIG --pubkey KEY` |
| `address_decode` | `anvil address decode <ADDR> --profile NAME` |
| `address_compare` | `anvil address compare <ADDR_A\|-> <ADDR_B\|-> --profile NAME [--format json\|human]` |
| `address_from_pubkey` | `anvil key inspect - --profile NAME` (all five address kinds of one key) and per-form `anvil address encode p2wpkh\|p2sh-p2wpkh\|p2tr <PUBKEY> --profile NAME` |
| `key_wif_inspect` | `anvil key inspect - --profile NAME` (WIF input) |
| `key_xkey_inspect` | `anvil key inspect - --profile NAME` (xprv/xpub inspection is CLI-only; no UI path) |
| `key_derive_xprv` | `anvil key derive` (CLI-only; New Address accepts public keys only) |
| `sign_input_ecdsa` | `anvil sign ... -` (the raw-input signing path; see the note below) |
| `sign_input_schnorr` | `anvil sign ... -` (taproot key path) |
| `sign_input_script_path` | `anvil sign ... -` (taproot script path) |
| `sign_psbt_input` | `anvil psbt sign ... -` |
| `sign_message` | `anvil sign message ... -` |
| `analysis_rbf` | `anvil tx rbf-check <A\|-> <B\|-> --prevout ...` |
| `analysis_cpfp` | `anvil tx cpfp <TX\|-> --target RATE --prevout ...` |
| `analysis_replay` | `anvil tx replay-check <A\|-> <B\|->` |
| `node_probe_request` | `anvil node probe <HOST> <PORT> --profile NAME [--timeout SECS]` (the network call is the host layer's, not a wasm door) |
| `rpc_broadcast_request` | `anvil rpc broadcast <TX\|-> --yes` (the browser never sends; the door shapes the request and says so) |

Signing doors exist because the Sign card requires them; the wasm layer
keeps the same discipline as the CLI: the secret enters once, is handed
straight to `anvil-sign`, and only the signature and public material are
rendered.

CLI-only surface no UI capability exists for (no row above): `tx
replay-mark` is mirrored (above), while `tx to-psbt`,
`psbt edit add-multisig-output`, `key decompress`, and every remaining
`anvil rpc` subcommand stay CLI-only this phase.

## Pages (the ten design cards)

| Page (nav) | wasm doors used |
|---|---|
| Open Wallet | `key_wif_inspect` |
| New Address | `address_from_pubkey` (no key generation or xprv derivation) |
| MultiSig Address | `multisig_address_typed` (participant public keys) |
| Create Transaction | `tx_edit_*`, `tx_fee`, `tx_diff` (the builder) |
| Verify | `tx_decode`/`tx_validity`, `address_decode`, `script_disassemble`, `key_wif_inspect` |
| Sign | Sighash Explain is inside authorization review, not a standalone page: `sighash_explain`, `sighash_verify`, `sign_input_*`, `sign_psbt_input` |
| Broadcast | `rpc_broadcast_request` (honest not-sent verdict) |
| Analysis | `tx_fee`, `tx_dust`, `analysis_rbf`, `analysis_cpfp`, `analysis_replay` |
| Script Trace | `script_trace` |
| PSBT Workbench | `psbt_inspect_*`, `psbt_combine`, `psbt_finalizability`, `psbt_finalize`, `psbt_extract`, `psbt_edit_*` |

## Gates

`./do_checks.sh [all|native|wasm]`: default all.

- **native**: `cargo fmt --check`, `cargo clippy -p anvil-wasm
  -p anvil-ui --all-targets -- -D warnings`, `samlinter`, and the test
  battery (`cargo test -p anvil-wasm`): 26 tests over the committed
  Coinbin fixtures (public captured vectors - decode/validity/dust/fee/
  edit/build/sighash/verify/script/address/WIF/profiles/PSBT/shape).
  The `-p` scoping keeps the UI's engine path dependencies out of the
  root gate; they belong to the root.
- **wasm**: `trunk build --release` - the release wasm
  (panic=abort) the browser actually runs must compile.

## Browser e2e

`demo/e2e/run-e2e.sh` serves `anvil-ui/dist/` and drives the app in a
containerized headless Chromium over CDP: load (permanent nav + chain
profiles), Verify-decode (fixture facts asserted against the report's
own rows), dust analysis, WIF open-wallet, and the broadcast page's
honest not-sent verdict. Artifacts (screenshots + driver log) land in
`demo/e2e/artifacts/<RUN_ID>/`.
