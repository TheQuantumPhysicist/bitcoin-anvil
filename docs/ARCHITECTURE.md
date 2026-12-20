# Architecture (proposed, pending approval)

- Status: Phase 0 proposal. No implementation exists yet.
- Authority: `.claude/bitcoin-anvil.md` sections 6 and 23. This doc refines it; the spec wins on conflict.

## 1. Workspace layout

Crates, dependency direction (arrow = "depends on"):

- `anvil-chain` -- network/chain profile registry: magic, base58 versions, bech32 HRP, activation heights, consensus/standardness policy sets. Depends on: nothing internal. Standing alone keeps profiles inspectable and testable.
- `anvil-core` -- transactions: parsing, serialization, byte-level structural view, construction, editing, comparison, fee arithmetic. Depends on: `anvil-chain` (validity layers need profile context).
- `anvil-script` -- Script: assembly, disassembly, structured inspection, script-number encoding, script hashing. Depends on: nothing internal (pure).
- `anvil-keys` -- addresses and keys: base58check, bech32/bech32m, WIF, pubkeys, BIP32 inspect/derive. Depends on: `anvil-chain`, `anvil-script`.
- `anvil-psbt` -- PSBT v0 (then v2): parse, edit, combine, finalize, extract, metadata preservation. Depends on: `anvil-core`, `anvil-keys`, `anvil-script`, `anvil-chain`.
- `anvil-sign` -- optional software signing, isolated from editing crates. Depends on: `anvil-core`, `anvil-keys`, `anvil-script`, `randomness`.
- `anvil-rpc` -- optional Bitcoin Core RPC client. Depends on: `anvil-chain` (+ minimal HTTP stack, decided in Phase 4).
- `anvil-cli` -- binary `anvil`, subcommands per spec section 18. Depends on: all library crates.
- `anvil-ui` -- Phase 3; framework undecided (its own dependency review).
- `randomness` -- internal RNG seam per RULES (`make_true_rng` / `make_pseudo_rng`), OS-entropy-backed. Pattern from the same author's nexus-trader workspace, adapted native-only.
- `tests/` (integration crate, later) -- golden fixtures, differential harness, security regression tests.

Phase discipline: Phase 1 creates `anvil-chain`, `anvil-core`, `anvil-script`, `anvil-keys`, `anvil-cli`, `randomness`. Crates are added in their phase, never speculatively.

## 2. Engine decision (the load-bearing one)

- Use `rust-bitcoin` (`bitcoin` crate) as the wire/protocol engine: `Transaction`, `Script`, `Amount`, `SignedAmount`, varint, PSBT types (`bitcoin::psbt`), BIP32 types.
- Reasons: independently reviewed, consensus-vector tested, maintained by the established Bitcoin Rust community; hand-rolling parsers reintroduces exactly the bug classes Coinbin has (see `docs/PARITY_MATRIX.md` section 6).
- We do NOT write parallel primitives. `anvil-core` adds the domain layer the crate lacks: restricted editing operations, structural byte view, fee arithmetic guards, structured decode reports.
- Version pin: `bitcoin 0.32.x` stable track (0.32.102 current), which pulls `secp256k1 0.29.x`, `bech32 0.11.x`, `bitcoin_hashes 0.14.x`. The 0.33 series is beta (breaking `Xpriv` changes); revisit when stable.
- Type boundaries: `bitcoin::Transaction` is our transaction type. Editing goes through `anvil-core` operations that validate after every mutation, never raw field mutation from CLI/UI.

## 3. Security boundaries

- `anvil-core`, `anvil-script`, `anvil-keys`, `anvil-psbt`, `anvil-chain` are offline and keyless. They compile and test with zero network code.
- `anvil-sign` is the only crate holding secret material. It is opt-in at the CLI level; CLI/UI flows work fully without it.
- `anvil-rpc` is the only crate doing I/O. Library crates emit logs only; the subscriber lives in the binary (RULES.md).
- CLI and future UI share the library surface; the UI layer adds zero protocol or crypto logic (spec section 6).
- Validity layering (spec section 7): parse-ok < structural-valid < signature-valid < consensus-valid < mempool-policy. Every operation reports which layer it checked; never present a decode as a validation.

## 4. Error handling shape

- Library crates: `thiserror` enums per crate, structured, no stringly errors.
- CLI: `anyhow` at the top edge only.
- `panic = "abort"` on dev/release profiles; test profile unwinds (RULES.md).
- Unknown data (unknown PSBT fields, unknown script types) is preserved and reported as unknown; never zeroed, never guessed (spec section 6).

## 5. Time and arithmetic

- No `SystemTime::now()` in logic; injected time wrappers (RULES.md).
- Amounts: `bitcoin::Amount` / `SignedAmount` everywhere; no raw `u64` at boundaries; no floating point anywhere near money (spec section 2).
- No `as` casts; `From`/`TryFrom` only (RULES.md).

## 6. Module conventions

- Per RULES.md: `dir/mod.rs` + sibling `tests.rs`; tests next to the unit they test; golden vectors as fixture files under the owning crate's `tests/fixtures/` (never hand-edited after capture).
- `CODEMAP.md` per crate once the crate exists, per RULES.md.

## 7. Decisions requiring user approval

1. rust-bitcoin as engine (section 2) - the central choice.
2. Crate set and phased creation (section 1).
3. `clap` (default features off) vs hand-rolled arg parsing for `anvil-cli`.
4. `serde` + `serde_json` enabled at the CLI edge for JSON output.
5. Internal `randomness` crate shape (section 1).
6. Project license (Coinbin is MIT; vectors ported with attribution require compatibility).
7. Deviations list accepted as final (docs/PARITY_MATRIX.md section 6).
