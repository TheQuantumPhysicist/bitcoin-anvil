# DESIGN

Project-specific conventions for the SHAPE of the product: the UI architecture,
the wasm/JS boundary, money and secret rendering, and the UI's texture.

- These are DESIGN conventions, not runtime invariants. A break costs clarity,
  trust, or safety-margin, not correctness.
- Code and tests win. On mismatch, fix this file and report it.
- Concise by design. Each point stays tight. No prose, no history.

## UI architecture

### D-1-1 - The UI computes in Rust, compiled to wasm
- Rule: the UI is static HTML + CSS + a Rust wasm module (wasm-bindgen, served
  by Trunk as a fully static `dist/`). All parsing, money math, hex handling,
  signing, and verdict formation run in the wasm module over the SAME engine
  crates the CLI uses. No Flutter, no Dart, no bridge codegen.

### D-1-2 - JavaScript is glue only
- Rule: JS owns event listeners and element handles. It owns no parsing, no
  state, no money handling, no hex, no verdict logic. The wasm layer builds and
  wires the DOM itself (the sam-qr-tool pattern); a parse or a calculation
  found in JS is a defect, the same class as logic-in-Dart was.

### D-1-3 - The UI surface is static, offline-capable, and honest about the network
- Rule: the built UI is a static file tree. Any static file server serves it;
  no backend, no telemetry. The UI performs no network request unless the user
  clicks one, and every request goes to the endpoint the user named on the
  page: the transaction builder's explorer fetch (one GET per missing parent
  transaction, carrying only the txids being spent) and the Broadcast page's
  four actions (the destination probe's getblockchaininfo and the armed
  send's sendrawtransaction, both to the user-named node RPC URL; the
  mempool.space broadcast lane's POST and its tip probe -- the user-named
  exception D-1-4 records; the node credentials are session-only and ride
  only inside the node requests). The
  program is used ONLINE in the browser: the page performs these network
  actions itself, and no copy anywhere in the UI names a command line. The
  wasm module never fetches for its own initiative, never transmits key
  material, and the copy beside each control says what the request carries.

### D-1-4 - A UI feature is earned by a CLI counterpart
- Rule: the UI's feature set is a subset of the CLI's (UI ⊆ CLI), mapped line
  by line in the client README. A capability ships in the CLI first; the UI
  surface calls the same engine path the CLI command uses.

### D-1-5 - Money is whole sats end to end
- Rule: amounts are integer sats in inputs, wasm types, and rendered output. A
  decimal BTC rendering must be labeled as a conversion of an exact sat amount,
  never the stored or transmitted value.

### D-1-6 - Secret inputs are visibly different and honest
- Rule: WIF/private-key/seed inputs are password-style, with the honesty panel
  (processed locally; not saved by Anvil; the browser, extensions or device may
  still expose the secret; keep your own backup). Autocomplete, spellcheck and
  persistence are disabled; secrets are never logged, echoed, or persisted; no
  safety badge the architecture cannot back.
### D-1-7 - The fee basis is the wasm build door's decision; the page supplies its inputs
- Rule: the fee basis (exact vs estimated) is decided in ONE place, the wasm
  build door's balance snapshot (`anvil-wasm/src/build/mod.rs`
  `balance_view_typed` + the `FeeBasis`/`FeeFigure` types). The page owns the
  decision's INPUTS only: the load-evidence field (`tx-load-evidence`, the
  hidden engine seam; the visible box `tx-load-hex` is the user's paste,
  never read), the row field vectors, and the selected rate. The page never re-derives a fee
  figure or a basis from its own arithmetic (D-1-2). The named seams, which
  admit no parallel copy:
  - `draft_is_loaded_unedited` (engine, pure): the exact basis's evidence;
    its pairing key covers the fields a load sets (outpoint, sequence,
    scriptSig, witness cells); the fill-supplied UTXO cells stay out on
    purpose.
  - `row_misses_fill_details` (engine, pure): the fill bar's completeness
    and the basis's amount-knowledge read the same two cells.
  - `tx_input_spend_weights_typed` (engine): the loaded transaction's own
    spend facts ride the estimate basis via `apply_loaded_spend_weights`,
    keyed by outpoint.
  - `tx_load_view_from_psbt_typed` (engine): the PSBT import's UTXO cells.
- The load evidence is HONEST in both directions: every consumer that reads
  `tx-load-evidence` decodes raw transaction hex, so a PSBT import normalizes
  the field to a transaction serialization at the load seam (the engine hands
  it over; the page stores it). For a signed PSBT that serialization is the
  transaction WITH the maps' final scriptSig/witness material applied -- the
  transaction as it stands, the same semantics a signed raw-hex load has. A
  load that stores a value its own fee coupling cannot decode silently
  downgrades the basis (INVARIANTS I-19).
- Apply/confirm paths (suggestions, plans, change editor) recompute their
  proposal at the strip's held basis with the loaded spend facts before any
  write; a recompute at a hardcoded basis is a defect (INVARIANTS I-21).
- The fee figure's label rides the `FeeFigure` tag exhaustively in the
  renderer (a new variant fails the build): Exact = "Fee:", ExactWithTarget =
  "Fee:" + "Target fee at N sats/vByte:", Estimated = the estimated label
  with the rate named, Absent = nothing. The size figure names its truth the
  same way.

## UI texture

### D-2-1 - Every capability is visible; nothing hides in Advanced
- Rule: all pages are in permanent navigation at once. Core workflows are never
  tucked behind expandable "Advanced" menus or exploratory clicking.

### D-2-2 - The chain profile is always visible and always matters
- Rule: the chain-profile selector sits in the header on every page. Changing
  it invalidates dependent results (re-verify before use).

### D-2-3 - Every input teaches
- Rule: every input carries a helper sentence stating what to enter, in the
  imperative voice ("Enter the raw transaction, redeem script, pubkey or WIF
  key…").

### D-2-4 - Results are inspection reports
- Rule: a result renders as heading → labeled reference rows →
  expandable evidence → verdict, the verdict box carrying the status
  badge before its Conclusion (the badge rides the severity surface;
  the severity visual grammar's four surfaces pick the look from the
  badge kind's own data). Computed facts (fee, size) render as
  read-only fields. Raw JSON is never the primary result.

### D-2-5 - Verdicts answer in four layers
- Rule: every verdict states Conclusion / Reason / Evidence / Next action, and
  distinguishes decoded from verified, unknown from rejected, consensus failure
  from relay-policy failure from unavailable information.

### D-2-6 - Errors are sentences that help
- Rule: an error names what failed in plain words, focuses the offending
  field, preserves the entered data, and offers the corrective action.

### D-2-7 - One primary button per state
- Rule: each page state exposes exactly one primary action, labeled by its
  consequence ("Broadcast transaction" appears only after an acceptance check).
  The verify → sign → broadcast progression is cross-linked and visible.

### D-2-8 - Pages start empty
- Rule: a form page renders zero rows until the user adds them. No pre-seeded
  example row on load.

### D-2-9 - Form state survives a refresh; secrets never do
- Rule: each page's non-secret form state persists across reloads (localStorage
  or equivalent), restored on load and invalidated by a chain-profile change.
  Secret inputs are NEVER persisted — D-1-6's honesty panel promises it; the
  persistence layer must exclude them structurally, not by convention. A
  public-KEY field's persistence rides its parse (the round-19 fix): the value
  stores only when it parsed as public key material of the field's shape, and
  the boot purges any stored value that no longer parses, so a private-shaped
  paste (an xprv into the xpub field) never reaches storage. A key-shaped ROW
  GROUP's cells ride the same parse (the round-20 fix): the multisig
  participants' cells store only parsed public keys, a refused cell stores
  empty at its own row position (the row structure survives, the refused
  bytes do not), the boot prune extends to the group's stored key, and a
  secret-shaped paste (WIF, xprv, mnemonic) renders its live refusal on the
  cell. Row groups whose cells are not key-shaped by design (transaction
  inputs/outputs, trace stack items: txids, sats, scripts, byte vectors)
  stay ungated -- a key parse there would break their documented persistence
  without protecting anything. A field whose material class FOLLOWS a
  select is gated KIND-AWARE (the round-21 fix): the Verify page's Data
  field persists only when the CURRENT kind treats it as public artifact
  material AND the value parses as that kind's material (the kind's own
  parse seam); with the secret kind (WIF) selected it IS a secret input
  and stores nothing, a secret-shaped value stores under no kind whatever
  the switch order, the boot prune purges any stored value that classifies
  secret-shaped, and switching the kind onto a held secret-shaped paste
  renders the live refusal with the field's visible control focused. The
  Sign page's session carry (the derived-key handoff, round-21) is
  session-only by construction: hidden carry fields marked
  `data-session-carry` survive page edits but never persist, die with the
  refresh, and are cleared explicitly on a profile change.

### D-2-10 - One shared row pattern
- Rule: repeatable row groups (inputs, outputs, keys, stack items) use ONE
  shared component: identical button styling, identical placement (the remove
  control at the row's end, one add control under the group), identical
  behavior. A row pattern that differs between two groups is a defect.
### D-2-11 - The fee surfaces agree because one door feeds them
- Rule: every fee-bearing surface (the strip line, the transaction checks
  checklist, the suggestions panel, the change editor, the build view)
  renders figures from the wasm door's own snapshot -- each surface calls
  `balance_view_typed` at the ONE held basis; the strip's refresh is the
  single writer of the strip's line, the checklist, and the suggestions;
  no surface computes a fee figure from its own arithmetic or at a diverging
  basis. Where the checklist's contract deliberately differs from the strip
  line's (coverage reads the loaded transaction's own fee at the exact
  basis), the divergence is stated in both places' copy, never silent
  (INVARIANTS I-21).

## Workspace and crates

- Dependency direction (arrow = "depends on"), from the crate manifests:
  - `randomness` -- the sanctioned RNG seam (`make_true_rng`/`make_pseudo_rng`), OS-entropy-backed. Depends on nothing internal.
  - `anvil-chain` -- chain/network profile registry: magic, base58 versions, bech32 HRP, activation heights, consensus/standardness policy sets. Depends on: `randomness`.
  - `anvil-script` -- Script: assembly, disassembly, structured inspection, script-number encoding, script hashing, the execution trace. Depends on: `randomness` (pure otherwise).
  - `anvil-core` -- transactions: parsing, serialization, byte-level structural view, construction, editing, comparison, fee arithmetic, sighash lab. Depends on: `anvil-chain`, `anvil-script`, `randomness`.
  - `anvil-keys` -- addresses and keys: base58check, bech32/bech32m, WIF, pubkeys, BIP32 inspect/derive. Depends on: `anvil-chain`, `anvil-script`, `randomness`.
  - `anvil-psbt` -- PSBT v0 (plus the minimal v2 codec): parse, edit, combine, finalize, extract, metadata preservation. Depends on: `anvil-chain`, `anvil-core`, `anvil-keys`, `anvil-script`, `randomness`.
  - `anvil-analysis` -- RBF/CPFP/replay/chain-rule verdicts. Depends on: `anvil-chain`, `anvil-core`, `randomness`.
  - `anvil-sign` -- optional software signing, isolated from the editing crates. Depends on: `anvil-chain`, `anvil-core`, `anvil-keys`, `randomness`.
  - `anvil-node` -- P2P reachability probe. Depends on: `anvil-chain`, `anvil-core`, `randomness`.
  - `anvil-rpc` -- the Bitcoin Core RPC client. Depends on: `anvil-chain`, `randomness`.
  - `anvil-network` -- the native Electrum wire client (TCP + TLS/TOFU). Depends on: `randomness`.
  - `anvil-cli` -- binary `anvil`, the thin edge over every library crate. Depends on: all of them.
  - `client/` -- its own workspace (own `Cargo.lock`, own gate) so the root lock stays network-denylist-clean:
    - `anvil-wasm` -- the export layer: one typed Rust door per UI capability over the engine crates; plain Rust in, serde types out. `doors.rs` holds the 71 `#[wasm_bindgen]` exports (the JS surface); `report.rs` the one InspectionReport shape (D-2-4/D-2-5); `error.rs` one always-renderable sentence; plus tx/psbt/script/sighash/address/key/sign/analysis/network/build modules and `seed/` (BIP 39 generation/check/derivation + `bip85.rs`, the BIP 85 apps). Boundary: serde-wasm-bindgen typed args structs in / typed report structs out (JSON strings rejected: no double-parse, no merged "invalid JSON" errors), u64 sats as BigInt so no value ever passes an f64. Every door is pure (no session, no storage, no threads); the ONE exception is the browser's own fetch on the user's explicit click to the user-named endpoint (D-1-3).
    - `anvil-ui` -- the static page: `index.html` (the twelve cards' exact copy), `style.css` (the design system), Trunk builds `anvil-ui/dist/`; the Rust side wires the DOM (web-sys) and renders the reports: `nav.rs`, `report_view.rs` (the one severity place), `rows.rs`, `pages/` (one state machine per card). A new engine field or enum variant fails the UI's build (exhaustive matches in the renderer and pages) until a human decides how it is shown.
  - `fuzz/` -- its own workspace: the cargo-fuzz targets.
- Crates are added in their phase, never speculatively.

## Engine

- Use `rust-bitcoin` (the `bitcoin` crate) as the wire/protocol engine: `Transaction`, `Script`, `Amount`/`SignedAmount`, varint, PSBT types, BIP32 types. Independently reviewed, consensus-vector tested, maintained; hand-rolling parsers reintroduces exactly the bug classes Coinbin has.
- We do NOT write parallel primitives. The crates above add the domain layer the engine crate lacks: restricted editing operations, structural byte view, fee arithmetic guards, structured decode reports.
- Type boundaries: `bitcoin::Transaction` is our transaction type. Editing goes through operations that validate after every mutation, never raw field mutation from CLI/UI.
- Version pin: `bitcoin 0.32.x` stable track (pulls `secp256k1 0.29.x`, `bech32 0.11.x`, `bitcoin_hashes 0.14.x`). The 0.33 series is beta (breaking `Xpriv` changes); revisit when stable.

## Security boundaries

- The engine crates (`anvil-chain`, `anvil-core`, `anvil-script`, `anvil-keys`, `anvil-psbt`, `anvil-analysis`) are offline and keyless: they compile and test with zero network code.
- `anvil-sign` is the only crate holding secret material. It is opt-in at the CLI level; CLI/UI flows work fully without it.
- `anvil-rpc`, `anvil-network`, and `anvil-node` are the only crates doing I/O. Library crates emit logs only; the subscriber lives in the binary.
- CLI and UI share the library surface; the UI layer adds zero protocol or crypto logic (D-1-1..D-1-4).
- Validity layering (spec section 7): parse-ok < structural-valid < signature-valid < consensus-valid < mempool-policy. Every operation reports which layer it checked; never present a decode as a validation.

## Errors, time, arithmetic

- Library crates: `thiserror` enums per crate, structured, no stringly errors. CLI: `anyhow` at the top edge only. `panic = "abort"` on dev/release; the test profile unwinds.
- Unknown data (unknown PSBT fields, unknown script types) is preserved and reported as unknown; never zeroed, never guessed (spec section 6).
- No `SystemTime::now()` in logic; injected time wrappers. Amounts: `bitcoin::Amount`/`SignedAmount` everywhere; no raw `u64` at boundaries; no floating point anywhere near money. No `as` casts; `From`/`TryFrom` only.
- Module conventions: `dir/mod.rs` + sibling `tests.rs`; tests next to the unit they test; golden vectors as fixture files under the owning crate's `tests/fixtures/` (never hand-edited after capture); a `CODEMAP.md` per crate.

## Chain profiles

- Governing rule (spec section 15): identical address formats never imply identical networks or validity.

| Profile | Purpose | Notes |
|---|---|---|
| Bitcoin mainnet | Primary target | |
| Bitcoin testnet3 | Development | |
| Bitcoin testnet4 | Development | Active, replaces testnet3 long-term. |
| Bitcoin signet | Development / scripted consensus | Includes mutabltnet-style custom signets via parameters. |
| Bitcoin regtest | Integration testing only | Used by the regtest harness (README.md Test). |
| XBT (BLAKE2b variant) | Investigation | `ChainProfile::Xbt`. The Bitcoin Knots BLAKE2b PoW hardfork (BKIP-0001), pinned to reference tag `v29.4.1.knots20260508`. Wire and address identity are byte-identical to Bitcoin mainnet: the fork's chaincfg (paulscode/btcd-blake2b `chaincfg/params.go`) keeps Bitcoin's network magic, base58 version bytes, and bech32 HRP unchanged. Its verified chain-specific consensus data (the BLAKE2b hardfork marker, the output-size restriction below) lives in `ConsensusRules` (anvil-chain), populated only from pinned sources. |

- Profile contents (each a typed value, not a bool soup): network identity (magic bytes, default RPC port, HRP, base58 version bytes for p2pkh/p2sh/wif/xpub/xprv); consensus rule set (activation heights per fork/rule, sighash algorithms, chain-specific restrictions -- the verified slice is the XBT marker + output-size limit; per-rule heights and the sighash set remain pending verification); standardness policy set (relay limits, distinct from consensus; `PolicyLimits` skeleton pending verified per-profile values); node RPC configuration (user-supplied); replay-relevant facts (which rules differ from Bitcoin mainnet and how).
- Rules: consensus vs policy is a type-level distinction (a violation reports which layer rejected it); never hardcode historical standardness limits as consensus rules; custom profiles are user-supplied parameters built from the same typed struct (Coinbin's version-byte-only "custom coin" editing is insufficient and is not reproduced); replay verdicts include UNKNOWN as a first-class result -- never claim replay protection without evidence.

### The BTC/XBT replay mark (the motivating use case)

- Use case: a BTC/XBT UTXO split with an existing hardware wallet lacking SIGHASH_UNIFIED. Import the unsigned spend, append a zero-value OP_RETURN mark, sign on the ordinary wallet, verify the transaction violates the XBT rule while valid on Bitcoin.
- Mechanism (verified from the pinned reference node's consensus source, bitcoinknots/bitcoin PR #359): every output's scriptPubKey is at most 34 bytes (`MAX_OUTPUT_SCRIPT_SIZE`), except OP_RETURN outputs which may reach 83 bytes (`MAX_OUTPUT_DATA_SIZE`); violation `bad-txns-vout-script-toolarge`, enforced in CheckTxInputs. An OP_RETURN carrying an 81-byte payload is an 84-byte minimally pushed script: CONSENSUS-INVALID on XBT. On Bitcoin the same output is consensus-valid -- the 83-byte number is a POLICY cap there, and modern Core (>= v29) has relaxed it; relay is the usual version-dependent standardness question, never a consensus one. A legacy-signed transaction carrying such an output is confirmable on Bitcoin and NOT confirmable on XBT: that asymmetry is the replay-mark selector for hardware wallets without SIGHASH_UNIFIED.
- The alternative for capable signers is SIGHASH_UNIFIED (BKIP-0001 section 7.5): a transaction whose signatures all opt in (hash-type byte bit 0x20) is not replayable onto Bitcoin, because Bitcoin lacks the bit. Its protection is ONE-DIRECTIONAL (XBT-signed cannot move to BTC) and TRANSACTION-level (a property of each signature set, not of the coin), and splitting a coin still needs an input that exists on one chain only. Verification is implemented (INVARIANTS.md); opt-in signing stays deferred.
- Bounded claims (stated so no one over-claims): the mark makes the MARKED transaction unconfirmable on XBT (84 > 83), so the marked side can only confirm on Bitcoin -- but a transaction without the mark replays on both chains exactly as before; protection attaches to TRANSACTIONS, not coins (the mark splits the SPEND; the shared UTXO keeps existing on both chains until each side's own transaction confirms); whether an input EXISTS on a chain is not decodable locally -- that is the caller's evidence (the wallet's or a node's), never a verdict of the recipe.
- Verification status: the restriction is transcribed exactly as profile data (`ConsensusRules::output_size_limit`) and as the analysis verdict (`anvil-analysis::chain_rule_verdict`, boundary table 33/34 non-OP_RETURN, 83/84 OP_RETURN, test-pinned); the Bitcoin-family half is VERIFIED-BY-REGTEST (marked + unmarked confirmed in one block on a pinned Core node; structural verdicts matched live mempool truth; the NonstandardOpReturnPayload warning is node-version-dependent -- read it against the recorded subversion). Open (optional, non-blocking): the LIVE rejection run against a pinned Knots-blake2b node (`-testactivationheight=blake2b@N`); the CLI `replay-check` mirror rendering the verdict fields.
- The command-level recipe: README.md's CLI section, example 1.

## Dependencies

- Policy: every dependency lands only through this review: record name/version/source/license/purpose/features/transitive tree/unsafe usage/build scripts BEFORE anything is treated as approved; versions verified against crates.io; locked builds; `cargo deny` gates (advisories deny, yanked deny; `deny.toml` modeled on the same author's nexus-trader setup, with `do_checks.sh` running fmt/clippy/nextest/deny); `cargo audit` output reviewed per release (findings block releases, not development); offline builds via `cargo fetch --locked` + a vendor directory once the set is approved (spec section 5).

Landed, root workspace (Phase 1 set, locked in `Cargo.lock`):

| Crate | Version | Provenance | Why | Notes |
|---|---|---|---|---|
| `bitcoin` | 0.32.103 (stable track) | rust-bitcoin organization, CC0-1.0 | Transaction/Script/Amount/BIP32 types, consensus serialization | serde feature enabled for CLI JSON. Pulls: `secp256k1 0.29.x`, `bech32 0.11.x`, `bitcoin_hashes 0.14.x`, `bitcoin-units`, `hex-conservative`. The 0.33 series is beta; stay on 0.32.x until stable. The 0.32 line's Psbt is v0-only -- BIP 370 v2 is implemented natively in anvil-psbt, no new dependency. |
| `secp256k1` | 0.29.x (pulled by bitcoin) | rust-bitcoin org; FFI to Bitcoin Core's C libsecp256k1 | ECDSA/Schnorr verification, key types | The reference implementation used by Bitcoin Core; built from source via `cc`. |
| `strum` | 0.28 | Peternator (MIT) | Derives for enum<->name, EnumIter per RULES.md | |
| `thiserror` | 2.x | dtolnay (Apache-2.0/MIT) | Library error enums | |
| `anyhow` | 1.x | dtolnay | CLI top-level error context only | Binary crate only. |
| `clap` | 4.6, default features off (std/help/usage/error-context/suggestions/derive) | clap-rs (Apache-2.0/MIT) | CLI argument parsing | |
| `serde` + `serde_json` | 1.x | dtolnay | JSON output of report structs | Reports are Serialize-only; no untyped `Value` at boundaries. |
| `rand` | 0.10 | rust-random (Apache-2.0/MIT) | Backs the internal `randomness` crate | |
| `rstest` | 0.29 (dev) | Michele Sevegnani | Table-driven + randomized tests | Dev-dependency. |
| `randomness` (internal) | path | this repo | Sanctioned RNG seam per RULES.md | OS-entropy true RNG, deterministic test RNG. |

Landed, client workspace (2026-12-23, user-approved):

- `bip39` 3.0.0 (the rust-bitcoin org's crate, rust-bip39 repo, CC0-1.0): BIP 39 mnemonics for the wasm seed-generation doors (`client/anvil-wasm/src/seed`) -- entropy-to-words, words-to-seed (PBKDF2-HMAC-SHA512, 2048 rounds), syntax/checksum check. `default-features = false, features = ["std"]`: English wordlist only, no `rand` (the engine draws its own OS entropy through the `randomness` seam), no `serde`, no `zeroize`. Transitives: `bitcoin_hashes` (unifies with the graph's 0.14 from `bitcoin`), `unicode-normalization` 0.1.26, `tinyvec` 1.13.3 -- exactly these three join the client lock. No unsafe, no build script. Same org + review culture as `bitcoin`; the parsing surface is bounded (2048 known words, fixed counts).
- The wasm32 OS-CSPRNG wiring rode the same approval: `getrandom` 0.4.4 (already in the lock via `rand` 0.10) gains the `wasm_js` feature target-gated (`cfg(target_family = "wasm")` in `client/anvil-wasm/Cargo.toml`), so `randomness::rngs::SysRng` draws the browser's Web Crypto in the wasm build. Native graphs never see the feature; no new lock entries ride it.

Awaiting owner approval (recorded before landing; NOT unblocked until the owner signs off):

- `rustls` exactly `=0.23.46` (rustls org, Apache-2.0/MIT / ISC): TLS for the native Electrum wire (remote servers, default port 50002). TLS is REQUIRED there and hand-rolling it is FORBIDDEN (I-6); `native-tls` was rejected (drags OpenSSL, a second C crypto stack). The crate is `#![forbid(unsafe_code)]`; the crypto provider is `ring` 0.17.14 (audited C/asm inside the provider, the same class as the already-landed libsecp256k1 FFI). Features: `default-features = false, features = ["ring", "std", "tls12"]` (many electrs offer only TLS 1.2). No wasm code path. Pin rationale: from 0.23.48 upstream deprecates the ring provider's entry point (`crypto::ring::default_provider`, a post-quantum note); bumping past it is an owner decision -- accept an `expect(deprecated)` at the one call site or move the provider to aws-lc-rs (heavier C build, needs cmake). Recorded so the bump is a decision, not a warning the gate waves through. Transitives: `ring` 0.17.14 (+ `untrusted`), `rustls-webpki` 0.103.x, `rustls-pki-types` 1.x, `zeroize`, `subtle`, `once_cell`; no build scripts beyond ring's cc build.
- `webpki-roots` 1.0.12 (rustls org, Apache-2.0/MIT/ISC): the Mozilla root store as compiled data (no runtime system-store reads, no network), backing the TOFU first-use public-CA check. Static data, zero code surface. `rustls-native-certs` rejected: runtime system-store reads, nondeterministic trust, platform churn, worse offline story than a pinned compiled bundle.
- `rcgen` 0.14.12 (rcgen contributors, Apache-2.0/MIT; dev-only): generates the self-signed test certificates for the TOFU tests in `anvil-network` (first-use records, reconnect matches, changed-cert refuses). `default-features = false, features = ["crypto", "pem", "ring"]`. Dev-dependency of anvil-network only; never in the binary's dependency path.
- `qrcodegen` 1.8.0 (Project Nayuki, MIT): renders the Seed QR matrix for a loaded mnemonic (a Seed QR IS the seed). Pure Rust, `#![forbid(unsafe_code)]`, no build script, zero dependencies; `encode_text`/`encode_binary` return `Result`, no panics on our bounded payloads.
- `rqrr` 0.9.3 (WanzenBug/contributors, (MIT OR Apache-2.0) AND ISC): pure-Rust QR decode from luminance data; `default-features = false` (the optional `image` stack stays OUT; pixels come straight from the browser's canvas read). Transitives: `g2p` 1.x, `lru` 0.12. Decodes an uploaded image's QR payload for the import flow.
- `zeroize` 1.9.2 (iqlusion-internal then RustCrypto, Apache-2.0/MIT): `Zeroizing` for QR payloads and intermediate buffers (the seed lanes' secret-hygiene contract). Pure Rust (volatile writes; no unsafe in the core paths), no-std, no build script. Already a transitive root-lock crate (via rustls); NEW to the client lock, hence its own row.
- Consumers: the rustls set -> `anvil-network` (one command: `anvil network electrum-fetch`); the security-regression lock scan (`anvil-cli/tests/security_regression.rs`) enforces rustls as the ONLY sanctioned network crate. The QR set -> `anvil-wasm` (the seed/qr module); `anvil-ui` sees none of the three.
- Rejected alternatives across these rows: `native-tls`/`openssl` (second C stack); `tokio`/`tokio-rustls` (an async runtime is forbidden -- the CLI is synchronous); `quinn`/`hyper`/`reqwest` (no role on the Electrum wire); hand-rolled TLS (forbidden). `quircs` (a C binding: second C build + unsafe FFI for no decode-quality gain at our sizes); `rxing` (the full barcode zoo, larger surface than one QR format needs); `jsQR` (rejected outright -- JavaScript on the page violates D-1-2); hand-rolled QR decode (forbidden by the no-homegrown rule's spirit).

Candidate (per phase, each reviewed before landing): `miniscript` (`rust-miniscript`, Phase 5, descriptor parsing/inspection -- separate review, same rust-bitcoin org). Decided since the candidate list was written: the Core RPC HTTP client is the hand-rolled std-TCP HTTP/1.1 stack in `anvil-rpc` (no TLS; the loopback/VPN assumption documented); the UI stack is the static HTML + wasm pair (D-1-1).

Rejected / not planned:

- Any blockchain API client (coinb.in, blockcypher, blockchair, chain.so): spec section 16 forbids third-party APIs.
- `openssl` / standalone `ring`: unnecessary; libsecp256k1 + `bitcoin_hashes` cover the primitive set.
- Any crate implementing Bitcoin script/tx logic from scratch (would duplicate rust-bitcoin).
- Procedural-macro-heavy stacks beyond the landed four.

Evaluated and deferred (T5; NONE of these was added):

- `bitcoinconsensus` (libbitcoinconsensus via the maintained Rust binding), for script-debugger consensus verdicts (spec section 11): it would give a C-linked consensus `VerifyScript` verdict but NOT a step-level trace; the trace module covers the lab with its deviations documented (INVARIANTS.md). Adding it later is additive (one typed verdict source), so nothing blocks it. NOT added: no C-library build dependency is taken without explicit approval.
- `miniscript`: T5's evaluation confirms there is no lighter dependency that implements the descriptor CHECKSUM and policy semantics correctly; stays a Phase 5 candidate requiring review, not landed.

Unsafe code inventory:

- Target: zero `unsafe` in our crates (RULES.md).
- Known transitive unsafe: the `libsecp256k1` FFI inside the `secp256k1` crate (upstream, C, audited by Bitcoin Core contributors). Documented, not added by us.

## Protocol references

- Always verify against primary sources before relying on a behavior (spec section 26).

Reference implementations:

- Coinbin (behavioral reference, pinned): https://github.com/OutCast3k/coinbin/ commit `cda4559cfd5948dbb18dc078c48a3e62121218e5` (v1.7 beta, MIT).
- Bitcoin Core: https://github.com/bitcoin/bitcoin
- rust-bitcoin: https://github.com/rust-bitcoin/rust-bitcoin
- libsecp256k1: https://github.com/bitcoin-core/secp256k1
- Sparrow (interop target): https://github.com/sparrowwallet/sparrow
- Shrike: https://github.com/privkeyio/shrike
- SamSigner: the BIP-85 implementation model for the seed-parity lanes (consulted, MIT-noted); its hand-rolled BIP32/base58/bech32 stay unported -- Anvil re-expresses everything over its own audited crates.

Specifications:

| Topic | BIP / doc |
|---|---|
| P2SH | BIP 16 |
| HD wallets | BIP 32 |
| Mnemonics | BIP 39 |
| CLTV | BIP 65 |
| Relative timelocks | BIP 68 |
| CSV | BIP 112 |
| RBF | BIP 125 |
| SegWit | BIP 141 |
| SegWit sighash | BIP 143 |
| SegWit serialization | BIP 144 |
| Bech32 | BIP 173 |
| PSBT | BIP 174 |
| Generic signed messages | BIP 322 |
| Schnorr | BIP 340 |
| Taproot | BIP 341 |
| Tapscript | BIP 342 |
| Bech32m | BIP 350 |
| PSBT v2 | BIP 370 |
| Taproot PSBT fields | BIP 371 |
| Deterministic entropy from a master root (the five apps) | BIP 85 |
| Multisig account derivation | BIP 48 |
| Account-key version twins (y/z + SLIP-0132 multisig registry) | SLIP-0132 |
| Seed QR (the standard behind the SeedQR work; spec copy via SamSigner's code -- the user's named reference, the remote spec unreachable) | SeedQR |

- SIGHASH_UNIFIED (BIP 118): NOT assumed active or specified; independently verify specification, implementations, and security considerations before any support (spec section 15).
- Vector sets relied on: the published bip-0085 test vectors (the seed-parity engine's pins, via SamSigner's port), the iancoleman-style reference behavior the seed workbench is judged against, and the Bitcoin Core release notes + `doc/` trees for policy/standardness behavior (mempool policy is not consensus).
