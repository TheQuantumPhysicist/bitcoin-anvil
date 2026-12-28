# INVARIANTS

- The security invariants every change must hold, the threat model with each
  adversary mapped to the invariant that stops it, and the honest limitations.
- Baseline: spec sections 14, 21, 25. This file reflects reality, never
  aspiration; a stale claim here is a defect. Code and tests win on conflict.

## Assets

- Private keys / WIF / xprv / seed material entered by the user.
- Unsigned and signed transactions (their exact inputs, outputs, destinations, fees).
- PSBT metadata (derivations, redeem scripts) needed by external wallets.
- User trust: correct validity reporting (never claim valid when unverified).

## Invariants (the non-negotiables)

- I-1 Offline by default: fully functional offline; networking optional,
  explicit, user-named; no third-party APIs, ever. The one recorded
  exception: the Broadcast page's mempool.space lane (user-ordered,
  endpoint user-named, D-1-4's ledger).
- I-2 No telemetry: nothing about usage leaves the machine.
- I-3 No auto-broadcast: broadcasting is a separate explicit command/confirm
  flow (the dry run dials nothing; `--yes` sends exactly once); never on
  import/decode/edit/sign.
- I-4 No secret transmission: secrets never cross any I/O path, never in argv
  (stdin-only key slots), URLs, logs, errors, or clipboard automation. The
  words-copy button writes the mnemonic to the clipboard ONLY on the user's
  explicit press, with the on-page warning that browser extensions or the
  device may expose it -- the user-initiated copy the wire_words_copy flow
  warns about; no automation ever touches the clipboard.
- I-5 No float money: integer satoshi arithmetic everywhere.
- I-6 No homegrown crypto: reviewed, established primitives only (the
  rust-bitcoin/secp256k1 engine; any addition through DESIGN.md's
  Dependencies review).
- I-7 Layered honesty: every operation reports which validity layer it
  checked (parse < structure < signature-material < consensus < policy); a
  decode is never presented as a validation; UNKNOWN is a first-class
  answer; unknown data is preserved, never zeroed or guessed.
- I-8 No implicit transaction mutation: outputs are never added, removed, or
  modified implicitly; every mutation is an explicit operation with a diff;
  no default outputs of any kind.
- I-9 Signature honesty: per-input signature validity is tracked across
  edits; a modified signed transaction is never labeled valid; conflicting
  PSBT data is rejected with explicit errors (BIP 174 rules), never silently
  resolved; unknown fields preserved.
- I-10 Parser hardening: every parser is fuzzed; malformed input produces
  structured errors, never panics (`panic = "abort"` on production profiles).
- I-11 UI sandboxing: no HTML rendering of untrusted data; all UI logic runs
  in the wasm module over the engine crates (DESIGN.md D-1-1/D-1-2); no eval.
- I-12 Dependency discipline: dependencies land only through the recorded
  review plus owner approval (DESIGN.md Dependencies); committed lockfile;
  cargo-deny advisories gate; offline builds.
- I-13 Documented reality: documentation reflects actual implementation
  status; nothing here has been audited; do not trust it with funds
  (spec section 22).
- I-14 Fee basis honesty: every fee figure a surface renders states its
  basis. "Exact" only when the figure is the inputs-minus-outputs arithmetic
  over every supplied prevout amount; "estimated" (with the assumption
  named: the selected rate, the size model) whenever any input amount is
  absent. A bare fee number with no basis label is a defect.
- I-15 Exact whenever computable: when every input row's amount is
  supplied, the exact in-minus-out fee is shown; an estimate may render
  beside it as a labeled target, never instead of it. An estimate-only
  figure while all amounts are present is a defect; an "exact" claim while
  any amount cell is empty is a defect.
- I-16 One fill state: the fee basis reads the SAME cells the prevout fill
  writes (the amount and prevout-script cells) through one pairing, with no
  parallel state; the basis decision and the fill bar's completeness verdict
  cannot disagree about whether an amount is supplied.
- I-17 Integer sats at the fee surface: every fee figure is integer satoshi
  arithmetic end to end (rate math on the fixed-point milli basis, ceil to
  the whole sat, checked sums). I-5 applied to the fee chain.
- I-18 No stale fee across an edit: any change that can move a fee (amounts,
  outputs, size-affecting cells, signature-material cells, the selected
  rate, the load state, the chain profile) recomputes or clears every
  rendered fee figure in the same event; no async reply may overwrite a
  draft that moved under it (the revision guard).
- I-19 The load-to-build round trip keeps the basis: a loaded draft pairs to
  its loaded state by the fields the load set; the load evidence itself must
  be re-derivable from what the page persists, so the basis survives a
  reload. Both import shapes of one transaction (raw hex, PSBT) must land in
  the SAME coupling and agree on the basis -- a load that stores a value its
  own fee coupling cannot decode silently downgrades the basis and is a
  defect.
- I-20 PSBT-imported UTXOs count as supplied amounts: a PSBT import fills
  the amount and prevout-script cells wherever the PSBT carries UTXO data,
  and those cells count toward the exact fee exactly as a manual fill does;
  where it carries none, the estimate rules (I-15/I-16) hold for that input.
- I-21 One fee authority: every fee figure a surface shows comes from the
  wasm door's balance snapshot (`balance_view_typed`) computed at the ONE
  held basis -- never from page-side arithmetic; a recompute at a different
  basis is a defect. Apply/confirm paths recompute their proposal through
  the same door at the strip's basis with the loaded spend facts before any
  write.

## Threats and the invariants that enforce them

Coinbin evidence below comes from the pinned reference read (commit
`cda4559`); it motivates each mitigation.

| Threat | Coinbin evidence | Enforced by |
|---|---|---|
| Predictable key generation | All keys from `Math.random` pools (`coinjs.newPrivkey`); no `crypto.getRandomValues` anywhere | I-6: OS CSPRNG only (`secp256k1` keygen fed OS-entropy RNG); fail closed if unavailable; the Coinbin scheme rejected as a security deviation; tests that generation rejects weak entropy states |
| Private key exfiltration through the network | Keys never leave the browser in Coinbin, but UTXO lookups leak addresses to four third-party APIs | I-1, I-2, I-4: no third-party APIs at all; network only via explicit user-named RPC; secrets never cross any I/O path |
| Secrets in logs/URLs/errors | `?verify=` deep links can carry redeem scripts | I-4: no secrets in URLs, logs, errors, or clipboard automation; no URL parameters that carry key material |
| Auto-broadcast of crafted transactions | `?broadcast=` URL param fills and submits the form on page load | I-3: broadcasting is a separate explicit command/confirm flow; no URL-triggered actions; never broadcast on import/decode/edit/sign |
| Silent output substitution / fee theft | Mediator auto-fee output injected silently; donation default 0.001 BTC first output | I-8: never add, remove, or modify outputs implicitly; every mutation is an explicit operation with a diff; no default outputs of any kind |
| Signature invalidation gone unnoticed | Coinbin edits can silently invalidate signatures (no tracking) | I-9: track per-input signature validity across edits; display affected signatures after each change; refuse to label a modified signed tx as valid |
| Conflicting PSBT data silently resolved | Coinbin has no PSBT support | I-9: reject duplicate/conflicting keys with explicit errors (BIP 174 rules); preserve unknown fields |
| Malformed input causing panic/corruption | SIGHASH_SINGLE crash (legacy), segwit wrong-hash bug, no fuzzing | I-10: fuzz every parser; persist minimized regressions; `panic = "abort"`; adversarial-input test suite (spec section 20) |
| XSS via decoded data | Unescaped `.html()` insertion of API responses and script data | I-11 |
| DNS rebinding / CSRF on a local server | n/a (Coinbin is static) | I-11 plus loopback bind, Host/Origin validation, strict CSP, no eval |
| Wrong-chain transactions | Version-byte-only network switching (LTC/DOGE "support") | I-7: chain profiles carry full rule sets (DESIGN.md Chain profiles); explicit profile in every command; replay analysis reports unknown when evidence is missing |
| Replay attacks (BTC/XBT) | absent in Coinbin | I-7 plus the chain-comparison engine and the OP_RETURN replay mark (DESIGN.md Chain profiles); claims only with evidence (spec section 15) |
| Accidental fund destruction | Nonzero OP_RETURN possible without warning | I-7, I-8, I-5: zero-value default + unrecoverable warning; excessive-fee warnings; dust diagnostics; integer-satoshi arithmetic only |
| Compromised dependencies | Old bundled JS libs (CryptoJS 2.5.4 era), no lockfile, no audit | I-12: reviewed dependency set, committed lockfile, cargo-deny advisories gate, offline builds |
| Compromised release/build | Hand-maintained sha1sum, no CI | I-12 plus the reproducible-build procedure (README.md Build): locked builds, checksums on release |

## Explicitly out of scope (no protection claimed)

- Fully compromised operating system or malicious hardware-wallet firmware.
- User pasting secrets into the wrong tool or leaking their own WIF.
- Hardware wallet vendor backdoors; direct vendor integrations need separate review.
- Traffic correlation of a user's own node connection (the user controls transport, including Tor).

## Security regression tests (mandatory, per spec section 19)

Implemented as the binary-level regression suite (`anvil-cli/tests/security_regression.rs`):

- No network requests occur in offline mode (assert in the test harness).
- No unsolicited outputs added by any operation; no donation outputs ever.
- Invalid signatures never presented as valid; edits invalidate tracked signatures.
- Conflicting PSBT fields detected, never silently resolved.
- Unknown node responses cannot execute code (structured parsing only).
- No secrets in logs/URLs/error strings (assert over captured outputs).

## Limitations (each holds today)

Shipped surface (what exists today):

- Offline engine: raw tx decode + byte-level structural view, layered validity report (parse/structure/signature-material, never consensus or mempool claims), typed editing with signature-invalidation tracking on the tx AND PSBT layers, tx diff, exact-or-unknown fee view, script assembler/disassembler/inspector, address/key/WIF/BIP32 inspection + BIP32 derivation, sighash explain + verify, message signing, PSBT v0 parse/inspect/combine/finalize/extract/edit/sign, the minimal BIP 370 v2 codec, and taproot digest/signing at the anvil-sign engine layer.
- Node surface (explicit user action only): `anvil node probe` and `anvil rpc check/utxos/fee/broadcast`. The broadcast is the ONE send path, gated by `--yes`; the dry run dials nothing.
- Verification at close-out: the offline gates green, the 34-case side-by-side Coinbin harness exit 0 (`demo/harness/report.md`), and the regtest harness against a pinned Bitcoin Core node (`demo/regtest/`; at the 2026-12-20 close-out the offline gates counted 1136 root + 53 client tests; current counts live in HANDOFF.md).
- I-13: nothing here has been audited; do not trust it with funds.

Open limitations:

- XBT restrictive-side LIVE RUN is open (optional). The restriction itself is verified and implemented: the pinned reference node's consensus source (bitcoinknots/bitcoin PR #359, at Knots tag `v29.4.1.knots20260508`) caps every output's scriptPubKey at 34 bytes except OP_RETURN at 83 (`CheckOutputSizes`, violation `bad-txns-vout-script-toolarge`); it lands as profile data (`ChainProfile::Xbt` + `ConsensusRules::output_size_limit` in anvil-chain) and as the analysis verdict (`anvil-analysis::chain_rule_verdict`, boundary table test-pinned). What remains open is the OPTIONAL live rejection run: build the pinned Knots-blake2b node, configure `-testactivationheight=blake2b@N`, and observe the node refuse the marked transaction with its own error (regtest shares Bitcoin's rules, so it cannot show the restrictive side). The one-chain-input fact also stays a stated limit: input chain-existence is not decodable locally.
- Clap echoes a refused argv key-material value. The key slots accept `-` only (`stdin_only_key`, exit 2), so there is no argv form for key material anywhere; but when a value IS passed by argv (a mistake), clap's generic usage error quotes the refused value back into the error output (`cli/mod.rs::stdin_only_key`). The command never runs and no derived form prints; the mistyped value can still land in shell history and the terminal scrollback. Pre-existing clap rendering, not ours to format.
- Consensus-equivalent script execution is NOT claimed. The T5 trace is a step-level lab interpreter with two documented deviations (always-on numeric-operand minimality; signature-family opcodes stop at a typed boundary), not a consensus verdict (spec section 11). A consensus-exact verdict needs `bitcoinconsensus`, deliberately not bundled.
- Replay analysis reports UNKNOWN when evidence is insufficient (spec section 15).
- SIGHASH_UNIFIED: VERIFICATION implemented (`anvil_sign::unified_sighash`/`verify_unified`, all 166 Knots vectors at tag `v29.4.1.knots20260508`); opt-in SIGNING remains deferred -- no sign path takes the `0x20` byte, and BKIP-0001 section 7.4 height keying has no deployment to key to.
- No protection against a compromised OS or malicious hardware-wallet firmware (spec section 21).
- No memory erasure of secrets (spec section 14: the actual limitation). Secret material (WIF/xprv at the four `-`-only key slots, the RPC user/pass pair) is read from standard input into ordinary process memory (`String`) and is never zeroized; it also lives on in the feeding shell's scrollback and in intermediate copies inside the engine. What holds instead: secrets never sit in argv (no shell history, no /proc cmdline), nothing is logged, nothing is persisted, and no report or error echoes them.
- File-based I/O: transaction/PSBT input stays stdin `-`; the only file flags are the rpc `--config` files. The spec-18 `--in`/`--out` flags remain deferred (cli/mod.rs TODO).
- The CLI's `replay-check` rendering does not print the analysis library's chain-rule verdict fields yet: it verifies the mark's STRUCTURE; the verdicts are library facts (`anvil-analysis::chain_rule_verdict`), not CLI output.

Resolved limitation (recorded for the history):

- The historical app-crate blocker (Flutter publishes no linux-arm64 SDK in any channel; pinned finding verified 2026-02 against the official release manifest) is MOOT: the Flutter UI was dropped and the shipped UI is the static HTML + Rust wasm build (DESIGN.md D-1-1), built and e2e-tested on this aarch64 host.

Phase 5 additions (T5: signing, PSBT v2, trace):

- Taproot script-path signing covers the standard BIP 342 spend path only: leaves containing OP_CODESEPARATOR or malformed pushes are typed refusals (`TaprootLeafScriptCodeSeparator`, `TaprootLeafScriptMalformed`), because a sighash mid-script code separator changes the digest preimage in ways the current digest layer does not expose. Key-path signing requires the prevout's P2TR output key to equal the tweaked key (`TaprootOutputKeyMismatch`) and refuses unspent-control/foreign control blocks.
- The BIP 341 wallet test-vector coverage is a representative subset (key-path entries with and without a merkle root, plus script-path trees of one to three leaves), not the full 87-entry file; the harness exists and the remainder can be added without code change.
- The script execution TRACE is a step-level interpreter, not a consensus verdict. Two documented deviations: (1) numeric-operand minimality is ALWAYS enforced, matching witness-validation rules, while Bitcoin Core's legacy `MINIMALDATA` policy flag relaxes it: scripts that are policy-valid but witness-invalid render as typed failures; (2) the signature-family opcodes (CHECKSIG/CHECKSIGVERIFY/CHECKMULTISIG/CHECKMULTISIGVERIFY/CLTV/CSV) stop with a typed `NeedsTransactionContext` after shape checks instead of executing; OP_CHECKSIGADD is refused as bad opcode outside tapscript. A consensus-exact verdict requires `bitcoinconsensus`, deliberately not bundled.
- The trace's step bound is 1000 recorded steps (a lab bound well under the consensus instruction ceiling); a pathological script stops with `Truncated`, which claims nothing about validity.
- PSBT v2 is structural only: parse/validate/serialize with BIP 370's vectors. The v2 sign/update/finalize workflow (BIP 370's roles: creator through extractor over v2 fields) is not implemented; the workflows run on v0. Unmodeled v2 fields (including BIP 371 taproot fields) are preserved verbatim and round trip, but are not interpreted.
- The v0 parse refuses v2-only GLOBAL fields (BIP 370 version-mixing vectors) but passes v2-only input/output field types through as unknowns, because BIP 174's own valid vectors use those types as unknown input fields; a strict refusal there would reject valid BIP 174 PSBTs.

Planned deviations from Coinbin (final only after user approval):

- No brain-wallet or email/password key GENERATION. Recovery/inspection of legacy-derived keys may arrive in Phase 5 with loud warnings.
- No third-party blockchain APIs; no auto-broadcast; no donation outputs; no affiliate links (spec sections 2, 16).
- No AES-encrypted-WIF display scheme (Coinbin's custom `CryptoJS.AES` WIF wrapper is nonstandard; real BIP38 would be a separate review).
- Stealth address outputs (Coinbin v42) not planned initially.
