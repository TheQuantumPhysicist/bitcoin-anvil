# Known limitations

- Status: Phases 1, 2, 4, and 5 landed (offline engine, PSBT/script workbench, node RPC surface, signing); last written 2026-12-20T23:16Z. Updated as implementation lands; this file must always reflect reality, not aspiration (spec section 25).

## Shipped surface (what exists today)

- Offline engine: raw tx decode + byte-level structural view, layered validity report (parse/structure/signature-material, never consensus or mempool claims), typed editing with signature-invalidation tracking on the tx AND PSBT layers, tx diff, exact-or-unknown fee view, script assembler/disassembler/inspector, address/key/WIF/BIP32 inspection + BIP32 derivation, sighash explain + verify, message signing, PSBT v0 parse/inspect/combine/finalize/extract/edit/sign, the minimal BIP 370 v2 codec, and taproot digest/signing at the anvil-sign engine layer (docs/PARITY_MATRIX.md carries each row's proof).
- Node surface (explicit user action only): `anvil node probe` and `anvil rpc check/utxos/fee/broadcast`. The broadcast is the ONE send path, gated by `--yes`; the dry run dials nothing.
- Verification at close-out: the offline gates (1136 root + 53 client tests green), the 34-case side-by-side Coinbin harness (`demo/harness/report.md`, exit 0), and the regtest harness against a pinned Bitcoin Core node (`demo/regtest/`, docs/TEST_PLAN.md section 9).
- Nothing here has been audited; do not trust it with funds (spec section 22).

## Open limitations (each holds today)

- XBT restrictive-side rejection is UNVERIFIED. The regtest harness proved the ONE-CHAIN propagation half of the replay recipe (marked and unmarked spends share one mempool and confirm in one block) and the structural verdicts against live mempool truth; it CANNOT show a marked transaction REJECTED on the restrictive side, because regtest shares Bitcoin's rules. No XBT profile variant exists yet (`ChainProfile` is the five Bitcoin-family networks; anvil-chain's policy module pins the XBT policy values to the future reference-node validation). The replay-protection claim stays closed until the pinned XBT reference node lands (docs/CHAIN_PROFILES.md "What stays UNVERIFIED", docs/TEST_PLAN.md section 9, PARITY_MATRIX section 5).
- The app crate is SDK-blocked. Flutter publishes no linux-arm64 SDK in any channel (pinned finding, verified 2026-02 against the official release manifest: `client/build-tools/install-flutter/README.md`), so `anvil-ui/` and the generated bindings do not exist; the bridge crate is complete and gated (53/53) without them. The named option is an x86_64 container/emulator for the Dart half (or Rosetta against the x64 SDK on an aarch64 Mac); until a supported host runs the codegen runbook (client/README.md), there is no GUI.
- Clap echoes a refused argv key-material value. The key slots accept `-` only (`stdin_only_key`, exit 2), so there is no argv form for key material anywhere; but when a value IS passed by argv (a mistake), clap's generic usage error quotes the refused value back into the error output (anvil-cli/CODEMAP.md, `cli/mod.rs::stdin_only_key`). The command never runs and no derived form prints; the mistyped value can still land in shell history and the terminal scrollback. Pre-existing clap rendering, not ours to format.
- Known shipped defect: `anvil rpc broadcast --yes` exits 3 on a SUCCESSFUL send -- the typed client parses Core's txid reply as null (anvil-rpc/src/methods/mod.rs `send_raw_transaction`). Reported, not owned here; the regtest harness asserts the node's mempool truth instead of the CLI's exit code (docs/TEST_PLAN.md section 9).
- Consensus-equivalent script execution is NOT claimed. The T5 trace is a step-level lab interpreter with two documented deviations (always-on numeric-operand minimality; signature-family opcodes stop at a typed boundary), not a consensus verdict (spec section 11). A consensus-exact verdict needs `bitcoinconsensus` (docs/DEPENDENCIES.md section 3), deliberately not bundled.
- Replay analysis reports UNKNOWN when evidence is insufficient (spec section 15).
- SIGHASH_UNIFIED unsupported: evaluated in T5 as a draft, non-deployed proposal; the mode layer refuses it as a typed error.
- No protection against a compromised OS or malicious hardware-wallet firmware (spec section 21).
- File-based I/O: transaction/PSBT input stays stdin `-`; the only file flags are the rpc `--config` files. The spec-18 `--in`/`--out` flags remain deferred (cli/mod.rs TODO).

## Planned deviations from Coinbin (final only after user approval)

- No brain-wallet or email/password key GENERATION. Recovery/inspection of legacy-derived keys may arrive in Phase 5 with loud warnings.
- No third-party blockchain APIs; no auto-broadcast; no donation outputs; no affiliate links (spec sections 2, 16).
- No AES-encrypted-WIF display scheme (Coinbin's custom `CryptoJS.AES` WIF wrapper is nonstandard; real BIP38 would be a separate review).
- Stealth address outputs (Coinbin v42) not planned initially.

## Phase 5 additions (T5: signing, PSBT v2, trace)

- Taproot script-path signing covers the standard BIP 342 spend path only: leaves containing OP_CODESEPARATOR or malformed pushes are typed refusals (`TaprootLeafScriptCodeSeparator`, `TaprootLeafScriptMalformed`), because a sighash mid-script code separator changes the digest preimage in ways the current digest layer does not expose. Key-path signing requires the prevout's P2TR output key to equal the tweaked key (`TaprootOutputKeyMismatch`) and refuses unspent-control/foreign control blocks.
- The BIP 341 wallet test-vector coverage is a representative subset (key-path entries with and without a merkle root, plus script-path trees of one to three leaves), not the full 87-entry file; the harness exists and the remainder can be added without code change.
- The script execution TRACE is a step-level interpreter, not a consensus verdict. Two documented deviations: (1) numeric-operand minimality is ALWAYS enforced, matching witness-validation rules, while Bitcoin Core's legacy `MINIMALDATA` policy flag relaxes it: scripts that are policy-valid but witness-invalid render as typed failures; (2) the signature-family opcodes (CHECKSIG/CHECKSIGVERIFY/CHECKMULTISIG/CHECKMULTISIGVERIFY/CLTV/CSV) stop with a typed `NeedsTransactionContext` after shape checks instead of executing; OP_CHECKSIGADD is refused as bad opcode outside tapscript. A consensus-exact verdict requires `bitcoinconsensus` (see DEPENDENCIES.md section 3), which is deliberately not bundled.
- The trace's step bound is 1000 recorded steps (a lab bound well under the consensus instruction ceiling); a pathological script stops with `Truncated`, which claims nothing about validity.
- PSBT v2 is structural only: parse/validate/serialize with BIP 370's vectors. The v2 sign/update/finalize workflow (BIP 370's roles: creator through extractor over v2 fields) is not implemented; the workflows run on v0. Unmodeled v2 fields (including BIP 371 taproot fields) are preserved verbatim and round trip, but are not interpreted.
- The v0 parse refuses v2-only GLOBAL fields (BIP 370 version-mixing vectors) but passes v2-only input/output field types through as unknowns, because BIP 174's own valid vectors use those types as unknown input fields; a strict refusal there would reject valid BIP 174 PSBTs.
