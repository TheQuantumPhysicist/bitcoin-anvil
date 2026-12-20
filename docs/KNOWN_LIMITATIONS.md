# Known limitations

- Status: Phase 1 implemented (offline transaction engine), last written 2026-12-20T17:25Z. Updated as implementation lands; this file must always reflect reality, not aspiration (spec section 25).

## Current (Phase 1 shipped)

- Shipped: raw tx decode + byte-level structural view, layered validity report (parse/structure/signature-material, never consensus or mempool claims), typed editing with signature-invalidation tracking, tx diff, fee arithmetic (exact when prevouts supplied, unknown otherwise), script assembler/disassembler, address/key/WIF/BIP32 inspection for 5 profiles, `anvil` CLI with JSON + human output.
- Not yet (later phases per TRACKS.md): PSBT, sighash lab, script debugger, node RPC, broadcasting, signing, GUI, chain-comparison engine.
- Signing does not exist yet; the tool never touches private keys beyond inspection/conversion.
- File-based I/O in the CLI is deferred (stdin `-` covers scripting today; file flags land with PSBT commands that need file formats).
- Nothing here has been audited; do not trust it with funds.

## Planned deviations from Coinbin (final only after user approval)

- No brain-wallet or email/password key GENERATION. Recovery/inspection of legacy-derived keys may arrive in Phase 5 with loud warnings.
- No third-party blockchain APIs; no auto-broadcast; no donation outputs; no affiliate links (spec sections 2, 16).
- No AES-encrypted-WIF display scheme (Coinbin's custom `CryptoJS.AES` WIF wrapper is nonstandard; real BIP38 would be a separate review).
- Stealth address outputs (Coinbin v42) not planned initially.

## Standing technical limitations (by design)

- Consensus-equivalent script execution is NOT claimed until validated against Bitcoin Core behavior and vectors (spec section 11); the script debugger is a later milestone.
- Replay analysis reports UNKNOWN when evidence is insufficient (spec section 15).
- SIGHASH_UNIFIED unsupported until its specification and security properties are independently verified. Evaluated (T5): deferred as a draft, non-deployed proposal; the mode layer refuses it as a typed error.
- XBT (BLAKE2b) profile: rules UNVERIFIED until validated against a pinned reference node.
- No protection against a compromised OS or malicious hardware-wallet firmware (spec section 21).
- The application is not audited; docs must never claim otherwise (spec section 22).

## Phase 5 additions (T5: signing, PSBT v2, trace)

- Taproot script-path signing covers the standard BIP 342 spend path only: leaves containing OP_CODESEPARATOR or malformed pushes are typed refusals (`TaprootLeafScriptCodeSeparator`, `TaprootLeafScriptMalformed`), because a sighash mid-script code separator changes the digest preimage in ways the current digest layer does not expose. Key-path signing requires the prevout's P2TR output key to equal the tweaked key (`TaprootOutputKeyMismatch`) and refuses unspent-control/foreign control blocks.
- The BIP 341 wallet test-vector coverage is a representative subset (key-path entries with and without a merkle root, plus script-path trees of one to three leaves), not the full 87-entry file; the harness exists and the remainder can be added without code change.
- The script execution TRACE is a step-level interpreter, not a consensus verdict. Two documented deviations: (1) numeric-operand minimality is ALWAYS enforced, matching witness-validation rules, while Bitcoin Core's legacy `MINIMALDATA` policy flag relaxes it — scripts that are policy-valid but witness-invalid render as typed failures; (2) the signature-family opcodes (CHECKSIG/CHECKSIGVERIFY/CHECKMULTISIG/CHECKMULTISIGVERIFY/CLTV/CSV) stop with a typed `NeedsTransactionContext` after shape checks instead of executing; OP_CHECKSIGADD is refused as bad opcode outside tapscript. A consensus-exact verdict requires `bitcoinconsensus` (see DEPENDENCIES.md section 3), which is deliberately not bundled.
- The trace's step bound is 1000 recorded steps (a lab bound well under the consensus instruction ceiling); a pathological script stops with `Truncated`, which claims nothing about validity.
- PSBT v2 is structural only: parse/validate/serialize with BIP 370's vectors. The v2 sign/update/finalize workflow (BIP 370's roles: creator through extractor over v2 fields) is not implemented; the workflows run on v0. Unmodeled v2 fields (including BIP 371 taproot fields) are preserved verbatim and round trip, but are not interpreted.
- The v0 parse refuses v2-only GLOBAL fields (BIP 370 version-mixing vectors) but passes v2-only input/output field types through as unknowns, because BIP 174's own valid vectors use those types as unknown input fields; a strict refusal there would reject valid BIP 174 PSBTs.
