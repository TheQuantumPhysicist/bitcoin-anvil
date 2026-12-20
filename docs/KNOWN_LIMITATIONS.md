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
- SIGHASH_UNIFIED unsupported until its specification and security properties are independently verified.
- XBT (BLAKE2b) profile: rules UNVERIFIED until validated against a pinned reference node.
- No protection against a compromised OS or malicious hardware-wallet firmware (spec section 21).
- The application is not audited; docs must never claim otherwise (spec section 22).
