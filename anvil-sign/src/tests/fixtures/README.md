# fixtures

Captured protocol test vectors, byte-verbatim (immutable; RULES.md forbids
editing a captured fixture). Provenance for each file lives here.

## unified_sighash.json

- Source: https://raw.githubusercontent.com/bitcoinknots/bitcoin/v29.4.1.knots20260508/src/test/data/unified_sighash.json
- Repository tag: `v29.4.1.knots20260508` (Bitcoin Knots)
- SHA-256: `5c5e95fc1ab8ef9ce6b3cb6e76b8c74a987d182ebd01d8e2b98b6d0fbb26f630`
- Spec: BKIP-0001 sections 7 and 8.2, https://github.com/DarkWebDivingClub/bkips (`bkip-0001.md`)
- Fetched: 2026-12-21
- Layout: row 0 is the header; each row is
  `[scriptCode, rawTx, inIdx, hashType, scriptType, spentOutputs, sighash]`.
  The transaction is serialized without witness; `spentOutputs` is one
  `[amount, scriptPubKey]` pair per input; `sighash` is the raw hash bytes,
  not reversed (BKIP-0001 section 8.2).
- Contents: 166 vectors, 76 bare, 66 segwit v0, 12 taproot, 12 tapscript.
  The vectors carry no annex and no OP_CODESEPARATOR, so a runner supplies
  an absent annex and the codeseparator position `0xFFFFFFFF`, and derives
  the tapleaf hash for tapscript rows as `TapLeaf(0xc0 || scriptCode)`.
