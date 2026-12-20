# Chain profiles

- Status: Phase 0 design sketch. Implementation in Phase 1 (params) and Phase 4 (full rule sets).
- Governing rule: spec section 15. Identical address formats never imply identical networks or validity.

## 1. Initial profiles

| Profile | Purpose | Notes |
|---|---|---|
| Bitcoin mainnet | Primary target | |
| Bitcoin testnet3 | Development | |
| Bitcoin testnet4 | Development | Active, replaces testnet3 long-term. |
| Bitcoin signet | Development / scripted consensus | Includes mutabltnet-style custom signets via parameters. |
| Bitcoin regtest | Integration testing only | Used by the regtest test harness. |
| XBT (BLAKE2b variant) | Investigation | Spec section 15 asks for BLAKE2b/XBT support as a specific profile. Exact consensus rules, activation state, and signature scheme are UNVERIFIED; must be validated against the pinned reference node implementation before any claim. Marked "Needs verification" until then. |

## 2. Profile contents (each a typed value, not a bool soup)

- Network identity: magic bytes, default RPC port, HRP, base58 version bytes (p2pkh, p2sh, wif, xpub, xprv).
- Consensus rule set: activation heights per fork/rule (CSV, CLTV, SegWit, Taproot...), signature hash algorithms available, chain-specific restrictions.
- Standardness policy set: relay limits (OP_RETURN bytes, script size, datacarry), nonmempool rules, distinct from consensus.
- Node RPC configuration: user-supplied, per profile.
- Replay-relevant facts: which rules differ from Bitcoin mainnet and how (drives the Phase 4 comparison engine).

## 3. Rules

- Consensus vs policy is a type-level distinction (spec section 7, 9): a violation reports which layer rejected it.
- Never hardcode historical standardness limits as consensus rules.
- Custom profiles: user-supplied parameters built from the same typed struct (Coinbin's "custom coin" version-byte-only editing is insufficient and is not reproduced as-is).
- Replay analysis output: exists-on-both / exists-on-one / valid-on-both / signature-valid-on-both / consensus-violation / policy-violation / UNKNOWN. UNKNOWN is a first-class result; never claim replay protection without evidence.

## 4. Motivating use case (spec section 15)

- BTC/XBT UTXO split with an existing hardware wallet lacking SIGHASH_UNIFIED:
- Import unsigned tx spending shared UTXO -> add zero-value OP_RETURN with 81-byte payload (84-byte minimally pushed script) -> export PSBT -> sign on ordinary hardware wallet -> verify the tx violates the XBT rule while valid on Bitcoin.
- Requires the XBT profile's actual rules verified against a pinned node implementation first.

### Recipe: preventing BTC/XBT replay with an OP_RETURN mark

The two chains share the UTXO set and the address formats, so a signature
valid on one is valid on the other: anyone who sees your spend can rebroadcast
it to the other chain. If the chains disagree on a consensus rule that ONE
deliberately crafted transaction violates, that transaction can no longer be
replayed: the mark makes it invalid on the restrictive chain while it stays
consensus-valid on Bitcoin. The motivating form is a zero-value OP_RETURN
carrying an 81-byte payload: an 84-byte minimally pushed script (OP_RETURN +
OP_PUSHDATA1 + length + data).

Commands below are the shipped CLI surface; run them offline.

```sh
# 1. Export the unsigned spend from your wallet as a PSBT (Sparrow: Export
#    > Transaction). This step needs the wallet; the rest is local.

# 2. Inspect what you got: inputs (the shared UTXOs), outputs, fee view.
anvil psbt inspect <UNSIGNED-BASE64> --profile mainnet

# 3. Mark it: one zero-value OP_RETURN appended, nothing else touched.
#    Exactly one payload source is accepted -- there is no silent default:
#    --default-mark   the documented 81-byte payload (ASCII domain tag
#                     "bitcoin-anvil replay-mark v1" + zero padding)
#    --payload-hex H  exactly these bytes
#    --message TEXT   exactly the text's UTF-8 bytes
anvil psbt edit replay-mark --psbt <UNSIGNED-BASE64> --default-mark > marked.base64
#    stderr carries the JSON report. For the 81-byte default it warns
#    NonstandardOpReturnPayload: the mark is consensus-valid on Bitcoin but
#    above the 80-byte standard relay limit, so standard nodes may refuse to
#    relay the eventual transaction. The edit itself never refuses.

# 4. Re-inspect locally: the OP_RETURN output is the last output, value 0.
anvil psbt inspect "$(cat marked.base64)" --profile mainnet

# 5. Hand marked.base64 to the wallet/hardware: import, sign with the
#    ordinary hardware wallet (no SIGHASH_UNIFIED support needed -- the
#    signatures are ordinary ones over an ordinary transaction shape),
#    export the signed PSBT. This step needs the wallet and the device.

# 6. Back to local: combine (if more than one signer returned partial
#    signatures), finalize, and extract the raw transaction.
anvil psbt combine "$(cat marked.base64)" <SIGNED-BASE64> > combined.base64
anvil psbt finalize "$(cat combined.base64)" > finalized.base64
anvil psbt extract "$(cat finalized.base64)" > marked-tx.hex

# 7. Validate and read back the mark locally.
anvil tx validate "$(cat marked-tx.hex)" --profile mainnet
anvil tx decode "$(cat marked-tx.hex)" --profile mainnet   # the OP_RETURN row

# 8. Verify the mark locally (the replay-check step): the original spend
#    against the marked candidate. The expected verdict is `marked` with
#    the canonical mark counted once; `replayable-pair` means the mark is
#    missing, `same-tx` that nothing was appended, `distinct` that the two
#    transactions do not even share an outpoint.
anvil tx replay-check <ORIGINAL-TX-HEX|-> "$(cat marked-tx.hex)" --profile mainnet
```

Raw-transaction variant: when the wallet exported raw hex instead of a PSBT,
`anvil tx replay-mark <TX|-> --profile mainnet [--payload-hex HEX |
--message TEXT | --default-mark]` appends the same zero-value OP_RETURN and
prints the marked transaction hex plus a JSON report (payload size, vsize
before/after, the fee and its floor rate before/after when `--prevout
TXID:VOUT:SATS` values cover every input -- a zero-value mark never changes
the fee in satoshis, only the rate, and the report shows both). The marked
hardware-handoff PSBT then comes from the CLI itself:
`anvil tx to-psbt <MARKED-TX|-> --profile mainnet > marked.base64` (BIP 174
creator semantics; see the boundary note below).

Honest boundaries of today's surface:

- Local (offline): inspection, marking, construction, finalization,
  extraction, validation, decode, and the replay-check verification --
  steps 2, 3, 4, 6, 7, 8, plus the raw-tx variant's `to-psbt` construction.
- Needs the wallet/hardware: the initial unsigned PSBT export, the device
  signing, and the import of the signed PSBT -- steps 1 and 5.
- The raw-tx path's `to-psbt` construction records what the transaction
  itself knows and NOTHING else (BIP 174's creator role): outpoints and
  sequences; no UTXO information exists in a raw transaction, so the
  constructed PSBT carries none. A signing wallet that requires the input
  UTXO data needs it added (BIP 174's updater role) or supplied from the
  wallet's own view; the wallet that exported the raw transaction holds it.
  The wallet-exported-PSBT path of step 1 is unaffected (its UTXO data
  ships with the export).
- Whether the 81-byte mark actually violates the XBT chain's restriction
  (and which rule, and since which activation) is NOT verified by this
  recipe: the replay analysis that answers it is the Phase 4 deliverable
  and must be checked against the pinned reference node implementations.
  `anvil tx replay-check` (step 8) verifies the mark's STRUCTURE only --
  the marked candidate shares the original's outpoints and carries the
  mark -- and states that boundary in its report; until the pinned-node
  verification lands, treat the mark as a structural change whose replay
  effect is unproven; never claim replay protection without that evidence.

What the regtest harness has verified (VERIFIED-BY-REGTEST, the T4
harness of docs/TEST_PLAN.md section 9; `demo/regtest/run-regtest.sh`
captures per-step artifacts, node subversion included):

- The ONE-CHAIN propagation half of the recipe: against a real pinned
  Bitcoin Core node on regtest, an unmarked spend and a marked spend
  (zero-value OP_RETURN, 80-byte payload) both entered the same mempool
  and both confirmed in one block. The mark does not disturb the
  Bitcoin-family side of the recipe.
- The structural verdicts against live mempool truth: the conflicting
  same-input pair verified `replayable-pair`; the marked candidate
  verified `marked` with the canonical mark counted once (--default-mark,
  81-byte payload) and a custom payload counted as `other`; the BIP 125
  verdicts (`allowed` / `rejected` with both fee rules) predicted the
  node's real RBF replacement before the node performed it.
- The mark's POLICY boundary, as OBSERVED: the pinned node (Core 32.1)
  accepted and confirmed the canonical 81-byte mark under Core 29+'s
  relaxed OP_RETURN policy. The NonstandardOpReturnPayload warning above
  is therefore node-version-dependent: read it against the recorded
  subversion, not against history.

What stays UNVERIFIED: the XBT chain's own restriction rules. Regtest
shares Bitcoin's UTXO set and rules; it cannot show a marked transaction
being REJECTED on the restrictive side. That half of the recipe needs the
pinned XBT reference node implementation, and the replay-protection claim
stays closed until then.
