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
| XBT (BLAKE2b variant) | Investigation | Implemented as `ChainProfile::Xbt` (anvil-chain). The chain is the Bitcoin Knots BLAKE2b PoW hardfork (BKIP-0001), pinned to reference tag `v29.4.1.knots20260508`. Wire and address identity are byte-identical to Bitcoin mainnet: the fork's chaincfg (paulscode/btcd-blake2b `chaincfg/params.go`) keeps Bitcoin's network magic, base58 version bytes, and bech32 HRP unchanged, so XBT addresses are byte-format-identical to BTC addresses. Its verified chain-specific consensus data (the BLAKE2b hardfork marker, the output-size restriction of section 4) lives in `ConsensusRules` (anvil-chain policy module), populated only from the pinned sources. |

## 2. Profile contents (each a typed value, not a bool soup)

- Network identity: magic bytes, default RPC port, HRP, base58 version bytes (p2pkh, p2sh, wif, xpub, xprv).
- Consensus rule set: activation heights per fork/rule (CSV, CLTV, SegWit, Taproot...), signature hash algorithms available, chain-specific restrictions. The verified chain-specific slice exists now (anvil-chain `ConsensusRules`): the XBT profile carries the BLAKE2b hardfork marker and the output-size restriction; the five Bitcoin-family profiles carry the empty rule set. Per-rule activation heights and the sighash set remain pending verification.
- Standardness policy set: relay limits (OP_RETURN bytes, script size, datacarry), nonmempool rules, distinct from consensus. Still a typed skeleton (`PolicyLimits`) pending verified per-profile values.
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
- The XBT rules this rides on are verified now: the output-size restriction comes from the pinned reference node's consensus source (Knots PR #359, constants 34/83), and the verify step is implemented as `anvil-analysis::chain_rule_verdict` (the XBT-violating and Bitcoin-acceptable sides in one replay-exposure report). The BLAKE2b activation height stays deployment configuration (`-testactivationheight=blake2b@N`, BKIP-0001 section 8); no universal chain constant exists to pin.

### Recipe: preventing BTC/XBT replay with an OP_RETURN mark

The two chains share the UTXO set and the address formats, so a signature
valid on one is valid on the other: anyone who sees your spend can rebroadcast
it to the other chain. The mark breaks that relationship by riding the XBT
chain's verified output-size restriction (the mechanism below), which makes
the marked transaction consensus-invalid on XBT while it stays
consensus-valid on Bitcoin.

MECHANISM (verified from the pinned reference node's consensus source): the
Bitcoin Knots BLAKE2b hardfork carries a consensus output-size restriction
(bitcoinknots/bitcoin PR #359): every output's scriptPubKey is at most 34
bytes (`MAX_OUTPUT_SCRIPT_SIZE`), except OP_RETURN outputs which may reach 83
bytes (`MAX_OUTPUT_DATA_SIZE`); the violation is
`bad-txns-vout-script-toolarge`, enforced in CheckTxInputs. An OP_RETURN
carrying an 81-byte payload is an 84-byte minimally pushed script (OP_RETURN
+ OP_PUSHDATA1 + length + data): CONSENSUS-INVALID on XBT. On Bitcoin the
same output is consensus-valid -- the 83-byte number is a POLICY cap there,
and modern Core (>= v29) has relaxed it; older nodes treat it as
non-standard, so relay is the usual version-dependent standardness question,
never a consensus one. A legacy-signed transaction carrying such an output is
therefore confirmable on Bitcoin and NOT confirmable on XBT: that asymmetry
is the replay-mark selector for hardware wallets without SIGHASH_UNIFIED.

The ALTERNATIVE for capable signers is SIGHASH_UNIFIED (BKIP-0001 section
7.5): a transaction whose signatures all opt in (hash-type byte bit 0x20) is
not replayable onto Bitcoin, because Bitcoin lacks the bit. Its protection is
ONE-DIRECTIONAL (XBT-signed cannot move to BTC; the doc does not claim the
reverse) and TRANSACTION-level (a property of each signature set, not of the
coin), and "splitting a coin still needs an input that exists on one chain
only". Anvil does not implement SIGHASH_UNIFIED yet (evaluated separately,
KNOWN_LIMITATIONS.md); the OP_RETURN mark below achieves the chain split with
ordinary signatures over an ordinary transaction shape.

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
- The CONSENSUS verdict of the mechanism is implemented and verified at the
  analysis-library layer: `anvil-analysis::chain_rule_verdict` implements
  the reference's CheckOutputSizes exactly, and the replay-exposure report
  carries each side's `ChainRuleVerdict` (the marked fixture transaction
  versus XBT names `XbtRestrictionViolated { size: 84, limit: 83 }` while
  Bitcoin mainnet is `Satisfied`; test-pinned in anvil-analysis replay
  tests). The CLI's `replay-check` rendering does not print these verdict
  fields yet: it verifies the mark's STRUCTURE (step 8's report), and its
  report mirror is extended when the CLI slice lands. The verdicts are
  library facts today, not CLI output.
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
- The mark's replay effect is bounded by three facts, all stated so no one
  over-claims it. FIRST, protection is one-directional in the practical
  sense that matters here: the mark makes the MARKED transaction
  unconfirmable on XBT (84 > 83), so the marked side can only ever confirm
  on Bitcoin -- but a transaction without the mark replays on both chains
  exactly as before. SECOND, replay protection attaches to TRANSACTIONS,
  not coins: the mark splits the SPEND, and "splitting a coin still needs
  an input that exists on one chain only" (BKIP-0001 section 7.5) -- the
  shared UTXO keeps existing on both chains until each side's own
  transaction confirms. THIRD, whether an input EXISTS on a chain is not
  decodable locally: the analysis reads transaction bytes, so "the coin
  exists on both chains" is the caller's evidence (the wallet's or a
  node's), never a verdict of this recipe.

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

What is verified at which layer, after this update:

- The restriction itself: verified from the pinned reference node's
  consensus source (bitcoinknots/bitcoin PR #359: consensus.h
  `MAX_OUTPUT_SCRIPT_SIZE{34}` / `MAX_OUTPUT_DATA_SIZE{83}`, tx_verify.cpp
  `CheckOutputSizes`, violation `bad-txns-vout-script-toolarge`),
  transcribed exactly as profile data (`ConsensusRules::output_size_limit`)
  and as the analysis verdict (`chain_rule_verdict`), with the boundary
  table (33/34 non-OP_RETURN, 83/84 OP_RETURN, first-byte classification)
  test-pinned in anvil-analysis.
- The Bitcoin-family half: VERIFIED-BY-REGTEST (the block above) -- the
  marked transaction confirms on a real Bitcoin node.
- What stays open (OPTIONAL now, not blocking the claim): a LIVE rejection
  run against a pinned Knots-blake2b node -- building the reference at tag
  `v29.4.1.knots20260508` with `-testactivationheight=blake2b@N` and
  watching the node refuse the marked transaction with
  `bad-txns-vout-script-toolarge`. Regtest shares Bitcoin's UTXO set and
  rules, so it cannot show the restrictive side; the consensus-source
  verification above stands on the reference implementation's own code,
  and the live run would additionally exercise the deployed artifact
  end to end.
