# Feature parity matrix: Coinbin -> Bitcoin Anvil

- Reference: Coinbin pinned commit `cda4559cfd5948dbb18dc078c48a3e62121218e5` (v1.7 beta, MIT).
- Source of this matrix: full read of `js/coin.js`, `js/coinbin.js`, `index.html`, `test.html` at the pinned commit.
- Status column: planned phase (per `.claude/bitcoin-anvil.md` section 23), or `never` for rejected features.
- Implementation status is annotated per landed row in the Notes / deviations column (`Implemented: ...` naming the seam); rows without the annotation are not implemented yet.

## 1. Key and address operations

| Coinbin feature | Coinbin implementation | Bitcoin Anvil plan | Notes / deviations |
|---|---|---|---|
| New key pair (compressed / uncompressed) | `coinjs.newKeys`, entropy pool of `Math.random` + browser env strings, SHA-256 whitened | Phase 1 (address/key inspection), Phase 5 (generation) | Generation uses OS CSPRNG only. Coinbin entropy scheme rejected. |
| Pubkey decompression (standalone) | `coinjs.pubkeydecompress` | Phase 1 | Implemented: `anvil key decompress <PUBKEY|->` (anvil-keys pubkey seam; either serialized form in, the 65-byte uncompressed hex out; malformed keys are typed data refusals, not Coinbin's bare `false`). Harness-verified (demo/harness): the fixture case byte-MATCHes Coinbin's `pubkeydecompress`. |
| Brainwallet (text seed -> key) | `#newBrainwallet`, `#newSegWitBrainwallet`, `#newHDBrainwallet` | Recovery decode only, Phase 5, never generation | Spec section 13 forbids recommending brain wallets. |
| Email+password wallet (50x SHA-256) | `coinbin.js` wallet tab | Recovery decode only, Phase 5, never generation | Fast unsalted KDF, brute-forceable. |
| AES-256 passphrase-encrypted WIF display | `CryptoJS.AES.encrypt(wif, pass)` (not BIP38) | Not planned | Custom scheme, not an interoperable standard. Evaluate real BIP38 later if requested. |
| WIF encode/decode (both prefixes) | `coinjs.privkey2wif`, `wif2address`, `wif2pubkey` | Phase 1 | Straight port, all chain profiles. Harness-verified (demo/harness): decode paths byte-MATCH (privkey/address/pubkey + compression flag); the encode direction is a documented deviation - Anvil never prints secret material. |
| P2PKH address from key / hash160 | `coinjs.pubkey2address`, `scripthash2address` | Phase 1 | Harness-verified (demo/harness): decode and the encode direction byte-MATCH (`anvil address encode p2pkh`, compressed and uncompressed-key fixtures). |
| Base58 decode/encode round trip | `coinjs.base58encode/decode` | Phase 1 | |
| SegWit v0: P2WPKH bech32 + P2SH-P2WPKH | `coinjs.bech32Address`, `segwitAddress` | Phase 1 (addresses) | Harness-verified (demo/harness): the P2SH-P2WPKH redeem script (OP_0 program) MATCH, the bech32 program round trip MATCH, and both address encode directions MATCH (`anvil address encode p2wpkh` / `p2sh-p2wpkh`). |
| P2WSH address | test vector only (P2WSH creation absent from tx builder) | Phase 1 | Full support, unlike Coinbin. |
| Bech32m (BIP350) / witness v1 | absent | Phase 1 (encoding), Phase 5 (taproot addresses) | |
| BIP32 xprv/xpub inspect + derive | `coinjs.hd()` (master = `SHA256(passphrase)` or RNG; no BIP39) | Phase 1 (inspect), Phase 5 (derivation) | BIP39 evaluated separately in Phase 5. |
| BIP39 mnemonics | absent | Phase 5, evaluate | Spec section 13: evaluate optional support. Evaluated (T5, deferred): the engine has no BIP 39 support; a correct implementation needs the 2048-word list plus PBKDF2-HMAC-SHA512, i.e. an audited external crate or a reviewed vendored wordlist and KDF — a new dependency, which lands only after docs/DEPENDENCIES.md review and approval. Hand-rolling PBKDF2 would violate the no-homegrown-crypto rule. Deferred; see KNOWN_LIMITATIONS.md. |
| Multisig P2SH address + redeem script | `coinjs.pubkeys2MultisigAddress` (UI allows 15 keys, code caps M at 8 silently) | Phase 1 (script), Phase 2 (workbench) | No silent cap; explicit error past limits. Implemented: bare-multisig output builder (`anvil tx edit` / `psbt edit add-multisig-output`, assembler-built, m in 1..=n, n at most 20, >3-key standardness warning) + P2SH-from-redeem-script address encode (`anvil address encode p2sh-script`). Harness-verified: redeem-script bytes MATCH (2-of-2, 2-of-3) via script assemble, and the p2sh-script address encode direction MATCHes Coinbin's addresses (`anvil address encode p2sh-script`). |
| CLTV timelocked P2SH ("hodl") | `coinjs.simpleHodlAddress` | Phase 2 | Add CSV too (absent in Coinbin). Harness-verified: redeem scripts MATCH (height, timestamp, OP_16-minimal forms), the p2sh-script address encode direction MATCHes Coinbin's addresses, and Anvil's engine verifies Coinbin's hodl signature (legacy digest equal, verdict Valid). |
| Stealth addresses (v42) | `tx.addstealth` | Not planned initially | Niche; revisit on request. |
| Message sign/verify (Bitcoin signed message) | absent | Phase 5, evaluate incl. BIP 322 | |
| Output descriptors | absent | Phase 5 | Via rust-miniscript, separate dependency review. Evaluated (T5, deferred): descriptor parsing, the checksum, and miniscript policy semantics are exactly the interoperability surface a hand-rolled subset gets subtly wrong; the capable implementation is `rust-miniscript` (new dependency, section 2 of DEPENDENCIES.md) — deferred until that dependency is reviewed and approved. |

## 2. Transaction operations

| Coinbin feature | Coinbin implementation | Bitcoin Anvil plan | Notes / deviations |
|---|---|---|---|
| Decode raw tx (legacy) | own parser in `coin.js` | Phase 1 | Byte-level structural view added (Coinbin lacks it). Harness-verified: 5/5 fixture txs field-equal (version/locktime/ins/outs/size/witness) with byte-identical re-serialization round trips. |
| Build tx from inputs/outputs | `coinjs.transaction` + `addinput/addoutput` | Phase 1 | Implemented: address, raw-script, bare-multisig, and OP_RETURN outputs on BOTH `tx edit` and `psbt edit`; remove-input/remove-output on both layers. Harness-verified: the fixture build (1 input + 1 output) reproduced byte-identically through the edit surface; Coinbin's float-money addoutput noted as its documented wart (integer sats on the Anvil side). |
| Edit any field (version, inputs, outputs, sequence, locktime) | partial (UI subset) | Phase 1 | Spec section 8 is the contract; never auto-reorder. Implemented: tx-layer set/remove/reorder ops, psbt-layer add/remove/set ops, both with typed invalidation reports. |
| Sign legacy (ECDSA, RFC 6979, low-S) | `r.transactionSig`, `deterministicK` | Phase 5 | Signing is isolated from editing per spec section 6. Harness-verified at the verify layer: legacy digest equality and Coinbin's signature verdict Valid under Anvil's engine (both sides RFC 6979 deterministic + low-S; hodl and 2-of-2 multisig signatures verified too). |
| Sign SegWit v0 | `signsegwit` (has a SIGHASH_SINGLE bug, stale loop var) | Phase 5 | Correct implementation; fuzz BIP 143 vectors. Harness: the documented deviation exercised - Coinbin's native-P2WPKH digest hashes a nonstandard scriptCode (0014<program> instead of 1976a914<program>88ac), so its segwit signature is Invalid under Anvil's standard BIP 143 digest. |
| Sighash types ALL/NONE/SINGLE/ANYONECANPAY | UI selector, SIGHASH_SINGLE legacy path crashes on index >= outs | Phase 2 (sighash lab) | Also SIGHASH_DEFAULT for taproot. Evaluated (T5, deferred): SIGHASH_UNIFIED is a draft (non-deployed) proposal with no consensus activation and no engine support; the mode layer already refuses it as a typed error. Revisit only if standardized. |
| Fee display (inputs - outputs) | readonly field | Phase 1 | Integer satoshis only; no float. |
| Fee estimation (sat/vbyte) | `feeStats()` from coinb.in API | Phase 4 (node RPC only) | No third-party APIs. Implemented: `anvil rpc fee --target N` over the node's `estimatesmartfee` (anvil-rpc); the decimal feerate token is parsed into integer sat/kvB with integer arithmetic (no float on the path) and reported as exact sat/kvB + floor sat/vB; an insufficient estimate is a typed refusal quoting the node's errors, never a fabricated rate. |
| RBF signaling toggle | sequence `0xfffffffe` | Phase 1 (field), Phase 4 (RBF workflows) | |
| OP_RETURN output (<= 80 bytes enforced in UI note, `adddata` hex) | `tx.adddata` | Phase 1 | Support >80 bytes with documented relay-policy warnings; spec section 9. Implemented: `tx edit add-op-return` and `psbt edit add-op-return` over one shared construction seam (zero-value default, unrecoverable-value warning, 80-byte standardness warning, refusal past the 255-byte single push), plus the `replay-mark` convenience paths. Harness-verified: the 20-byte build is byte-identical to Coinbin's; the 80/81-byte cases are the documented deviation exercised (Coinbin rejects, Anvil warns NonstandardOpReturnPayload and builds). |
| Multiple OP_RETURN outputs | yes (via adddata rows) | Phase 1 | Implemented: every add op appends; repeat the op. |
| Nonzero-value OP_RETURN | possible, no warning | Phase 1 | Default 0 + unrecoverable-funds warning. Implemented (`NonzeroOpReturnValue` warning, both layers). |
| Timelock (nLockTime) | field + auto-set from hodl script | Phase 1 | |
| Tx rebuild for RBF (replace by txid) | `tx.getTransaction` via coinb.in | Phase 4 | Requires UTXO source: node RPC only. |
| RBF replacement check (BIP 125 rules) | absent | Phase 4 | Library slice landed: `anvil-analysis::check_replacement` -- signal detection (explicit + legacy paths), conflicts non-empty, 100-conflict bound, strictly-higher absolute fee, fee-plus-bandwidth rate, no new unconfirmed inputs; typed per-rule failures, no bools. CLI wired: `anvil tx rbf-check <CANDIDATE_TX|-> --replaced TX... --profile NAME [--incremental-relay N]` renders the typed verdict (allowed / rejected with each rule's evidence; fee-undecidable without full prevout coverage, missing outpoints named) as human + JSON; every verdict exits 0, malformed input 3. Harness smoke: runs live on fixture txs (typed fee_undecidable verdict without prevout coverage). |
| CPFP package analysis | absent | Phase 4 | Library slice landed: `anvil-analysis::effective_fee_rate` / `lift_requirement` over the (child, parents) or (parent, children) shape; exact integer satoshis over integer vbytes, rational rates, exact lift amounts. CLI wired: `anvil tx cpfp <CHILD_TX|-> --parent TX... --target N --profile NAME` reports the package effective rate (sats over vbytes, floor named) and the exact lift (already-at-target / additional satoshis) as human + JSON; unknown prevout coverage renders fee-unknown with the missing outpoints, never a fabricated rate. Harness smoke: runs live on fixture txs (fee_unknown without prevout coverage, never fabricated). |
| TXID computation | absent (shows API-returned txid) | Phase 1 | Compute locally, always. Harness-verified: txid + wtxid computed per decode on every fixture tx. |
| Byte-level structural view (offsets, varints) | absent | Phase 1 | Spec section 7. |
| Tx diff view | absent | Phase 3 | Spec section 8. |
| Undo/redo edits | absent | Phase 3 (UI), core ops pure in Phase 1 | |
| Structurally parse SegWit/Taproot txs | segwit yes; taproot no | Phase 1 (parse), Phase 5 (taproot full) | |
| Taproot signing (BIP 341/342 key-path and script-path) | absent | Phase 5 (taproot full) | Anvil-only capability (Coinbin predates taproot). Implemented (T5): `anvil-sign` — taptree construction with duplicate-leaf refusal and control-block build/verify (`taptree`), key-path signing with the tweaked keypair and output-key check (`taproot`; BIP 341 wallet test vectors reproduce witness bytes exactly), script-path signing with control-block validation and per-leaf sighash (`taproot_script`; BIP 341/342 digest via the engine's sighash cache), typed refusals for unmodeled corners (OP_CODESEPARATOR or malformed leaves, future leaf versions, output-key mismatch), randomized all-mode round trips. |
| PSBT | absent entirely | Phase 2 | Spec section 10: BIP 174/370/371. Implemented: parse/inspect/combine/finalize/extract/edit/sign over `anvil-psbt` (BIP 174 v0), plus the construct seam (`anvil tx to-psbt`: BIP 174 creator semantics -- unsigned tx in, empty maps, no UTXO data recorded, scriptSig/witness-carrying inputs refused). Implemented (T5): minimal PSBT v2 (BIP 370) in `anvil-psbt` `v2` — structural parse/validate/serialize against the BIP's own valid and invalid vectors (byte-exact round trips, unmodeled pairs preserved verbatim, required-field/locktime-range rules, unsigned-tx prohibition, v0-parse refusal of v2 global fields); the v2 sign/update/finalize WORKFLOW stays on v0 (see KNOWN_LIMITATIONS.md). BIP 371 taproot PSBT fields pass through unmodeled. Harness smoke: to-psbt -> psbt inspect runs live on a fixture-derived unsigned tx (the missing-for-signing report names AnyUtxo). |
| External signer flow (Sparrow) | absent | Phase 2 | Mandatory test workflow, spec section 19. |

## 3. Script operations

| Coinbin feature | Coinbin implementation | Bitcoin Anvil plan |
|---|---|---|
| Redeem script classify (multisig / segwit / hodl) | `decodeRedeemScript` | Phase 2 |
| Script hex <-> asm | partial (verify tab display) | Phase 2 (full assembler + disassembler) |
| Arbitrary custom ScriptPubKey / ScriptSig | limited (raw hex outputs) | Phase 2 |
| Script debugger | absent | Later milestone, spec section 11. Implemented (T5): `anvil-script` `trace` — a single-step interpreter TRACE (recorded pc, opcode form, observed stack/altstack sizes), typed per-rule failure classes traced to interpreter.cpp line numbers, a `Truncated` verdict at the 1000-step lab bound, and transaction-context opcodes (CHECKSIG family, CLTV/CSV) refused at a typed boundary; randomized never-panic runs over arbitrary scripts. |
| Nonminimal pushes / nonstandard scripts | rejected implicitly | Phase 2: allowed with explicit warnings |

## 4. Network surface (rejected by design)

| Coinbin feature | Coinbin implementation | Bitcoin Anvil plan |
|---|---|---|
| UTXO fetch from address | coinb.in / blockcypher / blockchair / chain.so | Phase 4: user-configured Bitcoin Core RPC only | Implemented (by outpoint): `anvil rpc utxos TXID:VOUT...` over the node's `gettxout` (anvil-rpc): amount in exact integer satoshis (the decimal token parsed with integer arithmetic), locally classified script type, confirmations; a null answer is the typed absent row. Address-wide UTXO listing is not landed. |
| Broadcast | coinb.in default, `?broadcast=` URL param AUTO-BROADCASTS on page load | Phase 4: explicit user action, loopback RPC, never automatic | Implemented: `anvil rpc broadcast <TX|-> --yes` (anvil-rpc + anvil-cli): the ONLY broadcast path in the product. Without `--yes` it is a dry run computed entirely offline -- the client is never constructed, zero bytes reach any socket (asserted server-side in the regression suite) -- exit 0. With `--yes`: one sendrawtransaction after the full spec-16 display (network, txid, exact raw hex, inputs, outputs, totals, fee where knowable, signature status, warnings). |
| Fee stats API | coinb.in | Phase 4: node RPC `estimatesmartfee` | Implemented: the `anvil rpc fee` row above. |
| Balance lookup | coinb.in / blockcypher / blockchair / chain.so | Phase 4: node RPC | Not landed; the RPC client (anvil-rpc) is the seam it would use. |
| User-configured Bitcoin Core RPC client | absent (third-party APIs only) | Phase 4 (spec section 16) | Anvil-only capability. Implemented: the anvil-rpc library -- typed JSON-RPC over hand-rolled std-TCP HTTP/1.1 (Content-Length framing only, chunked refused), strict typed responses (envelope denies unknown fields; money fields parsed from the raw decimal token with integer arithmetic), typed error set (transport/auth/rpc-code/parse), stdin-only credentials + cookie-file auth (never argv/env, never echoed), NO TLS (loopback/VPN assumption documented), no retries (explicit user action; a retry would re-send a confirmed broadcast) -- plus `anvil rpc check/utxos/fee/broadcast` in anvil-cli (chain-vs-profile check refuses a mismatch at exit 3 naming both sides). |
| Third-party explorers, affiliate links (HodlHodl, Changelly, Bitrefill) | present | never |
| Developer donation output (wallet default 0.001 BTC; "Donate!" button) | present | never (spec section 2) |
| Node reachability probe (spec section 16: checking network identity) | absent | Phase 4 | Anvil-only capability beyond Coinbin. Implemented: the `anvil-node` probe library (one explicit TCP connection, one P2P v1 handshake, strict parsing, typed verdicts/errors) + `anvil node probe <HOST> <PORT> --profile NAME [--timeout SECS]`; nothing dials on its own, nothing is broadcast. |
| Tor hidden service notice | README/about | Self-hosted tool; user handles transport |

## 5. Chain profiles

| Coinbin feature | Coinbin implementation | Bitcoin Anvil plan |
|---|---|---|
| Bitcoin mainnet / testnet3 | yes | Phase 1 |
| Litecoin, Dogecoin, Shadowcash (version bytes only) | yes | Not planned; spec section 15 scope is Bitcoin networks + XBT investigation |
| Custom version bytes | yes (settings) | Phase 4 (chain profiles make this structural) | The per-profile version-byte tables (pubkey-hash / script-hash / WIF / xprv / xpub) are now data in one home (`anvil-chain` `versions` module); user-supplied custom bytes stay Phase 4. |
| Testnet4 / Signet / Regtest | no | Phase 1 (params), Phase 4 (regtest integration tests) |
| BTC/XBT replay analysis | absent | Phase 4 (spec section 15 motivating use case). Implemented: the replay-mark recipe (`anvil tx replay-mark` / `psbt edit replay-mark` + the docs/CHAIN_PROFILES.md recipe), the rule-level structural analysis library slice (`anvil-analysis::replay_exposure`: Distinct / SameTx / ReplayablePair / Marked, shared-outpoint and output-relation report), and its CLI rendering `anvil tx replay-check <TX_A|-> <TX_B|-> --profile NAME [--against-profile NAME]` -- the recipe's final local verification step. VERIFIED-BY-REGTEST against a pinned Bitcoin Core 32.1 node (demo/regtest/run-regtest.sh; per-step artifacts record the node subversion): the ONE-CHAIN propagation half -- an unmarked and a marked spend entered the same mempool and both confirmed in one block -- and the structural verdicts against live mempool truth (the conflicting same-input pair verified `replayable-pair`; the marked candidates verified `marked` with the mark counted once; the BIP 125 `allowed`/`rejected` verdicts predicted the node's real RBF replacement). What stays UNVERIFIED: the XBT chain's own restriction rules -- regtest shares Bitcoin's rules and cannot show a marked transaction rejected on the restrictive side; that half needs the pinned XBT reference node implementation, and the replay-protection claim stays closed until then. |
| Consensus vs policy distinction | absent (no local validation at all) | Phase 1 onward (explicit validity layers, spec section 7) |

## 6. Legacy Coinbin behaviors deliberately rejected

- `Math.random`-based key generation, mouse-move "entropy bucket" theater (collected, never used by `newKeys`).
- 50x SHA-256 email/password KDF as a wallet creation path.
- Auto-broadcast via URL parameter.
- Default developer donation output.
- Unescaped HTML insertion of server/API responses and decoded script data.
- Non-standard SegWit input value embedding in scriptSig (`extractScriptKey` "THIS IS NON STANDARD" hack); we carry amounts explicitly.
- Silent M<=8 cap in the multisig UI while advertising 15.
- Missing local TXID computation.
- SIGHASH_SINGLE defects (segwit stale-variable bug; legacy crash when index >= outputs).
