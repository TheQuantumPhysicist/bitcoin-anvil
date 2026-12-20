# Threat model

- Status: Phase 0 draft, to be tightened per milestone. Baseline: spec section 21.
- Coinbin findings below are evidence from the pinned reference read (`docs/PARITY_MATRIX.md`); they motivate each mitigation.

## 1. Assets

- Private keys / WIF / xprv / seed material entered by the user.
- Unsigned and signed transactions (their exact inputs, outputs, destinations, fees).
- PSBT metadata (derivations, redeem scripts) needed by external wallets.
- User trust: correct validity reporting (never claim valid when unverified).

## 2. Adversaries and vectors

| Threat | Coinbin evidence | Bitcoin Anvil mitigation |
|---|---|---|
| Predictable key generation | All keys from `Math.random` pools (`coinjs.newPrivkey`); no `crypto.getRandomValues` anywhere | OS CSPRNG only (`secp256k1` keygen fed OS-entropy RNG); fail closed if unavailable; test that generation rejects weak entropy states |
| Private key exfiltration through network | Keys never leave the browser in Coinbin, but UTXO lookups leak addresses to four third-party APIs | No third-party APIs at all; network only via explicit node RPC; secrets never cross any I/O path; no telemetry |
| Secrets in logs/URLs/errors | `?verify=` deep links can carry redeem scripts | No secrets in URLs, logs, errors, or clipboard automation; no URL parameters that carry key material |
| Auto-broadcast of crafted transactions | `?broadcast=` URL param fills and submits the form on page load | Broadcasting is a separate explicit command/confirm flow; no URL-triggered actions; never broadcast on import/decode/edit/sign |
| Silent output substitution / fee theft | Mediator auto-fee output injected silently; donation default 0.001 BTC first output | Never add, remove, or modify outputs implicitly; every mutation is an explicit operation with a diff; no default outputs of any kind |
| Signature invalidation gone unnoticed | Coinbin edits can silently invalidate signatures (no tracking) | Track per-input signature validity across edits; display affected signatures after each change; refuse to label a modified signed tx as valid |
| Conflicting PSBT data silently resolved | Coinbin has no PSBT support | Reject duplicate/conflicting keys with explicit errors (BIP 174 rules); preserve unknown fields |
| Malformed input causing panic/corruption | Coinbin: SIGHASH_SINGLE crash (legacy), segwit wrong-hash bug, no fuzzing | Fuzz every parser; persist minimized regressions; `panic = "abort"`; adversarial-input test suite (spec section 20) |
| XSS via decoded data | Unescaped `.html()` insertion of API responses and script data | No HTML rendering of untrusted data; UI sandboxing rules in Phase 3 review |
| DNS rebinding / CSRF on local server | n/a (Coinbin is static) | Phase 3: loopback bind, Host/Origin validation, strict CSP, no eval |
| Wrong-chain transactions | Version-byte-only network switching (LTC/DOGE "support") | Chain profiles carry full rule sets; explicit profile in every command; replay analysis reports unknown when evidence is missing |
| Replay attacks (BTC/XBT) | absent | Phase 4 chain-comparison engine; claims only with evidence (spec section 15) |
| Accidental fund destruction | Nonzero OP_RETURN possible without warning | Zero-value default + unrecoverable warning; excessive-fee warnings; dust diagnostics; integer-satoshi arithmetic only |
| Compromised dependencies | Old bundled JS libs (CryptoJS 2.5.4 era), no lockfile, no audit | Reviewed dep set (docs/DEPENDENCIES.md), committed lockfile, cargo-deny advisories gate, offline builds |
| Compromised release/build | Hand-maintained sha1sum, no CI | Locked builds, documented procedure (docs/BUILD.md), checksums on release, reproducible-build goal |

## 3. Explicitly out of scope (no protection claimed)

- Fully compromised operating system or malicious hardware-wallet firmware.
- User pasting secrets into the wrong tool or leaking their own WIF.
- Hardware wallet vendor backdoors; direct vendor integrations need separate review.
- Traffic-correlation of a user's own node connection (user controls transport, including Tor).

## 4. Security regression tests (mandatory, per spec section 19)

- No network requests occur in offline mode (assert in test harness).
- No unsolicited outputs added by any operation; no donation outputs ever.
- Invalid signatures never presented as valid; edits invalidate tracked signatures.
- Conflicting PSBT fields detected, never silently resolved.
- Unknown node responses cannot execute code (structured parsing only).
- No secrets in logs/URLs/error strings (assert over captured outputs).
