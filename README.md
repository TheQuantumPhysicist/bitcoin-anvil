# Bitcoin Anvil

- A security-first Bitcoin transaction workbench, protocol inspection toolkit, and script laboratory in Rust.
- Open-source alternative to [Coinbin](https://github.com/OutCast3k/coinbin/), with substantially greater functionality, security, reliability, and test coverage.
- Low-level Bitcoin engineering tool with wallet primitives; not a wallet itself.

## Status

- Phase 1 (offline transaction engine) implemented: `randomness`, `anvil-chain`, `anvil-script`, `anvil-core`, `anvil-keys`, `anvil-cli` (binary `anvil`); 404+ tests green via `./do_checks.sh`.
- Not yet: PSBT (Phase 2), GUI (Phase 3), node RPC (Phase 4), signing (Phase 5). See the track plan (`TRACKS` file at the root) and `docs/KNOWN_LIMITATIONS.md`.

## Principles (spec `.claude/bitcoin-anvil.md` section 2)

- Fully functional offline; networking optional and explicitly enabled.
- No telemetry, no auto-broadcast, no third-party services, no secret transmission.
- Integer satoshi arithmetic; no floating point for money.
- Established, reviewed cryptography only; no homegrown primitives.
- Every operation explainable, inspectable, predictable, reproducible.

## Documentation

- `docs/ARCHITECTURE.md` -- proposed workspace and engine decisions.
- `docs/PARITY_MATRIX.md` -- Coinbin feature parity and planned deviations.
- `docs/DEPENDENCIES.md` -- dependency policy and reviews.
- `docs/THREAT_MODEL.md` / `SECURITY.md` -- threat model and disclosure policy.
- `docs/TEST_PLAN.md` -- testing strategy; `docs/BUILD.md` -- build procedures.
- `docs/CHAIN_PROFILES.md` -- network profiles and replay analysis.
- `docs/PROTOCOL_REFERENCES.md` -- BIPs and reference implementations.
- `docs/KNOWN_LIMITATIONS.md` -- what this tool does not (yet) do or protect against.

## License

- Pending approval (see docs/ARCHITECTURE.md decisions). Coinbin test vectors are MIT, (c) 2014 OutCast3k, used with attribution.
