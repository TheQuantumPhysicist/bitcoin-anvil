# AGENTS.md

- Operating contract for coding agents working in this repository.

## Read first

- `.claude/bitcoin-anvil.md` -- the product specification and non-negotiable principles. Authoritative.
- `RULES.md` -- project-wide rules: change protocol, definition of done, coding/testing/error-handling rules.
- `docs/` -- architecture, threat model, dependencies, parity matrix, test plan, chain profiles, build, known limitations.
- `TRACKS.md` / `HANDOFF.md` -- current plan and working state.
- `CODEMAP.md` files once crates exist (none yet).

## Hard rules for this project

- Spec section 2 list is non-negotiable: offline-capable, no telemetry, no auto-broadcast, no secret transmission, no float money, no homegrown crypto.
- Phase discipline: substantial implementation follows the approved phased plan; never skip a review gate.
- Never use real funds, real private keys, or external services during development or tests.
- Dependencies land only after review per docs/DEPENDENCIES.md and user approval.
- Unsafe code: forbidden except FFI already inside upstream `secp256k1`; any addition needs explicit permission in BOLD BIG LETTERS (RULES.md).
- Git state is not modified by agents (RULES.md): propose diffs and commit messages instead.
- Documentation must reflect actual implementation status; aspirational claims are defects.

## Working method

- Smallest safe change; tests before or with code; `cargo fmt` + `cargo nextest run --all` + `./do_checks.sh` before done.
- Update `TRACKS.md` / `HANDOFF.md` on every state change, UTC-stamped per RULES.md.
- Reference docs before escalating questions; escalate only genuinely unsettled matters.
