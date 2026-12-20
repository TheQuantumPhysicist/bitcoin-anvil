# Security policy

- Security-first project; the full model lives in docs/THREAT_MODEL.md.

## Reporting

- Report vulnerabilities privately to the maintainers (open a GitHub security advisory once the repository is public; until then contact the repository owner).
- Do not open public issues for exploitable findings.
- Include reproduction steps and affected version/commit.

## Scope

- Protocol logic, parsing, signing, secret handling, RPC client, build/release process.
- The local UI server hardening (when it exists, Phase 3): CSRF, DNS rebinding, CSP.

## Non-goals (no protection claimed)

- Compromised operating system or malicious hardware-wallet firmware (docs/THREAT_MODEL.md section 3).

## Standing security properties (spec section 2)

- No telemetry, no automatic update checks, no third-party services, no auto-broadcast.
- No private key transmission, ever. Keys are used locally or never leave a hardware wallet.
- No floating-point arithmetic for monetary values; integer satoshis only.
- No homegrown cryptography: libsecp256k1 (via rust bindings) and reviewed hash implementations only.
