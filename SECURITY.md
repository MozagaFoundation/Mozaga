# Security Policy

Copyright (c) 2026 MOZAGA FOUNDATION.

## Project Status

Mozaga v2 is **pre-production software** licensed by MOZAGA FOUNDATION, a private
interest foundation in Panama (<https://mozaga.org>), and has **not yet undergone an
independent external security audit**. There is no live mainnet or public testnet. Do not
store real value using this codebase until the external audit deliverables in
[`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md) and the pre-launch items in
[`docs/PRE_PRODUCTION_REVERTS.md`](docs/PRE_PRODUCTION_REVERTS.md) are completed.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately by email:

```text
m.fajardo@mozaga.org
```

Or use GitHub's private vulnerability reporting (Security Advisories) on this repository
once published.

When reporting a vulnerability, please include:

- A clear description of the vulnerability and its potential impact (e.g., spend-circuit
  soundness, consensus split, note privacy/KEM break, P2P DoS, or wallet key exposure).
- Minimal reproduction steps, a failing test case, or a proof-of-concept.
- The affected crate(s), file path(s), and commit hash.

## Scope

Highest-priority security areas (detailed in [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md)):

- Hardened Armored Poseidon (`armored-poseidon/`), sponge domain separation, and Lean 4
  proofs.
- Spend STARK circuit (`crates/mozaga-zk`) and recursive state-transition circuits
  (`crates/mozaga-zk-recursion`).
- Hybrid post-quantum note encryption (`crates/mozaga-crypto`) and wallet key management
  (`crates/mozaga-wallet`).
- Consensus validation, history window, and fraud proofs (`crates/mozaga-consensus`,
  `crates/mozaga-storage`, `crates/mozaga-p2p`, `crates/mozaga-node`).
- RPC authentication and deployment scripts (`crates/mozaga-rpc`, `deploy/`).

## Disclosure Process

Maintainers will acknowledge receipt of your report, investigate and validate the issue,
develop a fix with regression tests, and coordinate disclosure once a patch is available.
