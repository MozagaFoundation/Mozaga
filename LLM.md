# AI / LLM Usage Disclosure

Copyright (c) 2026 MOZAGA FOUNDATION.

Author: Manuel Aarón Fajardo García, MOZAGA FOUNDATION (<https://mozaga.org>,
contact: `m.fajardo@mozaga.org`).

This document discloses how Large Language Models (LLMs) were used during the
engineering, formal verification, and documentation of Mozaga v2, consistent with
the *Author Contributions and AI Disclosure* section of
[`docs/whitepaper/armored-poseidon.pdf`](docs/whitepaper/armored-poseidon.pdf).

## Human Authorship and Responsibility

Manuel Aarón Fajardo García designed the Mozaga v2 protocol and Hardened Armored
Poseidon, directed the architecture and cryptanalytic methodology, implemented
and verified the reference software, executed all benchmarks and formal checks,
and takes sole responsibility for all code, cryptographic, and empirical claims
in this repository.

## Models Used and Scope

Large language models were used strictly as development and editorial assistants
under the author's direct supervision:

- **Claude Opus 5.5**: Blockchain consensus and P2P code review and test-suite
  assistance.
- **Gemini Neon**: Hardened Armored Poseidon review, cryptanalysis test-harness
  and Lean 4 proof-drafting assistance, and whitepaper/documentation structure
  and drafting assistance.

## Mechanical Verification and Audit Boundary

Every AI-assisted line of code, cryptanalytic experiment, and formal proof was
independently compiled, executed, and mechanically checked by the author:

- Full Rust workspace lint and test suite (`cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked`).
- Spend AIR symbolic and adversarial soundness harness (`make zk-soundness`,
  all 8 shapes, plus deterministic formal export verification via
  `export_is_fresh`).
- Automated Rust-to-Lean and JSON KAT synchronization (`lean_sync.rs` and
  `vulnerabilities_2026.rs`).
- Kernel-level formal verification of all 91 Lean 4 theorems across all five
  formal modules under **Lean 4.16.0** with `-DwarningAsError=true` (zero
  `sorry`s, zero custom axioms).

**LLM assistance does not substitute for independent third-party human
cryptanalysis or external security audits.** Mozaga v2 remains pre-production
software awaiting external review as detailed in
[`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md).

## Policy for External Contributors

External contributors who use LLMs or AI coding assistants when preparing pull
requests must follow these rules:

1. **Disclose usage**: Note in your pull request description which model/tool
   assisted and which parts of the PR it touched.
2. **Understand and verify every line**: You are fully responsible for every
   line you submit. Do not open PRs containing unreviewed, untested, or
   hallucinated code, benchmarks, citations, or proofs.
3. **Pass all verification gates**: All required checks in
   [`CONTRIBUTING.md`](CONTRIBUTING.md) (`make lint test`, `make zk-soundness`,
   `make publish-audit`, and Lean 4 kernel checks where applicable) must pass.
4. **License compatibility**: Ensure all submitted material complies with the
   Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
5. **No secrets in prompts**: Never paste private keys, wallet seeds, mnemonics,
   RPC API keys, or deployment credentials into external AI tools.
