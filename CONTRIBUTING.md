# Contributing to Mozaga v2

Copyright (c) 2026 MOZAGA FOUNDATION.

Contact: m.fajardo@mozaga.org. MOZAGA FOUNDATION website: https://mozaga.org.

Thank you for considering a contribution to Mozaga v2. By submitting a pull request,
patch, or issue, you represent that you have the right to submit your contribution and
that you agree to the terms below.

## Contribution License

Mozaga v2 is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
Under Section 5 of the Apache License 2.0, unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this repository is licensed under
the Apache License, Version 2.0, without any additional terms or conditions.

## Development Setup

- Install the pinned Rust toolchain specified in [`rust-toolchain.toml`](rust-toolchain.toml)
  (`1.95.0` with `rustfmt` and `clippy`).
- If your change touches formal proofs or Armored Poseidon constants/AIRs, install the
  pinned Lean 4 toolchain specified in [`lean-toolchain`](lean-toolchain) (`4.16.0`).
- Optional supply-chain tools used by CI: `cargo-deny`, `cargo-audit`, `cargo-vet`, and
  `shellcheck`.

## Pull Request Checklist

Before opening a pull request, run the relevant local checks and keep commits focused:

```bash
make lint test              # rustfmt --check, clippy -D warnings, shellcheck, workspace tests
make zk-soundness           # SpendAir symbolic & adversarial soundness harness (all 8 shapes)
make publish-audit          # ensure no local paths, secrets, or generated artifacts leak
```

If you add or update any dependency:

```bash
make deny audit vet         # license policy, RUSTSEC advisories, and cargo-vet audits
```

Keep `serde` / `serde_core` / `serde_derive` / `serde_json` versions synchronized between
`Cargo.lock` and `fuzz/Cargo.lock` (checked by the `fuzz-build` CI job).

## Consensus, Cryptography, and Circuit Changes

Changes touching `armored-poseidon/`, `crates/mozaga-zk/`, `crates/mozaga-zk-recursion/`,
`crates/mozaga-crypto/`, or `crates/mozaga-consensus/` carry strict review requirements
(see [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md) §4.1):

1. All tests under `make zk-soundness` and `cargo test --release -p armored-poseidon --locked`
   (including `lean_sync` and `vulnerabilities_2026`) must pass.
2. If Spend AIR constraints change, regenerate and commit `crates/mozaga-zk/formal/` via
   `make zk-export`.
3. All five Lean 4 formal modules must pass kernel verification with zero `sorry`s, zero
   custom axioms, and `-DwarningAsError=true`:
   - `armored-poseidon/formal/ArmoredPoseidon.lean`
   - `crates/mozaga-zk/formal/SpendAirExported.lean`
   - `crates/mozaga-zk/formal/MozagaSpend.lean`
   - `crates/mozaga-zk-recursion/formal/SmtTransition.lean`
   - `crates/mozaga-zk-recursion/formal/RecursiveVerifier.lean`
4. Keep [`docs/PROTOCOL_V2.md`](docs/PROTOCOL_V2.md), [`docs/AUDIT_SCOPE.md`](docs/AUDIT_SCOPE.md),
   and [`docs/PRE_PRODUCTION_REVERTS.md`](docs/PRE_PRODUCTION_REVERTS.md) in sync with any
   consensus or parameter changes.

## AI-Assisted Contributions

If you use an LLM or AI coding assistant while preparing a contribution, follow the
disclosure, verification, and secret-handling rules in [`LLM.md`](LLM.md).

## No Secrets

Never commit or attach private keys, wallet seed backups, mnemonics, `.env` files, RPC
API keys, wallet state (`wallet.state`), node databases (`*.redb`, `*.db`, `*.sqlite`),
deploy host inventories, OpenTofu/Terraform state, or confidential third-party materials.
See [`docs/PUBLISHING.md`](docs/PUBLISHING.md) and run `make publish-audit` before pushing.

## Security Reports

If your contribution or finding relates to a security vulnerability, **do not open a
public GitHub issue or pull request**. Report it privately following
[`SECURITY.md`](SECURITY.md) (`m.fajardo@mozaga.org` or GitHub Security Advisories) so
MOZAGA FOUNDATION can investigate and coordinate remediation first.
