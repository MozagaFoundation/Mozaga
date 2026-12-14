# Publishing Mozaga source

The source code, tests, known-answer vectors, bootnode lists, deployment
scripts, service templates and any infrastructure definitions are intended to
be versioned. Do not ignore the complete `deploy/` directory: reproducible
deployment is part of the project.

## Keep local

The following must remain ignored and untracked:

- `.env` and environment-specific variants
- private keys, reward keystores, seed material, and certificate containers
- RPC bearer credentials and P2P identity keys
- `terraform.tfvars`, `*.auto.tfvars`, OpenTofu state, and saved plans
- `.terraform/`, deploy manifests (`deploy/state/`), inventories, and Docker metadata
- node databases (`chain.redb`), wallet state, logs, build artifacts, and local editor files
- node identity backups and wallet seed backups

Public certificates and SSH public keys are not secrets, but generated copies
do not belong in this repository unless they are deliberate fixtures.

## Before a public push

Run:

```bash
./scripts/audit-public-repo.sh
git status --short --ignored
git diff --cached
```

Confirm that ignored secrets have not been force-added. Review every staged
file, especially changes under `deploy/`.

The audit checks the files that would be committed, not history. If a token or
private key is ever committed, removing it in a later commit is not enough:
rotate the credential immediately and rewrite the affected history before
publishing.

## Deployment source versus deployment state

Commit:

- the provider-neutral `deploy/` scripts, systemd units, nginx config and
  `deploy/inventory.example.json`
- provider adapters: `deploy/<provider>/*.tf`, `.terraform.lock.hcl`,
  `terraform.tfvars.example`, cloud-init templates, token-safe scripts

Do not commit:

- real inventories (`deploy/**/inventory*.json`) and `deploy/state/`
- real `terraform.tfvars`, state or state backups, binary or text plans
- `dist/` builds, release signing keys (`*.key`), wallet seed backups
- API tokens, alert contacts, operator IP allowlists, or private SSH material
