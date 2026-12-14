#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "not inside a Git repository" >&2
  exit 1
fi

failures=0

report_failure() {
  echo "publication audit: $1" >&2
  failures=$((failures + 1))
}

mapfile -d '' public_files < <(git ls-files --cached --others --exclude-standard -z)
for path in "${public_files[@]}"; do
  case "$path" in
    .env|.env.*|secrets/*|\
    *.key|*.pem|*.keystore|*.p12|*.pfx|*.jks|*.seed|*.mnemonic|\
    */terraform.tfvars|*.auto.tfvars|*.auto.tfvars.json|\
    *.tfplan|*.tfstate|*.tfstate.*|*.plan.txt|\
    */.terraform/*|*/generated/*|*/docker-config/*|\
    .DS_Store|*/.DS_Store|\
    *seed-backup*|wallet.state|*/wallet.state|*.redb|deploy/state/*|\
    target/*|dist/*|data/*|.node*/*|logs*/*|.cargo-home/*|\
    *.log)
      report_failure "sensitive or generated path is tracked: $path"
      ;;
    deploy/inventory.example.json) ;;
    deploy/*inventory*.json)
      report_failure "deploy inventory with host addresses is tracked: $path"
      ;;
  esac
done

# scan_public_content <label> <pattern> [extra pathspec...]
scan_public_content() {
  local label=$1
  local pattern=$2
  shift 2
  local matches
  matches=$(git grep --untracked -I -l -E "$pattern" -- . \
    ':(exclude)scripts/audit-public-repo.sh' "$@" 2>/dev/null || true)
  if [ -n "$matches" ]; then
    report_failure "$label found in public file(s): $(printf '%s' "$matches" | tr '\n' ' ')"
  fi
}

scan_public_content \
  "private-key material" \
  '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'
scan_public_content \
  "cloud credential-shaped value" \
  '(dop_v1_[A-Za-z0-9]{40,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,})'
scan_public_content \
  "operator-specific absolute home path" \
  '/Users/[^/]+/|/home/[^/]+/'

for local_path in .env .cargo-home dist deploy/state; do
  if [ -e "$local_path" ] && ! git check-ignore -q "$local_path"; then
    report_failure "local sensitive artifact is not ignored: $local_path"
  fi
done
while IFS= read -r -d '' state; do
  git check-ignore -q "$state" || report_failure "infrastructure state is not ignored: $state"
done < <(find deploy -type f \( -name '*.tfstate*' -o -name '*.tfplan' -o -name 'terraform.tfvars' \) -print0 2>/dev/null)

if [ "$failures" -ne 0 ]; then
  echo "publication audit failed with $failures finding(s)" >&2
  exit 1
fi

echo "publication audit passed for the current public tree"
