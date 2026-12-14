#!/usr/bin/env bash
# Check release build arguments without Docker or the checkout's dist directory.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mozaga-build.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts"
cp "$root/scripts/reproducible-build.sh" "$tmp/scripts/"
for image in RUST_IMAGE RUNTIME_IMAGE; do
  grep -Eq "^ARG $image=[^ ]+@sha256:[0-9a-f]{64}$" "$root/docker/Dockerfile"
  grep -Fq 'FROM ${'"$image"'}' "$root/docker/Dockerfile"
done

cd "$tmp"
cat >docker <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ "$*" == "buildx build "*" --target artifacts "* ]]
echo "$*" >>builds
for arg in "$@"; do
  if [[ $arg == type=local,dest=* ]]; then
    out=${arg#type=local,dest=}
    mkdir -p "$out"
    echo fixture >"$out/SHA384SUMS"
  fi
done
MOCK
chmod +x docker
build() {
  env -i PATH="$tmp:$PATH" MOZAGA_RUST_IMAGE="$1" MOZAGA_VERIFY=1 \
    bash scripts/reproducible-build.sh >/dev/null
}
if build rust:latest 2>/dev/null || [[ -e builds ]]; then exit 1; fi
build ''
[[ $(wc -l <builds) -eq 2 && $(<builds) != *IMAGE=* && $(<builds) == *--no-cache* ]]
pin="rust:custom@sha256:$(printf '%064d' 1)"
build "$pin"
[[ $(grep -Fc -- "--build-arg RUST_IMAGE=$pin " builds) -eq 2 ]]
echo 'release build argument tests passed'
