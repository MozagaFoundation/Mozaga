#!/usr/bin/env bash
# Builds release binaries in the pinned toolchain container into
# dist/<os>-<arch>/{mozagad,mozaga-wallet,mozaga-keygen,SHA384SUMS}.
#
#   MOZAGA_PLATFORMS="linux/amd64 linux/arm64"  platforms (default linux/amd64)
#   MOZAGA_VERIFY=1        rebuild without cache; fail unless byte-identical
#   MOZAGA_RELEASE_KEY=f   sign SHA384SUMS with LMS + SLH-DSA (mozaga-keygen sign)
#   MOZAGA_ALLOW_DIRTY=1   allow uncommitted changes (never for releases)
#   MOZAGA_RUST_IMAGE=rust:1.95.0-slim-bookworm@sha256:...  optional pinned builder override
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
command -v docker >/dev/null || { echo "docker (with buildx) is required" >&2; exit 1; }

if [[ -n "$(git status --porcelain 2>/dev/null)" && "${MOZAGA_ALLOW_DIRTY:-0}" != 1 ]]; then
  echo "working tree is dirty; commit first or set MOZAGA_ALLOW_DIRTY=1" >&2
  exit 1
fi
COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
EPOCH=$(git log -1 --format=%ct 2>/dev/null || echo 1)
# Leave the default pin in the Dockerfile so local and CI builds share it.
if [[ -n ${MOZAGA_RUST_IMAGE:-} && ! $MOZAGA_RUST_IMAGE =~ ^.+@sha256:[0-9a-f]{64}$ ]]; then
  echo "MOZAGA_RUST_IMAGE must include a sha256 digest" >&2
  exit 1
fi

build() { # platform, destination, extra buildx args...
  local platform=$1 dest=$2
  shift 2
  if [[ -n ${MOZAGA_RUST_IMAGE:-} ]]; then
    set -- "$@" --build-arg "RUST_IMAGE=$MOZAGA_RUST_IMAGE"
  fi
  docker buildx build "$@" --platform "$platform" -f docker/Dockerfile --target artifacts \
    --build-arg SOURCE_DATE_EPOCH="$EPOCH" --build-arg MOZAGA_BUILD_COMMIT="$COMMIT" \
    --output "type=local,dest=$dest" .
}

for platform in ${MOZAGA_PLATFORMS:-linux/amd64}; do
  out="dist/${platform//\//-}"
  rm -rf "$out"
  build "$platform" "$out"
  echo "$COMMIT" > "$out/COMMIT"
  if [[ "${MOZAGA_VERIFY:-0}" == 1 ]]; then
    again=$(mktemp -d)
    build "$platform" "$again" --no-cache
    if ! cmp -s "$out/SHA384SUMS" "$again/SHA384SUMS"; then
      diff "$out/SHA384SUMS" "$again/SHA384SUMS" >&2 || true
      echo "build for $platform is not reproducible" >&2
      exit 1
    fi
    rm -rf "$again"
  fi
  if [[ -n "${MOZAGA_RELEASE_KEY:-}" ]]; then
    cargo run --quiet --release --locked -p mozaga-keygen -- sign \
      --key "$MOZAGA_RELEASE_KEY" --file "$out/SHA384SUMS" --out "$out/SHA384SUMS.sig"
  fi
  echo "$platform -> $out (commit $COMMIT)"
  cat "$out/SHA384SUMS"
done
