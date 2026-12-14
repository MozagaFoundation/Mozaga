# Sourced by the whitepaper measurement runs: repo-local cargo and the pinned toolchain.
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/../../.." && pwd)
export CARGO_HOME="$ROOT/.cargo-home" RUSTUP_HOME="$ROOT/.rustup-home"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
export PATH="$CARGO_HOME/bin:$PATH"
export PATH="$RUSTUP_HOME/toolchains/1.95.0-aarch64-apple-darwin/bin:$PATH"
