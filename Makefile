CARGO ?= cargo
# Must match the fuzz-build job in ci.yml.
FUZZ_TOOLCHAIN ?= nightly-2026-12-01
FUZZ_SECONDS ?= 30
# Toolchain bin dir first: works without rustup proxies (Homebrew) and overrides
# rust-toolchain.toml. Done in the shell since make's $(dir) splits on spaces.
FUZZ = PATH="$$(dirname "$$(rustup which --toolchain $(FUZZ_TOOLCHAIN) cargo)"):$$PATH" cargo fuzz
# Override cargo-fuzz's compiled-in host default (musl when installed via prebuilt Linux archives).
FUZZ_TARGET ?= $$("$$(rustup which --toolchain $(FUZZ_TOOLCHAIN) rustc)" -vV | awk '/^host:/ { print $$2 }')

.PHONY: all build release reproducible test test-production release-check zk-soundness zk-export smoke lint lint-shell deploy-test fmt deny audit vet fuzz fuzz-fixture fuzz-smoke docker publish-audit clean

SHELL_SCRIPTS := $(wildcard scripts/*.sh scripts/tests/*.sh deploy/scripts/*.sh deploy/tests/*.sh) \
	deploy/host/install.sh deploy/host/mozaga-rpc deploy/host/mozaga-monitor deploy/systemd/mozagad-start \
	docker/entrypoint.sh docker/healthcheck.sh

all: lint test

build:
	$(CARGO) build --workspace

release:
	$(CARGO) build --workspace --release --locked

reproducible:
	MOZAGA_VERIFY=1 scripts/reproducible-build.sh

test:
	$(CARGO) test --workspace --locked

test-production:
	$(CARGO) test -p mozaga-zaga --release --locked -- --ignored production

# Mainnet min_chain_work and checkpoints are set. Must match the release-check
# job in ci.yml; values come from scripts/release-checkpoints.sh.
release-check:
	$(CARGO) test -p mozaga-consensus --locked -- --ignored release_values_set

# Must match the zk-soundness job in ci.yml.
zk-soundness:
	$(CARGO) clippy -p mozaga-zk --all-targets --features soundness --locked -- -D warnings
	$(CARGO) test -p mozaga-zk --release --locked --features soundness -- --include-ignored soundness

# Regenerates crates/mozaga-zk/formal/ after a constraint change.
zk-export:
	$(CARGO) run -p mozaga-zk --release --locked --features soundness --example export_constraints

smoke:
	scripts/devnet-smoke.sh

lint: lint-shell
	$(CARGO) fmt --all --check
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

lint-shell:
	shellcheck -x -S warning $(SHELL_SCRIPTS)

deploy-test:
	deploy/tests/stage-test.sh

publish-audit:
	scripts/audit-public-repo.sh

fmt:
	$(CARGO) fmt --all

deny:
	$(CARGO) deny --locked check

audit:
	$(CARGO) audit --deny warnings

vet:
	$(CARGO) vet --locked

# Crate list must match the fixture cache key in ci.yml.
FUZZ_FIXTURE := fuzz/fixtures/stark_proof.bin
FUZZ_FIXTURE_SRC := $(shell find armored-poseidon crates/mozaga-zk crates/mozaga-ledger crates/mozaga-primitives crates/mozaga-crypto -type f)
fuzz-fixture: $(FUZZ_FIXTURE)

$(FUZZ_FIXTURE): Cargo.lock $(FUZZ_FIXTURE_SRC)
	$(CARGO) run --release --locked -p mozaga-zk --example fuzz_fixture -- $@

fuzz:
	@rustup which --toolchain $(FUZZ_TOOLCHAIN) cargo >/dev/null || \
	  { echo "run: rustup toolchain install $(FUZZ_TOOLCHAIN) --profile minimal" >&2; exit 1; }
	$(FUZZ) build --fuzz-dir fuzz --target "$(FUZZ_TARGET)" -O

# Each target for FUZZ_SECONDS; stops at the first crash.
fuzz-smoke: fuzz-fixture fuzz
	for t in $$($(FUZZ) list --fuzz-dir fuzz); do \
	  $(FUZZ) run --fuzz-dir fuzz --target "$(FUZZ_TARGET)" -O "$$t" -- -max_total_time=$(FUZZ_SECONDS) || exit 1; \
	done

docker:
	docker build -f docker/Dockerfile -t mozaga/mozagad:local .

clean:
	$(CARGO) clean
