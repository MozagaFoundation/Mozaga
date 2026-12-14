# syntax=docker/dockerfile:1
# Reproducible build of mozagad, mozaga-wallet and mozaga-keygen.
# Multi-platform index digests. The artifacts target uses only RUST_IMAGE;
# a full image build also uses RUNTIME_IMAGE. Update pins with the toolchain.
ARG RUST_IMAGE=rust:1.95.0-slim-bookworm@sha256:d7482085ff5b415f84dba5647ae71606650bdef00db7aeb69f4b3d170c3e4082
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

FROM ${RUST_IMAGE} AS builder
ARG SOURCE_DATE_EPOCH=1
ARG MOZAGA_BUILD_COMMIT=unknown
ENV CARGO_INCREMENTAL=0 \
    MOZAGA_BUILD_COMMIT=${MOZAGA_BUILD_COMMIT} \
    CARGO_TERM_COLOR=never \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    RUSTFLAGS="--remap-path-prefix=/src=/mozaga --remap-path-prefix=/usr/local/cargo=/cargo -C link-arg=-Wl,--build-id=none"
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bin ./bin
COPY armored-poseidon ./armored-poseidon
RUN cargo fetch --locked
RUN cargo build --release --locked --frozen -p mozagad -p mozaga-wallet-cli -p mozaga-keygen && \
    mkdir -p /out && \
    cp target/release/mozagad target/release/mozaga-wallet target/release/mozaga-keygen /out/ && \
    cd /out && sha384sum mozagad mozaga-wallet mozaga-keygen > SHA384SUMS

# Binaries only, for `docker buildx build --target artifacts --output type=local,...`.
FROM scratch AS artifacts
COPY --from=builder /out/ /

FROM ${RUNTIME_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl tini && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 mozaga && \
    useradd --system --uid 10001 --gid mozaga --home-dir /var/lib/mozaga --shell /usr/sbin/nologin mozaga && \
    mkdir -p /var/lib/mozaga /etc/mozaga && chown mozaga:mozaga /var/lib/mozaga && chmod 700 /var/lib/mozaga
COPY --from=builder /out/mozagad /out/mozaga-wallet /out/mozaga-keygen /usr/local/bin/
COPY --from=builder /out/SHA384SUMS /usr/local/share/mozaga/SHA384SUMS
COPY bootnodes /etc/mozaga/bootnodes
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
COPY docker/healthcheck.sh /usr/local/bin/docker-healthcheck.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh /usr/local/bin/docker-healthcheck.sh

USER mozaga
WORKDIR /var/lib/mozaga
EXPOSE 30303/tcp

HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
    CMD ["/usr/local/bin/docker-healthcheck.sh"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
