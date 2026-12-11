FROM --platform=$BUILDPLATFORM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
ARG TARGETARCH
ARG BUILDARCH
ARG CARGO_BUILD_JOBS
WORKDIR /src
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) triple=x86_64-unknown-linux-gnu; gcc=x86-64-linux-gnu; linker=x86_64-linux-gnu-gcc ;; \
      arm64) triple=aarch64-unknown-linux-gnu; gcc=aarch64-linux-gnu; linker=aarch64-linux-gnu-gcc ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends "gcc-$gcc" "libc6-dev-$TARGETARCH-cross"; \
      rm -rf /var/lib/apt/lists/*; \
    else \
      linker=cc; \
    fi; \
    rustup target add "$triple"; \
    printf '%s\n' "$triple" > /triple; \
    printf '%s\n' "$linker" > /linker
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
RUN set -eu; \
    triple="$(cat /triple)"; \
    RUSTFLAGS="--remap-path-prefix=/src=. --remap-path-prefix=$CARGO_HOME=/cargo" \
    cargo build --release --locked --bin gpu-blackbox --target "$triple" \
      --config "target.$triple.linker='$(cat /linker)'"; \
    install -D "target/$triple/release/gpu-blackbox" /out/gpu-blackbox

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG VERSION=dev
ARG REVISION=unknown
ARG CREATED=unknown
LABEL org.opencontainers.image.title="gpu-blackbox" \
      org.opencontainers.image.description="GPU flight recorder for Linux nodes: saves who held the GPU, and the node state before, when it faults." \
      org.opencontainers.image.source="https://github.com/sv222/gpu-blackbox" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"
COPY --from=build /out/gpu-blackbox /usr/local/bin/gpu-blackbox
COPY tests/fixtures/scenarios /usr/share/gpu-blackbox/examples/scenarios
ENTRYPOINT ["gpu-blackbox"]
CMD ["run", "--state-dir", "/var/lib/gpu-blackbox"]
