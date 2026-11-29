# syntax=docker/dockerfile:1
# Defaults let the legacy (non-BuildKit) builder work; buildx overrides them.
ARG BUILDPLATFORM=linux/amd64
FROM --platform=$BUILDPLATFORM rust:1.100@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build
# No default: a default here makes BuildKit ignore the real platform value (arm64 got x86-64).
ARG TARGETARCH
WORKDIR /src
# Static musl target for the image platform. rust-lld links without a cross C toolchain, so
# this works both natively and when cross-compiling (e.g. amd64 build host, arm64 image).
RUN case "${TARGETARCH}" in \
      amd64|"") echo x86_64-unknown-linux-musl > /rust-target ;; \
      arm64) echo aarch64-unknown-linux-musl > /rust-target ;; \
      *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && rustup target add "$(cat /rust-target)"
ENV RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes --remap-path-prefix=/src=/src --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup"
# Dependency layer: only manifests, so source changes do not re-download and rebuild crates.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs \
 && cargo build --release --locked --target "$(cat /rust-target)" \
 && rm -rf src
COPY src ./src
RUN touch src/main.rs src/lib.rs \
 && cargo build --release --locked --target "$(cat /rust-target)" \
 && install -D "target/$(cat /rust-target)/release/docker-socket-secure-proxy" /out/docker-socket-secure-proxy

# static-debian13:latest pinned by digest. The tag is required: Dependabot cannot track a digest-only reference.
FROM gcr.io/distroless/static-debian13:latest@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="docker-socket-secure-proxy" \
      org.opencontainers.image.description="Read-only Docker socket proxy that redacts env vars and secrets from API responses" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="BSD-3-Clause"
COPY --from=build /out/docker-socket-secure-proxy /docker-socket-secure-proxy
# Runs as root so the (root-owned) docker.sock is readable without group config.
# Harden at runtime: read-only rootfs, --cap-drop ALL, read-only socket mount.
USER 0:0
# Default port 2375; override at runtime with -e PORT=... (HEALTHCHECK follows it).
EXPOSE 2375
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/docker-socket-secure-proxy", "--healthcheck"]
ENTRYPOINT ["/docker-socket-secure-proxy"]
