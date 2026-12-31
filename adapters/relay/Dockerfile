# syntax=docker/dockerfile:1
#
# Container image for `satbraid-relay` — self-hostable relay infrastructure.
#
# This image enables operators to contribute discovery capacity to the SatBraid network
# by running a relay on their own VPS, home server, or cloud instance. Per ADR-0034,
# operating relay infrastructure is explicitly permitted and welcome as a positive
# contribution to the network.
#
# The relay remains optional, not required, and not a trust signal. Building this image
# does not make SatBraid depend on it — see adapters/relay/README.md
# "What it is not, and must never become".
FROM rust:1.98-bookworm AS build
WORKDIR /build

# Build from the workspaces this binary actually needs, matching how it's built outside
# Docker (`cargo build --release` from adapters/relay, which pulls in ../nostr by path,
# and nostr pulls in crates/protocol). Need workspace root and all dependencies.
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY adapters/nostr adapters/nostr
COPY adapters/relay adapters/relay

WORKDIR /build/adapters/relay
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

# Metadata for container registries and security scanners
LABEL org.opencontainers.image.title="SatBraid Relay"
LABEL org.opencontainers.image.description="A self-hostable NIP-01 Nostr relay for the SatBraid economic network"
LABEL org.opencontainers.image.vendor="SatBraid Project"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/KammaKamma/satbraid-network"

# Create non-privileged user for security
RUN useradd --system --create-home --home-dir /home/satbraid --shell /usr/sbin/nologin satbraid

# Copy the binary from build stage
COPY --from=build /build/adapters/relay/target/release/satbraid-relay /usr/local/bin/satbraid-relay

# Bind to all interfaces inside the container by default — the container boundary itself is the
# explicit choice to expose it (via the operator's own `docker run -p` / compose port mapping),
# so the relay's own loopback-by-default protection would otherwise just make it unreachable.
ENV SATBRAID_RELAY_BIND=0.0.0.0:7447
ENV SATBRAID_RELAY_STORE=/data/events.json

# Create data directory with proper permissions
RUN mkdir -p /data && chown satbraid:satbraid /data

# Health check for container orchestration
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD timeout 5s bash -c 'cat < /dev/null > /dev/tcp/127.0.0.1/7447' || exit 1

VOLUME ["/data"]
USER satbraid
EXPOSE 7447

ENTRYPOINT ["/usr/local/bin/satbraid-relay"]
