# syntax=docker/dockerfile:1
#
# Container image for `satbraid-mcp` — an MCP stdio server exposing marketplace discovery.
#
# Unlike adapters/relay and adapters/dashboard, this binary speaks MCP over stdio, not a network
# socket — it is meant to be launched by an MCP client (e.g. as this image's own container
# process), not connected to over a port. This exists for "easy integration": an operator or
# agent-tool author who wants satbraid-mcp available without a Rust toolchain can point their MCP
# client's server command at `docker run -i --rm satbraid-mcp` instead of a locally built binary.
# It changes nothing about the adapter itself — see adapters/mcp/README.md and src/lib.rs for its
# scope and the structural guarantee that it cannot gain settlement authority (I-15).
FROM rust:1-bookworm AS build
WORKDIR /build

COPY crates crates
COPY adapters/events adapters/events
COPY adapters/nostr adapters/nostr
COPY adapters/mcp adapters/mcp
# Used by tests only, but Cargo reads their manifests to check the lock file.
COPY adapters/kernel-host adapters/kernel-host
COPY adapters/lightning adapters/lightning
COPY adapters/breez adapters/breez
COPY Cargo.toml Cargo.lock ./

WORKDIR /build/adapters/mcp
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN useradd --system --create-home --home-dir /home/satbraid --shell /usr/sbin/nologin satbraid
COPY --from=build /build/adapters/mcp/target/release/satbraid-mcp /usr/local/bin/satbraid-mcp

RUN mkdir -p /data && chown satbraid:satbraid /data
VOLUME ["/data"]
USER satbraid
WORKDIR /data

# stdio transport: no EXPOSE, no listening socket. A client must run this with `-i` (interactive,
# keeps stdin open) for the JSON-RPC handshake to work at all — without it, Docker closes stdin
# immediately and the server sees EOF before any request arrives.
ENTRYPOINT ["/usr/local/bin/satbraid-mcp"]
