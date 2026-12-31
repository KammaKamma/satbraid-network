# syntax=docker/dockerfile:1
#
# Container image for `satbraid-dashboard` — a local-only read model over an events log.
#
# This packages the binary described in adapters/dashboard/README.md. See the "Running it in a
# container" section there for why this image's ENV below deliberately overrides the bare-metal
# loopback default (`docker run -p` cannot reach a process bound to the container's own loopback
# address) and what that means for the operator: the exposure decision moves entirely to how you
# publish the port. The binary now requires SATBRAID_DASHBOARD_TOKEN even for this
# container-internal wildcard listener; the official Compose file supplies it explicitly.
FROM rust:1-bookworm AS build
WORKDIR /build

COPY adapters/events adapters/events
COPY adapters/dashboard adapters/dashboard

WORKDIR /build/adapters/dashboard
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN useradd --system --create-home --home-dir /home/satbraid --shell /usr/sbin/nologin satbraid
COPY --from=build /build/adapters/dashboard/target/release/satbraid-dashboard /usr/local/bin/satbraid-dashboard

# A container's own loopback address is not reachable through `docker run -p`/compose port
# mapping — Docker's port forwarding reaches the container's network interface, not its loopback
# namespace — so binding 127.0.0.1 here (the bare-metal default) would make the image silently
# unusable rather than safely local. Binding 0.0.0.0 is therefore necessary for this image to work
# at all; the true exposure decision is the operator's own choice to publish the port. The binary
# still refuses a non-loopback bind unless SATBRAID_DASHBOARD_ALLOW_REMOTE=1 is also set, so both
# are set together here — deliberately, not by accident, and the two go together for exactly the
# reason ALLOW_REMOTE exists: publishing this port is the same decision that env var gates on bare
# metal. **Set SATBRAID_DASHBOARD_TOKEN before publishing this container's port beyond a trusted
# host-only network** — nothing here does that for you.
ENV SATBRAID_DASHBOARD_HOST=0.0.0.0
ENV SATBRAID_DASHBOARD_ALLOW_REMOTE=1
ENV SATBRAID_DASHBOARD_CONTAINER_INTERNAL=1
ENV SATBRAID_DASHBOARD_PORT=4477
# Convenience default pointing at the mounted volume below. The binary itself has no default and
# refuses to start with the variable unset (see README "Starting it") — this image sets one only
# because /data is also this image's own fixed, documented mount point, not a change to that rule
# for anyone building or running the binary outside this image.
ENV SATBRAID_EVENTS_LOG=/data/satbraid-events.jsonl

RUN mkdir -p /data && chown satbraid:satbraid /data
VOLUME ["/data"]
USER satbraid
EXPOSE 4477

ENTRYPOINT ["/usr/local/bin/satbraid-dashboard"]
