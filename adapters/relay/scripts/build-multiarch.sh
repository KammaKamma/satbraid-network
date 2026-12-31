#!/usr/bin/env bash
# Builds satbraid-relay's container image for several architectures at once, via Docker Buildx.
#
# Why this is possible without touching the Dockerfile: both its base images
# (rust:1.75-bookworm, debian:bookworm-slim) are official multi-arch images — the same tag
# already resolves to a real amd64, arm64, or armv7 image depending on the target platform, and
# neither stage runs any architecture-specific step. Buildx just needs to be told which platforms
# to actually build.
#
# What this covers: standard Linux servers/desktops (amd64), 64-bit Raspberry-Pi-class ARM boards
# (arm64 — e.g. a Pi 3/4/5 running a 64-bit OS), and 32-bit/older ARM boards (arm/v7 — e.g. a Pi
# Zero/2 or an older 32-bit Raspberry Pi OS). It does not cover, and cannot cover, a true
# bare-metal microcontroller: this image still runs a Rust binary that needs a Linux kernel,
# threads, a filesystem, and a TCP/IP stack underneath it, none of which a microcontroller
# provides on its own — see adapters/relay/README.md's "What this does not cover" for why that is
# a different, much larger project rather than a missing build flag.
#
# Usage (from anywhere; this script cds to the repository root itself, since the Dockerfile's
# build context is the repo root — it needs both adapters/relay and adapters/nostr):
#   adapters/relay/scripts/build-multiarch.sh [tag] [platforms]
#
# Examples:
#   adapters/relay/scripts/build-multiarch.sh
#   adapters/relay/scripts/build-multiarch.sh satbraid-relay:0.0.0
#   adapters/relay/scripts/build-multiarch.sh satbraid-relay linux/amd64,linux/arm64

set -euo pipefail

TAG="${1:-satbraid-relay}"
PLATFORMS="${2:-linux/amd64,linux/arm64,linux/arm/v7}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
cd "${REPO_ROOT}"

if ! docker buildx version >/dev/null 2>&1; then
    echo "error: docker buildx is not available — install/enable Buildx first" >&2
    exit 1
fi

# A multi-platform build needs a builder that isn't the plain default docker driver (which can
# only produce images for the host's own architecture). Create one on first use; reuse it after.
BUILDER_NAME="satbraid-relay-multiarch"
if ! docker buildx inspect "${BUILDER_NAME}" >/dev/null 2>&1; then
    docker buildx create --name "${BUILDER_NAME}" --driver docker-container >/dev/null
fi

echo "Building ${TAG} for: ${PLATFORMS}"
echo "(cross-architecture emulation via QEMU may be needed for non-native platforms — most" \
     "desktop Docker installs enable this automatically; see docker buildx's own docs if a" \
     "platform fails with an exec-format error.)"

# --load only works for a single platform (the local Docker image store cannot hold a multi-arch
# manifest); building more than one platform here intentionally uses --push instead, which
# requires TAG to already be a real registry reference. Building locally for inspection: pass a
# single platform as the second argument and this still works with --load.
if [[ "${PLATFORMS}" == *,* ]]; then
    docker buildx build \
        --builder "${BUILDER_NAME}" \
        --platform "${PLATFORMS}" \
        -f adapters/relay/Dockerfile \
        -t "${TAG}" \
        --push \
        .
else
    docker buildx build \
        --builder "${BUILDER_NAME}" \
        --platform "${PLATFORMS}" \
        -f adapters/relay/Dockerfile \
        -t "${TAG}" \
        --load \
        .
fi
