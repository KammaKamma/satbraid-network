#!/usr/bin/env bash
# Build and briefly run every fuzz target in the repository.
#
# Usage: scripts/fuzz.sh [seconds-per-target]
#   seconds-per-target  wall-clock budget per target (default 60)
#
# Each fuzz directory is a detached Cargo workspace (its own [workspace] table), so neither
# `cargo test --workspace` nor scripts/bootstrap.sh's adapter loop reaches them: a fuzz target can
# stop compiling without any gate noticing. This script is what keeps them honest. It is
# deliberately NOT part of scripts/bootstrap.sh — it needs a nightly toolchain plus cargo-fuzz,
# which the ordinary development gate does not require.
#
# Requires: rustup nightly toolchain, cargo-fuzz
#   rustup toolchain install nightly
#   cargo +nightly install cargo-fuzz --locked
#
# A short run is a smoke test for rot, not a security argument. Finding nothing in 60 seconds
# means the target still builds and survives shallow input, nothing more — real campaigns run for
# hours against a persisted corpus. See docs/security/SECURITY_INVARIANTS.md § Testable invariants.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() { printf 'error: %s\n' "$1" >&2; exit 1; }

SECONDS_PER_TARGET="${1:-60}"
case "$SECONDS_PER_TARGET" in
    ''|*[!0-9]*) fail "seconds-per-target must be a non-negative integer, got: $SECONDS_PER_TARGET" ;;
esac

command -v cargo >/dev/null 2>&1 || fail "cargo not found. Install a Rust toolchain: https://rustup.rs"
rustup toolchain list 2>/dev/null | grep -q '^nightly' \
    || fail "nightly toolchain not installed. Run: rustup toolchain install nightly"
cargo +nightly fuzz --version >/dev/null 2>&1 \
    || fail "cargo-fuzz not installed. Run: cargo +nightly install cargo-fuzz --locked"

# Every directory holding a detached fuzz workspace. Keep in sync with the repository tree; the
# existence check below turns a stale entry into a loud failure rather than a silent skip.
FUZZ_WORKSPACES=(
    crates/protocol/fuzz
    crates/risk/fuzz
    crates/wallet-policy/fuzz
    crates/market/fuzz
    adapters/kernel-host/fuzz
    adapters/lightning/fuzz
    adapters/nostr/fuzz
)

repo_root="$PWD"

# The existence check below catches a stale entry; this catches the opposite and more dangerous
# drift — a fuzz workspace that exists in the tree but was never added here, and is therefore
# never built by anything. Same guard scripts/bootstrap.sh applies to adapter workspaces, and for
# the same reason: adapters/breez sat ungated for four days because a list was trusted to stay
# current.
while IFS= read -r found; do
    listed=no
    for ws in "${FUZZ_WORKSPACES[@]}"; do
        [ "$ws" = "$found" ] && listed=yes
    done
    [ "$listed" = yes ] \
        || fail "$found is a fuzz workspace in the tree but is missing from FUZZ_WORKSPACES in $0 — nothing would build it. Add it here."
done < <(find crates adapters -name fuzz -type d -not -path '*/target/*' | sort)

total=0
for ws in "${FUZZ_WORKSPACES[@]}"; do
    [ -f "$repo_root/$ws/Cargo.toml" ] \
        || fail "$ws is listed in FUZZ_WORKSPACES but has no Cargo.toml"

    printf '\n== %s ==\n' "$ws"
    (
        cd "$repo_root/$ws"
        # `cargo fuzz list` reads the [[bin]] names, so a target renamed in Cargo.toml cannot
        # drift out of this script the way a hardcoded list would.
        targets="$(cargo +nightly fuzz list)"
        [ -n "$targets" ] || fail "$ws declares no fuzz targets"
        for target in $targets; do
            printf -- '-- %s (%ss) --\n' "$target" "$SECONDS_PER_TARGET"
            cargo +nightly fuzz run "$target" -- -max_total_time="$SECONDS_PER_TARGET"
        done
    )
    total=$((total + 1))
done

printf '\nfuzz OK (%d workspaces, %ss per target, no crashes)\n' "$total" "$SECONDS_PER_TARGET"
