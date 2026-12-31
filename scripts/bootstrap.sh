#!/usr/bin/env bash
# Reproducible setup check and baseline validation.
#
# Usage: scripts/bootstrap.sh [--check-only | --root-only]
#   (no flag)      root workspace gate, then the same gate in every adapter workspace
#   --check-only   verify the toolchain only; run no checks
#   --root-only    root workspace gate only (fast path while iterating on crates/*)
#
# Each directory in ADAPTER_WORKSPACES is its own Cargo workspace root, deliberately not a member
# of the root workspace (see docs/ARCHITECTURE.md's architecture freeze: the kernel workspace must
# never gain a dependency edge on an adapter). A consequence is that `cargo test --workspace` from
# the repository root does not reach them at all, so they must be gated explicitly here — and in
# .github/workflows/ci.yml, which mirrors this script.
set -euo pipefail

cd "$(dirname "$0")/.."

fail() { printf 'error: %s\n' "$1" >&2; exit 1; }

command -v cargo >/dev/null 2>&1 || fail "cargo not found. Install a Rust toolchain: https://rustup.rs"

printf 'toolchain: %s / %s\n' "$(rustc --version)" "$(cargo --version)"

if ! cargo fmt --version >/dev/null 2>&1; then
    fail "rustfmt not installed. Run: rustup component add rustfmt"
fi
if ! cargo clippy --version >/dev/null 2>&1; then
    fail "clippy not installed. Run: rustup component add clippy"
fi

ADAPTER_WORKSPACES=(
    adapters/ark
    adapters/breez
    adapters/dashboard
    adapters/desktop
    adapters/events
    adapters/kernel-host
    adapters/lightning
    adapters/market-safety
    adapters/mcp
    adapters/nostr
    adapters/relay
)

if [ "${1:-}" = "--check-only" ]; then
    printf 'toolchain OK\n'
    exit 0
fi

gate() {
    # Run the three checks in the current directory. $1 is a label for output only.
    printf '\n== %s: fmt ==\n' "$1"
    cargo fmt --all -- --check

    printf '\n== %s: clippy ==\n' "$1"
    cargo clippy --all-targets -- -D warnings

    printf '\n== %s: test ==\n' "$1"
    cargo test
}

printf '\n== fmt ==\n'
cargo fmt --all -- --check

printf '\n== clippy ==\n'
cargo clippy --workspace --all-targets -- -D warnings

printf '\n== test ==\n'
cargo test --workspace

if [ "${1:-}" = "--root-only" ]; then
    printf '\nbootstrap OK (root workspace only; adapter workspaces were NOT checked)\n'
    exit 0
fi

# adapters/ark pulls bark-wallet (bark-server-rpc's build script) and adapters/breez pulls
# breez-sdk-spark; both need protoc. Fail loudly with the fix rather than a build-script panic
# halfway through the gate.
command -v protoc >/dev/null 2>&1 || fail "protoc not found (needed by adapters/ark and adapters/breez). Install protobuf-compiler, or use --root-only"

repo_root="$PWD"

# An adapter that is its own Cargo workspace is unreachable from the root `--workspace` gate, so
# omitting one from ADAPTER_WORKSPACES means nothing ever checks it — which is exactly what
# happened to adapters/breez between 2026-09-15 and 2026-09-19. Derive the truth from the tree and
# refuse to report success on a stale list, rather than trusting the list to be maintained.
for candidate in "$repo_root"/adapters/*/; do
    [ -f "$candidate/Cargo.toml" ] || continue
    grep -q '^\[workspace\]' "$candidate/Cargo.toml" || continue
    name="adapters/$(basename "$candidate")"
    listed=no
    for ws in "${ADAPTER_WORKSPACES[@]}"; do
        [ "$ws" = "$name" ] && listed=yes
    done
    [ "$listed" = yes ] || fail "$name is a standalone Cargo workspace but is missing from ADAPTER_WORKSPACES in $0 — nothing would check it. Add it here and to .github/workflows/ci.yml's adapter matrix."
done

# Every adapter workspace, in a subshell so a `cd` cannot leak between iterations.
for ws in "${ADAPTER_WORKSPACES[@]}"; do
    [ -f "$repo_root/$ws/Cargo.toml" ] || fail "$ws is listed in ADAPTER_WORKSPACES but has no Cargo.toml"
    ( cd "$repo_root/$ws" && gate "$ws" )
done

printf '\nbootstrap OK (root workspace + %d adapter workspaces)\n' "${#ADAPTER_WORKSPACES[@]}"
